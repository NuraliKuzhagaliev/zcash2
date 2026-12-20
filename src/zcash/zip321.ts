import QRCode from 'qrcode';

export const ZATOSHIS_PER_ZEC = 100_000_000n;
export const MAX_ZATOSHIS = 21_000_000n * ZATOSHIS_PER_ZEC;
export const MAX_MEMO_BYTES = 512;

export interface Zip321RequestInput {
  address: string;
  amountZatoshis: bigint;
  memoText?: string;
  label?: string;
  message?: string;
}

export interface ParsedZip321Request {
  address: string;
  amountZatoshis: bigint | null;
  memoBytes: Uint8Array | null;
  memoText: string | null;
  label: string | null;
  message: string | null;
}

/** Returns true if an address prefix denotes a transparent or TEX recipient where memos are forbidden by ZIP-321. */
export function isTransparentOrTexAddress(address: string): boolean {
  const lower = address.trim().toLowerCase();
  return (
    lower.startsWith('t1') ||
    lower.startsWith('t3') ||
    lower.startsWith('tm') ||
    lower.startsWith('t2') ||
    lower.startsWith('tex1') ||
    lower.startsWith('textest1')
  );
}

/** Validates basic Zcash testnet or mainnet shielded address shape. */
export function isShieldedAddress(address: string, network: 'testnet' | 'mainnet' = 'testnet'): boolean {
  const trimmed = address.trim();
  if (!trimmed || /\s/.test(trimmed) || isTransparentOrTexAddress(trimmed)) {
    return false;
  }
  if (network === 'testnet') {
    return trimmed.startsWith('utest1') || trimmed.startsWith('ztestsapling1');
  }
  return trimmed.startsWith('u1') || trimmed.startsWith('zs1');
}

/** Converts integer zatoshis (bigint) to canonical ZIP-321 decimal ZEC string without floating-point math. */
export function formatZatoshisToZec(zatoshis: bigint): string {
  if (zatoshis < 0n || zatoshis > MAX_ZATOSHIS) {
    throw new RangeError(`Zatoshi amount out of valid Zcash range: ${zatoshis.toString()}`);
  }
  const whole = zatoshis / ZATOSHIS_PER_ZEC;
  const frac = zatoshis % ZATOSHIS_PER_ZEC;
  if (frac === 0n) {
    return whole.toString();
  }
  const fracStr = frac.toString().padStart(8, '0').replace(/0+$/, '');
  return `${whole.toString()}.${fracStr}`;
}

/** Parses canonical ZIP-321 decimal ZEC string ("0.0025", "1", "0.12500000") into exact bigint zatoshis. */
export function parseZecToZatoshis(amountStr: string): bigint {
  if (!/^\d+(\.\d{1,8})?$/.test(amountStr)) {
    throw new SyntaxError(`Invalid ZIP-321 ZEC amount format: "${amountStr}"`);
  }
  const [wholePart, fracPart = ''] = amountStr.split('.');
  const whole = BigInt(wholePart) * ZATOSHIS_PER_ZEC;
  const frac = BigInt(fracPart.padEnd(8, '0'));
  const total = whole + frac;
  if (total > MAX_ZATOSHIS) {
    throw new RangeError(`Amount exceeds Zcash max supply: ${amountStr}`);
  }
  return total;
}

/** Encodes UTF-8 memo text (<= 512 bytes) to unpadded RFC 4648 base64url as required by ZIP-321. */
export function encodeMemoBase64Url(memoText: string): string {
  const bytes = Buffer.from(memoText, 'utf8');
  if (bytes.byteLength > MAX_MEMO_BYTES) {
    throw new RangeError(`ZIP-302 memo exceeds ${MAX_MEMO_BYTES} UTF-8 bytes (got ${bytes.byteLength})`);
  }
  return bytes.toString('base64url');
}

/** Decodes unpadded base64url memo parameter and enforces the 512-byte ZIP-302 limit. */
export function decodeMemoBase64Url(encoded: string): { bytes: Uint8Array; text: string | null } {
  if (!/^[A-Za-z0-9_-]*$/.test(encoded)) {
    throw new SyntaxError('ZIP-321 memo must use unpadded base64url characters only');
  }
  // Reject padded or non-canonical lengths (mod 4 === 1 is impossible in base64url)
  if (encoded.length % 4 === 1) {
    throw new SyntaxError('Malformed base64url memo length');
  }
  const buf = Buffer.from(encoded, 'base64url');
  if (buf.byteLength > MAX_MEMO_BYTES) {
    throw new RangeError(`Decoded ZIP-321 memo exceeds ${MAX_MEMO_BYTES} bytes`);
  }
  // Re-encode to verify canonical base64url representation (prevents non-zero trailing bit malleability)
  if (buf.toString('base64url') !== encoded) {
    throw new SyntaxError('Non-canonical base64url memo encoding');
  }
  // Per ZIP-302, leading byte >= 0xF5 denotes binary/empty memo rather than UTF-8 text
  if (buf.byteLength > 0 && buf[0]! >= 0xf5) {
    return { bytes: new Uint8Array(buf), text: null };
  }
  const text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
  return { bytes: new Uint8Array(buf), text };
}

/** Encodes qchar string value per RFC 3986 / ZIP-321. */
function encodeQParam(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * Builds a strict single-recipient ZIP-321 URI.
 * Single-recipient format avoids multi-payment truncation bugs in mobile wallets (e.g., zingo-mobile#2028).
 */
export function buildZip321Uri(input: Zip321RequestInput): string {
  const address = input.address.trim();
  if (!address || /[?\s&#]/.test(address)) {
    throw new SyntaxError('Invalid Zcash destination address');
  }
  if (input.amountZatoshis < 0n || input.amountZatoshis > MAX_ZATOSHIS) {
    throw new RangeError('Invalid Zcash payment amount');
  }
  if (input.memoText !== undefined && input.memoText.length > 0 && isTransparentOrTexAddress(address)) {
    throw new SyntaxError('ZIP-321 forbids memo parameters for transparent or TEX recipients');
  }

  const params: string[] = [];
  params.push(`amount=${formatZatoshisToZec(input.amountZatoshis)}`);
  if (input.memoText !== undefined && input.memoText.length > 0) {
    params.push(`memo=${encodeMemoBase64Url(input.memoText)}`);
  }
  if (input.label) {
    params.push(`label=${encodeQParam(input.label)}`);
  }
  if (input.message) {
    params.push(`message=${encodeQParam(input.message)}`);
  }

  return `zcash:${address}?${params.join('&')}`;
}

/**
 * Strict fail-closed ZIP-321 parser.
 * - Case-insensitive `zcash:` scheme (ABNF compliance, librustzcash#3164)
 * - Rejects duplicate keys, multi-recipient `.N` indices, and unknown `req-*` parameters
 * - Rejects memos attached to transparent/TEX addresses
 */
export function parseZip321Uri(uri: string): ParsedZip321Request {
  const trimmed = uri.trim();
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx < 0 || trimmed.slice(0, colonIdx).toLowerCase() !== 'zcash') {
    throw new SyntaxError('URI must start with zcash: scheme');
  }

  const rest = trimmed.slice(colonIdx + 1);
  const qIdx = rest.indexOf('?');
  const rawAddress = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const query = qIdx >= 0 ? rest.slice(qIdx + 1) : '';

  const seen = new Map<string, string>();
  if (query.length > 0) {
    for (const part of query.split('&')) {
      if (!part) {
        throw new SyntaxError('Empty query segment in ZIP-321 URI');
      }
      const eqIdx = part.indexOf('=');
      const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
      const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';

      if (/\.\d+$/.test(rawKey)) {
        throw new SyntaxError(`Multi-recipient parameter "${rawKey}" rejected in single-order mode`);
      }
      if (seen.has(rawKey)) {
        throw new SyntaxError(`Duplicate ZIP-321 parameter "${rawKey}"`);
      }
      if (rawKey.startsWith('req-')) {
        throw new SyntaxError(`Unsupported required ZIP-321 parameter "${rawKey}" (fail-closed)`);
      }
      seen.set(rawKey, rawVal);
    }
  }

  const address = rawAddress || seen.get('address') || '';
  if (!address || (rawAddress && seen.has('address'))) {
    throw new SyntaxError('ZIP-321 URI must specify exactly one recipient address');
  }

  let amountZatoshis: bigint | null = null;
  if (seen.has('amount')) {
    const rawAmount = seen.get('amount')!;
    if (rawAmount.includes('%')) {
      throw new SyntaxError('ZIP-321 forbids percent-encoding in amount');
    }
    amountZatoshis = parseZecToZatoshis(rawAmount);
  }

  let memoBytes: Uint8Array | null = null;
  let memoText: string | null = null;
  if (seen.has('memo')) {
    if (isTransparentOrTexAddress(address)) {
      throw new SyntaxError('ZIP-321 forbids memo on transparent or TEX address');
    }
    const rawMemo = seen.get('memo')!;
    const decoded = decodeMemoBase64Url(rawMemo);
    memoBytes = decoded.bytes;
    memoText = decoded.text;
  }

  const label = seen.has('label') ? decodeURIComponent(seen.get('label')!) : null;
  const message = seen.has('message') ? decodeURIComponent(seen.get('message')!) : null;

  return {
    address,
    amountZatoshis,
    memoBytes,
    memoText,
    label,
    message,
  };
}

/** Generates a clean, responsive SVG QR code for a ZIP-321 URI. */
export async function renderZip321QrSvg(uri: string): Promise<string> {
  return QRCode.toString(uri, {
    type: 'svg',
    errorCorrectionLevel: 'M',
    margin: 1,
    width: 240,
    color: {
      dark: '#0f172a',
      light: '#ffffff',
    },
  });
}
