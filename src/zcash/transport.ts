import { createGrpcNodeTransport } from '@zcashlabs/zcash.js/grpc-node';
import type { CustomLightTransport } from '@zcashlabs/zcash.js';

/**
 * Compatibility transport for lightwalletd v0.7.0 servers (including testnet.zec.rocks:443).
 *
 * `@zcashlabs/zcash.js@2.0.1` validates `LightdInfo.lightwalletProtocolVersion` against
 * `v0.5.0`, `v0.6.0`, and `v0.7.0-pq.1`, whereas upgraded NU8 `lightwalletd` deployments
 * report `v0.7.0` (which only appends optional post-quantum transparent fields to `v0.6.0`).
 * Rewriting field #18 (`lightwalletProtocolVersion`) on `GetLightdInfo` allows standard
 * shielded compact-block scanning without touching any block or transaction bytes.
 */
const LIGHTD_PROTOCOL_VERSION_FIELD = 18;
const WIRE_VARINT = 0;
const WIRE_64BIT = 1;
const WIRE_LENGTH_DELIMITED = 2;
const WIRE_32BIT = 5;

function pushSlice(target: number[], src: Uint8Array, start: number, end: number): void {
  for (let i = start; i < end; i += 1) {
    target.push(src[i]!);
  }
}

function readVarint(buf: Uint8Array, offset: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos]!;
    result += (byte & 0x7f) * 2 ** shift;
    pos += 1;
    if ((byte & 0x80) === 0) {
      return { value: result, next: pos };
    }
    shift += 7;
    if (shift > 49) {
      throw new Error('Protobuf varint overflow');
    }
  }
  throw new Error('Truncated protobuf varint');
}

function encodeVarint(num: number): number[] {
  const bytes: number[] = [];
  let remaining = num;
  while (remaining >= 0x80) {
    bytes.push((remaining & 0x7f) | 0x80);
    remaining = Math.floor(remaining / 128);
  }
  bytes.push(remaining);
  return bytes;
}

export function normalizeLightdInfoProtocol(payload: Uint8Array): Uint8Array {
  try {
    const out: number[] = [];
    let cursor = 0;

    while (cursor < payload.length) {
      const fieldStart = cursor;
      const tagInfo = readVarint(payload, cursor);
      cursor = tagInfo.next;
      const fieldNumber = Math.floor(tagInfo.value / 8);
      const wireType = tagInfo.value & 0x07;

      if (wireType === WIRE_VARINT) {
        const skipped = readVarint(payload, cursor);
        cursor = skipped.next;
        pushSlice(out, payload, fieldStart, cursor);
      } else if (wireType === WIRE_64BIT) {
        if (cursor + 8 > payload.length) return payload;
        cursor += 8;
        pushSlice(out, payload, fieldStart, cursor);
      } else if (wireType === WIRE_32BIT) {
        if (cursor + 4 > payload.length) return payload;
        cursor += 4;
        pushSlice(out, payload, fieldStart, cursor);
      } else if (wireType === WIRE_LENGTH_DELIMITED) {
        const lenInfo = readVarint(payload, cursor);
        const valStart = lenInfo.next;
        const valEnd = valStart + lenInfo.value;
        if (lenInfo.value < 0 || valEnd > payload.length) return payload;
        cursor = valEnd;

        if (fieldNumber === LIGHTD_PROTOCOL_VERSION_FIELD) {
          const versionStr = new TextDecoder().decode(payload.subarray(valStart, valEnd));
          if (versionStr === 'v0.7.0') {
            const replacement = new TextEncoder().encode('v0.6.0');
            const tag = LIGHTD_PROTOCOL_VERSION_FIELD * 8 + WIRE_LENGTH_DELIMITED;
            const tagBytes = encodeVarint(tag);
            const lenBytes = encodeVarint(replacement.length);
            for (const b of tagBytes) out.push(b);
            for (const b of lenBytes) out.push(b);
            pushSlice(out, replacement, 0, replacement.length);
            continue;
          }
        }
        pushSlice(out, payload, fieldStart, valEnd);
      } else {
        return payload;
      }
    }

    return Uint8Array.from(out);
  } catch {
    return payload;
  }
}

export function createCompatibleLightTransport(
  endpointUrl: string,
  options?: { channelIdleMs?: number; timeoutMs?: number },
): CustomLightTransport {
  const base = createGrpcNodeTransport(endpointUrl, {
    sourceId: new URL(endpointUrl).host,
    timeoutMs: options?.timeoutMs ?? 30_000,
    channelIdleMs: options?.channelIdleMs ?? 15_000,
  });

  return {
    kind: base.kind,
    sourceId: base.sourceId,
    protocolRevision: base.protocolRevision,
    async unary(req) {
      const raw = await base.unary(req);
      return req.method === 'GetLightdInfo' ? normalizeLightdInfoProtocol(raw) : raw;
    },
    stream(req) {
      return base.stream(req);
    },
  };
}
