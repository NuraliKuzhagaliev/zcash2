/**
 * Client-Side & Shared Reversible PII Vault (Zero-Dependency Browser + Node ES Module).
 *
 * Replaces sensitive personal identifiers (Kazakhstan 12-digit IIN/BIN incl. hyphen/space grouping,
 * ISO 7064 Mod-97 validated IBANs in any country/casing, Luhn payment cards, international E.164 & local
 * phone numbers, emails, RU/KZ/EN full names incl. initials & apostrophes, and custom user-selected terms)
 * with typed deterministic placeholders (`{{IIN_1}}`, `{{PERSON_1}}`, etc.).
 *
 * The secret mapping table (`entries`) stays strictly in browser RAM and is never transmitted over HTTP
 * or persisted to disk. When Overpay returns the drafted remedy containing placeholders,
 * `rehydrateWithVault` restores the real values locally in the user's browser.
 */

export type PiiCategory =
  | 'IIN'
  | 'IBAN'
  | 'CARD'
  | 'PHONE'
  | 'EMAIL'
  | 'PERSON'
  | 'CUSTOM';

export interface VaultEntry {
  token: string;
  category: PiiCategory;
  original: string;
}

export interface RedactionResult {
  redactedText: string;
  entries: VaultEntry[];
  countsByCategory: Record<PiiCategory, number>;
  totalRedacted: number;
}

/** Validates Luhn checksum for 13..19 digit payment cards to avoid masking random reference numbers. */
export function isValidLuhnCard(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    let d = Number(digitsOnly[i]);
    if (doubleDigit) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

/**
 * Validates standard or synthetic Kazakhstan 20-char (`KZ` + 18 chars) and international 15..34-char IBANs.
 * Performs ISO 7064 Mod-97-10 checksum verification for non-KZ international IBANs (e.g. DE, GB, FR, NL)
 * and accepts both Mod-97 valid and synthetic 20-char `KZ\d{2}[A-Z0-9]{16}` demo IBANs in upper or lower case.
 */
export function isValidOrKazakhIban(rawCandidate: string): boolean {
  const compact = rawCandidate.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  if (compact.startsWith('KZ') && compact.length === 20) return true;

  // ISO 7064 Mod-97-10 check: move first 4 chars to end, map A..Z -> 10..35, compute mod 97 === 1
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // 'A' (65) -> 10
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

/** Checks whether a 12-digit string encodes a Kazakhstan IIN (YYMMDD...) or BIN (YYMM[4-6]...). */
export function isLikelyKazakhIinOrBin(digits: string): boolean {
  if (!/^\d{12}$/.test(digits)) return false;
  const mm = Number(digits.slice(2, 4));
  const d5 = Number(digits[4]);
  const dd = Number(digits.slice(4, 6));
  const isPersonDate = mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31;
  const isEntityBin = mm >= 1 && mm <= 12 && d5 >= 4 && d5 <= 6;
  return isPersonDate || isEntityBin;
}

export function redactIntoVault(rawText: string, customTerms: string[] = []): RedactionResult {
  const valueToToken = new Map<string, VaultEntry>();
  const entries: VaultEntry[] = [];
  const counts: Record<PiiCategory, number> = {
    IIN: 0,
    IBAN: 0,
    CARD: 0,
    PHONE: 0,
    EMAIL: 0,
    PERSON: 0,
    CUSTOM: 0,
  };

  function allocateToken(category: PiiCategory, original: string): string {
    const cleaned = original.trim();
    const normalizedKey = `${category}::${cleaned.toLowerCase()}`;
    const existing = valueToToken.get(normalizedKey);
    if (existing) return existing.token;

    counts[category] += 1;
    const token = `{{${category}_${counts[category]}}}`;
    const entry: VaultEntry = { token, category, original: cleaned };
    valueToToken.set(normalizedKey, entry);
    entries.push(entry);
    return token;
  }

  let working = rawText;

  // 1. User-supplied custom sensitive terms (employer, clinic, street address, etc.)
  const sortedCustom = [...customTerms]
    .map((t) => t.trim())
    .filter((t) => t.length >= 2)
    .sort((a, b) => b.length - a.length);

  for (const term of sortedCustom) {
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    working = working.replace(new RegExp(escaped, 'gi'), (match) => allocateToken('CUSTOM', match));
  }

  // 2. IBANs (case-insensitive, spaced or compact 15..34 chars, KZ 20-char or ISO 7064 Mod-97 verified)
  working = working.replace(
    /\b[A-Za-z]{2}\d{2}(?:[ \t]?[A-Za-z0-9]{2,4}){3,8}\b/g,
    (match) => (isValidOrKazakhIban(match) ? allocateToken('IBAN', match) : match),
  );

  // 3. Email addresses
  working = working.replace(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    (match) => allocateToken('EMAIL', match),
  );

  // 4. Payment cards (13..19 digits with spaces/hyphens passing Luhn)
  working = working.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (isValidLuhnCard(digits)) {
      return allocateToken('CARD', match);
    }
    return match;
  });

  // 5. Kazakhstan 12-digit IIN / BIN (compact `940815301247`, hyphenated `940815-301247` / `940815-301-247`, or 4-4-4 spaced `9408 1530 1247`)
  working = working.replace(
    /\b(?:\d{12}|\d{6}-\d{6}|\d{6}-\d{3}-\d{3}|\d{4}[ \t]\d{4}[ \t]\d{4})\b/g,
    (match) => {
      const digits = match.replace(/\D/g, '');
      if (isLikelyKazakhIinOrBin(digits)) {
        return allocateToken('IIN', match);
      }
      return match;
    },
  );

  // 6. International E.164 (`+7`, `+1`, `+44`, `+998`, etc. with horizontal spacing & 10..15 total digits)
  //    plus local `8 (7xx) xxx-xx-xx` format. Uses `[ \t.-]` so it NEVER crosses newlines into numbered lists!
  working = working.replace(
    /(?:\+\d{1,3}(?:[ \t.-]?\(?\d{1,4}\)?){2,5}|(?<!\d)8[ \t.-]?\(?\d{3}\)?[ \t.-]?\d{3}[ \t.-]?\d{2}[ \t.-]?\d{2})\b/g,
    (match) => {
      const digits = match.replace(/\D/g, '');
      if (digits.length >= 10 && digits.length <= 15) {
        return allocateToken('PHONE', match);
      }
      return match;
    },
  );

  // 7A. Explicitly labeled Full Names in RU / KZ / EN (horizontal whitespace only so names never cross newlines!)
  working = working.replace(
    /(?<=((?:ФИО|Аты-жөні|За[её]мщик|Должник|Пациент|Клиент|Работник|Сотрудник|Заявитель|Арендатор|Отправитель|Получатель|Full[ \t]+Name|Name|Client|Patient|Borrower|Debtor|Customer|Claimant|Applicant|Employee|Tenant)[ \t]*[:—-][ \t]*))((?:(?:Dr|Mr|Mrs|Ms|Prof)\.?[ \t]+)?[А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z'’-]+(?:[ \t]+(?:[А-ЯЁӘҒҚҢӨҰҮҺІA-Z]\.|[А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z'’-]+)){1,3})/gi,
    (_full, _prefix, personName: string) => allocateToken('PERSON', personName),
  );

  // 7B. Salutations in EN / RU / KZ (`Dear John Smith`, `Уважаемый Данияр Серикович`, `Құрметті Айгерім Болатқызы`)
  working = working.replace(
    /(?<=((?:Dear|Уважаем(?:ый|ая)|Құрметті)[ \t]+))([А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z'’-]+(?:[ \t]+(?:[А-ЯЁӘҒҚҢӨҰҮҺІA-Z]\.|[А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z'’-]+)){1,2})/g,
    (_full, _prefix, personName: string) => allocateToken('PERSON', personName),
  );

  // 7B2. Kazakh labels, addressees and English titles. Case-sensitive with a word boundary, so ordinary words
  // such as "По такому — начислена" are not mistaken for a name.
  working = working.replace(
    /(?<=(?<!\p{L})(?:(?:[Ққ]арыз[ \t]+алушы|[Бб]орышкер|[Нн]ауқас|[Ққ]ызметкер|[Жж]ұмыскер|[Өө]тініш[ \t]+беруші|[Кк]ому|[Кк]імге)[ \t]*[:—\-][ \t]*|(?:Mr|Mrs|Ms)\.?[ \t]+|Dr\.[ \t]+))[А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z'’\-]+(?:[ \t]+(?:[А-ЯЁӘҒҚҢӨҰҮҺІA-Z]\.|[А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z'’\-]+)){1,3}/gu,
    (personName) => allocateToken('PERSON', personName),
  );

  // 7C. Unlabeled Slavic / Kazakh patronymic 3-word names (e.g. "Ахметов Данияр Серикович", "Нұрпейісова Айгерім Болатқызы")
  working = working.replace(
    /\b([А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі'’-]{2,}[ \t]+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі'’-]{2,}[ \t]+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі'’-]+(?:ович|евич|ич|овна|евна|ична|ұлы|қызы|улы|кызы))\b/g,
    (match) => allocateToken('PERSON', match),
  );

  return {
    redactedText: working,
    entries,
    countsByCategory: counts,
    totalRedacted: entries.length,
  };
}

/** Locally restores `{{CATEGORY_N}}` placeholders inside the AI-drafted remedy document. */
export function rehydrateWithVault(templateText: string, entries: readonly VaultEntry[]): string {
  let output = templateText;
  for (const entry of entries) {
    output = output.split(entry.token).join(entry.original);
  }
  return output;
}

/**
 * Browser-safe secret & PII scrubber (used both standalone and inside `scrubServerPayloadWithBip39` on the server).
 */
export function scrubResidualServerSecrets(input: string): { cleanText: string; scrubbedCount: number } {
  let scrubbedCount = 0;
  let cleanText = input;

  // Zcash Unified Spending Keys (`usecret1...`, `usecrettest1...`), Sapling extended keys, and Full/Incoming Viewing Keys
  cleanText = cleanText.replace(
    /\b(?:usecret(?:test)?1[a-z0-9]{30,}|secret-extended-key-[a-z0-9]+|zsecret1[a-z0-9]{30,}|uview(?:test)?1[a-z0-9]{30,}|uivk(?:test)?1[a-z0-9]{30,}|zxviews?[a-z0-9]{30,})\b/gi,
    () => {
      scrubbedCount += 1;
      return '{{ZCASH_KEY_SCRUBBED}}';
    },
  );

  // API Bearer / sk- / ghp_ tokens
  cleanText = cleanText.replace(/\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})\b/g, () => {
    scrubbedCount += 1;
    return '{{SECRET_KEY_SCRUBBED}}';
  });

  const pass = redactIntoVault(cleanText);
  scrubbedCount += pass.totalRedacted;
  return { cleanText: pass.redactedText, scrubbedCount };
}
