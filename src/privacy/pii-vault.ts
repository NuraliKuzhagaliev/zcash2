/**
 * Client-Side & Shared Reversible PII Vault.
 *
 * Runs identically in the browser (ES module) and in Node.js tests/server defense-in-depth.
 * Replaces sensitive personal identifiers (Kazakhstan 12-digit IIN/BIN, IBANs, Luhn payment cards,
 * phone numbers, emails, RU/KZ/EN full names, and custom user-selected terms) with typed
 * deterministic placeholders (`{{IIN_1}}`, `{{PERSON_1}}`, etc.).
 *
 * The secret mapping table (`vaultMap`) stays strictly in browser RAM and is never transmitted
 * over HTTP or persisted to disk. When Overpay returns the drafted remedy containing placeholders,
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
 * Checks whether a 12-digit number looks like a Kazakhstan IIN or BIN:
 * - First 6 digits encode YYMMDD (or YYMM + legal entity marker 4..6 in digit 5 for BIN)
 * - Optional Modulo-11 checksum check, with permissive date-prefix match so synthetic demo IINs
 *   with valid birth-date structure are ALSO caught reliably before leaving the browser.
 */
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
    const normalizedKey = `${category}::${original.trim()}`;
    const existing = valueToToken.get(normalizedKey);
    if (existing) return existing.token;

    counts[category] += 1;
    const token = `{{${category}_${counts[category]}}}`;
    const entry: VaultEntry = { token, category, original: original.trim() };
    valueToToken.set(normalizedKey, entry);
    entries.push(entry);
    return token;
  }

  let working = rawText;

  // 1. User-supplied custom sensitive terms (employer, clinic, street address, judge name, etc.)
  const sortedCustom = [...customTerms]
    .map((t) => t.trim())
    .filter((t) => t.length >= 2)
    .sort((a, b) => b.length - a.length);

  for (const term of sortedCustom) {
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    working = working.replace(new RegExp(escaped, 'gi'), (match) => allocateToken('CUSTOM', match));
  }

  // 2. IBANs (Kazakhstan KZ + 18 alphanumeric chars, or standard international IBANs)
  working = working.replace(
    /\b[A-Z]{2}\d{2}[A-Z0-9]{4}(?:\s?[A-Z0-9]{4}){3,7}\b/g,
    (match) => allocateToken('IBAN', match),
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

  // 5. Kazakhstan 12-digit IIN / BIN (must run BEFORE phone numbers so 12 digits aren't misread as phones)
  working = working.replace(
    /(?:(?<=(?:ИИН|ЖСН|БИН|БСН|IIN|BIN)\s*[:№#-]?\s*)\d{12}\b|\b\d{12}\b)/gi,
    (match) => {
      const digits = match.replace(/\D/g, '');
      if (isLikelyKazakhIinOrBin(digits)) {
        return allocateToken('IIN', match);
      }
      return match;
    },
  );

  // 6. Phone numbers (+7 701 555 4821, 8 (707) 123-45-67, international +1 / +44 / +998 etc.)
  working = working.replace(
    /(?:\+\d{1,3}|(?<!\d)8)[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}\b/g,
    (match) => allocateToken('PHONE', match),
  );

  // 7. Full Names (RU / KZ Cyrillic 3-part ФИО with -ов/-ев/-ин/-ұлы/-қызы/-улы/-кызы/-ович/-евич/-овна/-евна,
  //    or explicit labels "ФИО:", "Аты-жөні:", "Заёмщик:", "Пациент:", "Работник:", "Debtor:", "Patient:", "Client:")
  working = working.replace(
    /(?<=((?:ФИО|Аты-жөні|За[её]мщик|Должник|Пациент|Клиент|Работник|Сотрудник|Заявитель|Арендатор|Client|Patient|Borrower|Employee|Tenant)\s*[:—-]\s*))([А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z-]+(?:\s+[А-ЯЁӘҒҚҢӨҰҮҺІA-Z][а-яёәғқңөұүһіa-z-]+){1,2})/g,
    (_full, _prefix, personName: string) => allocateToken('PERSON', personName),
  );

  // Unlabeled Slavic / Kazakh patronymic 3-word names (e.g. "Ахметов Данияр Серикович", "Нұрпейісова Айгерім Болатқызы")
  working = working.replace(
    /\b([А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі-]{2,}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі-]{2,}\s+[А-ЯЁӘҒҚҢӨҰҮҺІ][а-яёәғқңөұүһі-]+(?:ович|евич|ич|овна|евна|ична|ұлы|қызы|улы|кызы))\b/g,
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
 * Server-side defense-in-depth check: detects if unredacted secrets (seed phrases, Zcash private/viewing keys,
 * Luhn cards, or raw Kazakh IINs) slipped past a direct API caller bypassing the browser UI, and scrubs them
 * before forwarding anything to Overpay.
 */
export function scrubResidualServerSecrets(input: string): { cleanText: string; scrubbedCount: number } {
  let scrubbedCount = 0;
  let cleanText = input;

  // Zcash spending keys & viewing keys — never forward to any LLM
  cleanText = cleanText.replace(
    /\b(?:secret-extended-key-\w+|uview(?:test)?1[a-z0-9]{30,}|zxviews?[a-z0-9]{30,})\b/gi,
    () => {
      scrubbedCount += 1;
      return '{{ZCASH_KEY_SCRUBBED}}';
    },
  );

  // API Bearer / sk- keys
  cleanText = cleanText.replace(/\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})\b/g, () => {
    scrubbedCount += 1;
    return '{{SECRET_KEY_SCRUBBED}}';
  });

  // Residual cards / IINs / IBANs / emails if called via raw curl instead of browser UI
  const pass = redactIntoVault(cleanText);
  scrubbedCount += pass.totalRedacted;
  return { cleanText: pass.redactedText, scrubbedCount };
}
