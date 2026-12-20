import { wordlist } from '@scure/bip39/wordlists/english';
import { scrubResidualServerSecrets } from './pii-vault.ts';

const BIP39_ENGLISH_SET = new Set<string>(wordlist);

/**
 * Node Server Defense-in-Depth Scrubber:
 * Extends `scrubResidualServerSecrets` with genuine 2048-word BIP-39 English seed phrase detection
 * (catching any contiguous run of >= 12 BIP-39 words separated by spaces, newlines, commas, or numbering)
 * so accidental seed leaks can never be forwarded to Overpay or cached in server memory.
 */
export function scrubServerPayloadWithBip39(input: string): { cleanText: string; scrubbedCount: number } {
  let bip39Scrubbed = 0;

  // Match candidate runs of >= 12 lowercase/mixed alphabetic tokens and check against the 2048-word BIP-39 list
  const seedChecked = input.replace(
    /\b[A-Za-z]{3,8}(?:[\s,;]+(?:\d+[.)]\s*)?[A-Za-z]{3,8}){11,23}\b/g,
    (candidate) => {
      const words = candidate
        .toLowerCase()
        .replace(/\d+[.)]/g, ' ')
        .split(/[\s,;]+/)
        .filter(Boolean);
      if (words.length >= 12 && words.every((w) => BIP39_ENGLISH_SET.has(w))) {
        bip39Scrubbed += 1;
        return '{{BIP39_SEED_PHRASE_SCRUBBED}}';
      }
      return candidate;
    },
  );

  const base = scrubResidualServerSecrets(seedChecked);
  return {
    cleanText: base.cleanText,
    scrubbedCount: base.scrubbedCount + bip39Scrubbed,
  };
}
