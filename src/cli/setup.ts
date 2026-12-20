import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  exportUfvkFromMnemonic,
  LiveZcashWatchScanner,
  openLightClient,
  queryChainTip,
} from '../zcash/watcher.ts';

const ROOT_DIR = process.cwd();
const WALLETS_DIR = join(ROOT_DIR, '.wallets');
const DATA_DIR = join(ROOT_DIR, '.data');
const ENV_PATH = join(ROOT_DIR, '.env');
const LIGHTWALLETD_URL = process.env.LIGHTWALLETD_URL || 'https://testnet.zec.rocks:443';

function parseEnvFile(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      map.set(trimmed.slice(0, eq).trim(), trimmed.slice(eq + 1).trim());
    }
  }
  return map;
}

function upsertEnvKeys(updates: Record<string, string>): void {
  const template = existsSync(ENV_PATH)
    ? readFileSync(ENV_PATH, 'utf8')
    : existsSync(join(ROOT_DIR, '.env.example'))
      ? readFileSync(join(ROOT_DIR, '.env.example'), 'utf8')
      : '';

  const lines = template.split(/\r?\n/);
  const applied = new Set<string>();

  const updatedLines = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return line;
    const eq = line.indexOf('=');
    if (eq <= 0) return line;
    const key = line.slice(0, eq).trim();
    if (Object.prototype.hasOwnProperty.call(updates, key)) {
      applied.add(key);
      return `${key}=${updates[key]}`;
    }
    return line;
  });

  for (const [k, v] of Object.entries(updates)) {
    if (!applied.has(k)) {
      updatedLines.push(`${k}=${v}`);
    }
  }

  writeFileSync(ENV_PATH, `${updatedLines.join('\n').replace(/\n+$/, '')}\n`, { encoding: 'utf8', mode: 0o600 });
}

async function main(): Promise<void> {
  mkdirSync(WALLETS_DIR, { recursive: true, mode: 0o700 });
  mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

  console.log(`[setup] Connecting to Zcash Testnet lightwalletd (${LIGHTWALLETD_URL})...`);
  const light = await openLightClient(LIGHTWALLETD_URL, 'testnet', { channelIdleMs: 0 });
  const tip = await queryChainTip(light);
  const birthdayHeight = Math.max(4_726_000, tip.height - 10);
  console.log(`[setup] Connected to Zcash Testnet! Chain tip height: ${tip.height}`);

  const merchantColdFile = join(WALLETS_DIR, 'merchant-cold-offline.json');
  const customerWalletFile = join(WALLETS_DIR, 'test-customer.json');

  let merchantDefaultAddress = '';
  let merchantUfvk = '';

  if (existsSync(merchantColdFile)) {
    const saved = JSON.parse(readFileSync(merchantColdFile, 'utf8')) as {
      mnemonic: string;
      birthdayHeight: number;
    };
    const derived = await exportUfvkFromMnemonic('testnet', saved.mnemonic, 0);
    merchantUfvk = derived.ufvk;
    merchantDefaultAddress = derived.defaultAddress;
    console.log('[setup] Reusing existing gitignored merchant wallet.');
  } else {
    const mnemonic = generateMnemonic(wordlist, 256);
    const derived = await exportUfvkFromMnemonic('testnet', mnemonic, 0);
    merchantUfvk = derived.ufvk;
    merchantDefaultAddress = derived.defaultAddress;
    writeFileSync(
      merchantColdFile,
      JSON.stringify(
        {
          network: 'testnet',
          createdAt: new Date().toISOString(),
          birthdayHeight,
          mnemonic,
        },
        null,
        2,
      ),
      { encoding: 'utf8', mode: 0o600 },
    );
    console.log('[setup] Created offline merchant keypair in gitignored .wallets/ (seed never printed).');
  }

  let customerAddress = '';
  if (existsSync(customerWalletFile)) {
    const saved = JSON.parse(readFileSync(customerWalletFile, 'utf8')) as {
      mnemonic: string;
      birthdayHeight: number;
    };
    const derived = await exportUfvkFromMnemonic('testnet', saved.mnemonic, 0);
    customerAddress = derived.defaultAddress;
    console.log('[setup] Reusing existing gitignored test customer wallet.');
  } else {
    const mnemonic = generateMnemonic(wordlist, 256);
    const derived = await exportUfvkFromMnemonic('testnet', mnemonic, 0);
    customerAddress = derived.defaultAddress;
    writeFileSync(
      customerWalletFile,
      JSON.stringify(
        {
          network: 'testnet',
          createdAt: new Date().toISOString(),
          birthdayHeight,
          mnemonic,
        },
        null,
        2,
      ),
      { encoding: 'utf8', mode: 0o600 },
    );
    console.log('[setup] Created test customer wallet in gitignored .wallets/ (seed never printed).');
  }

  const existingEnv = existsSync(ENV_PATH) ? parseEnvFile(readFileSync(ENV_PATH, 'utf8')) : new Map<string, string>();
  const updates: Record<string, string> = {
    MERCHANT_UFVK: merchantUfvk,
  };
  if (!existingEnv.get('MERCHANT_BIRTHDAY_HEIGHT')) {
    updates.MERCHANT_BIRTHDAY_HEIGHT = String(birthdayHeight);
  }
  if (!existingEnv.get('REFUND_SIGNING_SECRET')) {
    updates.REFUND_SIGNING_SECRET = randomBytes(32).toString('hex');
  }
  upsertEnvKeys(updates);

  // Verify watch-only scanner boots cleanly and derives unique diversified order addresses
  const effectiveBirthday = Number(existingEnv.get('MERCHANT_BIRTHDAY_HEIGHT') || birthdayHeight);
  const scanner = await LiveZcashWatchScanner.connect({
    lightwalletdUrl: LIGHTWALLETD_URL,
    network: 'testnet',
    ufvk: merchantUfvk,
    birthdayHeight: effectiveBirthday,
    channelIdleMs: 0,
  });
  const order1Address = await scanner.deriveOrderAddress(1);
  const order2Address = await scanner.deriveOrderAddress(2);
  await scanner.close();

  console.log('\n=== Public Zcash Testnet Addresses (Safe to Share / Fund) ===');
  console.log(`Test Customer Shielded Address : ${customerAddress}`);
  console.log(`Merchant Default Address (#0)  : ${merchantDefaultAddress}`);
  console.log(`Merchant Diversified Order #1  : ${order1Address}`);
  console.log(`Merchant Diversified Order #2  : ${order2Address}`);
  console.log('Watch-only UFVK configured in gitignored .env (no secrets printed).');
}

main().catch((err) => {
  console.error('[setup] Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
