import {
  accountIndex,
  createWalletClient,
  resolveBirthday,
} from '@zcashlabs/zcash.js';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CONFIRMATIONS_POLICY,
  OBSERVATION_POLICY,
  openLightClient,
  queryChainTip,
  SHIELDED_ONLY_ADDRESS_REQ,
  SHIELDED_SPEND_POLICY,
} from '../zcash/watcher.ts';
import { formatZatoshisToZec, parseZip321Uri } from '../zcash/zip321.ts';

const ROOT_DIR = process.cwd();
const WALLETS_DIR = join(ROOT_DIR, '.wallets');
const LIGHTWALLETD_URL = process.env.LIGHTWALLETD_URL || 'https://testnet.zec.rocks:443';

interface StoredTestWallet {
  network: 'testnet';
  birthdayHeight: number;
  mnemonic: string;
}

function loadCustomerWalletFile(): StoredTestWallet {
  const file = join(WALLETS_DIR, 'test-customer.json');
  if (!existsSync(file)) {
    throw new Error('Test customer wallet not found. Run `npm run setup` first.');
  }
  return JSON.parse(readFileSync(file, 'utf8')) as StoredTestWallet;
}

async function main(): Promise<void> {
  const [cmd = 'status', arg1] = process.argv.slice(2);
  const stored = loadCustomerWalletFile();
  const light = await openLightClient(LIGHTWALLETD_URL, 'testnet', { channelIdleMs: 0 });
  const tip = await queryChainTip(light);

  const wallet = await createWalletClient({
    network: light.network,
    light,
    broadcaster: light,
    storage: { kind: 'memory' },
    confirmations: CONFIRMATIONS_POLICY,
    transactionPolicy: SHIELDED_SPEND_POLICY,
    observation: OBSERVATION_POLICY,
    recovery: { mode: 'offline' },
  });

  const mnemonicBytes = new TextEncoder().encode(stored.mnemonic.trim());
  try {
    const birthday = await resolveBirthday({
      light,
      firstScanHeight: Math.min(stored.birthdayHeight, tip.height),
    });
    const created = await wallet.accounts.import({
      mnemonic: mnemonicBytes,
      accountIndex: accountIndex(0),
      birthday,
      name: 'test-customer',
    });
    const binding = await wallet.accounts.attachSigner({
      accountId: created.account.id,
      signer: created.signer,
    });

    try {
      console.log(`[wallet] Syncing test customer wallet from height ${stored.birthdayHeight} to tip ${tip.height}...`);
      await wallet.sync({});
      const bal = await wallet.getBalance({ accountId: created.account.id });
      const addr = await wallet.addresses.next({
        accountId: created.account.id,
        request: SHIELDED_ONLY_ADDRESS_REQ,
      });

      const total = bal.amounts?.total ?? 0n;
      const spendable = bal.amounts?.ironwood.spendable ?? 0n;
      const pending = bal.amounts?.ironwood.pendingSpendability ?? 0n;

      if (cmd === 'status') {
        console.log(`Chain Tip      : ${tip.height}`);
        console.log(`Address        : ${addr.address}`);
        console.log(`Total Balance  : ${formatZatoshisToZec(total)} TAZ`);
        console.log(`Spendable      : ${formatZatoshisToZec(spendable)} TAZ`);
        console.log(`Pending        : ${formatZatoshisToZec(pending)} TAZ`);
        return;
      }

      if (cmd === 'pay') {
        if (!arg1) {
          throw new Error('Usage: npm run wallet -- pay "<zcash:...>"');
        }
        const parsed = parseZip321Uri(arg1);
        if (parsed.amountZatoshis === null || parsed.amountZatoshis <= 0n) {
          throw new Error('ZIP-321 URI must specify a positive amount');
        }
        console.log(
          `[wallet] Sending ${formatZatoshisToZec(parsed.amountZatoshis)} TAZ to ${parsed.address}` +
            (parsed.memoText ? ` with encrypted memo "${parsed.memoText}"` : '') +
            '...',
        );
        const pendingPay = await wallet.send({
          accountId: created.account.id,
          to: parsed.address,
          amount: parsed.amountZatoshis,
          ...(parsed.memoText ? { memo: { text: parsed.memoText } } : {}),
        });
        const snap = await pendingPay.broadcast();
        const txids = snap.steps.map((s) => s.txid).filter(Boolean);
        console.log(`[wallet] Broadcast complete! Phase: ${snap.phase}`);
        console.log(`[wallet] TxID(s): ${txids.join(', ')}`);
        return;
      }

      throw new Error(`Unknown command "${cmd}". Supported: status, pay "<zip321-uri>"`);
    } finally {
      await binding.dispose();
      await created.signer.dispose();
    }
  } finally {
    mnemonicBytes.fill(0);
    await wallet.close();
  }
}

main().catch((err) => {
  console.error('[wallet] Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
