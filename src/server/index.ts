import { randomInt } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { OverpayClient } from '../overpay/client.ts';
import { RemedyEngine } from '../overpay/remedy-engine.ts';
import { LiveZcashWatchScanner, OfflineWatchScanner } from '../zcash/watcher.ts';
import type { WatchOnlyScanner, ZcashNetworkName } from '../zcash/watcher.ts';
import { createOverruleHttpServer } from './app.ts';
import { BillingReconciler } from './billing.ts';
import { RateService } from './rates.ts';
import { loadOrCreateHmacSecret, OverruleStore } from './store.ts';

function loadDotEnvFile(): void {
  const envFile = join(process.cwd(), '.env');
  if (!existsSync(envFile)) return;
  for (const line of readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

async function main(): Promise<void> {
  loadDotEnvFile();

  const port = Number(process.env.PORT || 3400);
  const host = process.env.HOST || '127.0.0.1';
  const dataDir = process.env.DATA_DIR || '.data';
  const network: ZcashNetworkName = process.env.ZCASH_NETWORK === 'mainnet' ? 'mainnet' : 'testnet';
  const lightwalletdUrl = process.env.LIGHTWALLETD_URL || 'https://testnet.zec.rocks:443';
  const ufvk = (process.env.MERCHANT_UFVK || '').trim();
  const birthdayHeight = Number(process.env.MERCHANT_BIRTHDAY_HEIGHT || 4_762_500);
  const requiredConfirmations = Math.max(1, Number(process.env.REQUIRED_CONFIRMATIONS || 1));
  const judgeMode = String(process.env.JUDGE_MODE ?? 'true').toLowerCase() !== 'false';

  const singleCaseUsdCents = Math.round(Number(process.env.SINGLE_CASE_USD || 0.4) * 100);
  const aidPack3UsdCents = Math.round(Number(process.env.AID_PACK_3_USD || 1.05) * 100);
  const testnetScale = Number(process.env.TESTNET_PRICE_SCALE || 0.1);

  const resolvedDataDir = join(process.cwd(), dataDir);
  const dbPath = join(resolvedDataDir, 'overrule.sqlite');
  const hmacSecret = loadOrCreateHmacSecret(resolvedDataDir, process.env.REFUND_SIGNING_SECRET);
  const store = new OverruleStore(dbPath, hmacSecret, randomInt(1, 2 ** 40));

  let scanner: WatchOnlyScanner;
  if (ufvk && ufvk.startsWith('uview') && process.env.OFFLINE_SCANNER !== '1') {
    try {
      console.log(`[overrule] Connecting watch-only UFVK scanner to ${lightwalletdUrl}...`);
      scanner = await LiveZcashWatchScanner.connect({
        lightwalletdUrl,
        network,
        ufvk,
        birthdayHeight,
      });
      const tip = await scanner.getChainTip();
      console.log(`[overrule] Live Zcash ${network} watch-only wallet active at tip ${tip.height}.`);
    } catch (err) {
      console.warn(
        `[overrule] Could not connect to live lightwalletd (${err instanceof Error ? err.message : String(err)}); running offline UFVK derivation mode.`,
      );
      scanner = new OfflineWatchScanner(network, ufvk);
    }
  } else {
    console.log(
      `[overrule] Running with offline/judge watch-only address derivation (run 'npm run setup' to configure live UFVK).`,
    );
    scanner = new OfflineWatchScanner(network, ufvk || null);
  }

  const billing = new BillingReconciler({
    store,
    scanner,
    requiredConfirmations,
    singleCaseUsdCents,
    aidPack3UsdCents,
    testnetScale,
  });

  const rates = new RateService(
    Number(process.env.FALLBACK_ZEC_USD || 650),
    Number(process.env.FALLBACK_USD_KZT || 525),
  );

  const overpay = new OverpayClient({
    baseUrl: process.env.OVERPAY_BASE_URL || 'https://overpay.com',
    token: process.env.OVERPAY_TOKEN || null,
    listingId: process.env.OVERPAY_INFERENCE_LISTING_ID,
  });

  const remedy = new RemedyEngine({
    overpay,
    primaryModel: process.env.OVERPAY_PRIMARY_MODEL || 'openai/gpt-5-mini',
    auditorModel: process.env.OVERPAY_AUDITOR_MODEL || 'anthropic/claude-haiku-4.5',
    fallbackModel: process.env.OVERPAY_FALLBACK_MODEL || 'deepseek/deepseek-chat',
    maxAuthCents: Number(process.env.OVERPAY_MAX_AUTH_CENTS || 25),
    sessionCapCents: Number(process.env.OVERPAY_SESSION_CAP_CENTS || 45),
    judgeModeAllowed: judgeMode,
  });

  const server = createOverruleHttpServer({
    store,
    scanner,
    billing,
    rates,
    overpay,
    remedy,
    judgeMode,
    publicDir: join(process.cwd(), 'public'),
    piiVaultTsPath: join(process.cwd(), 'src', 'privacy', 'pii-vault.ts'),
  });

  server.listen(port, host, () => {
    console.log(
      `[overrule] Server listening at http://${host}:${port} ` +
        `(Zcash: ${scanner.mode}, Overpay: ${overpay.isConfigured ? 'LIVE' : 'SIMULATED'}, JudgeMode: ${judgeMode})`,
    );
  });

  const shutdown = async () => {
    server.close();
    await scanner.close();
    store.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

main().catch((err) => {
  console.error('[overrule] Startup failed:', err);
  process.exit(1);
});
