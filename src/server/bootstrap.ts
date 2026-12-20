import { join, resolve } from 'node:path';
import type { Server } from 'node:http';
import { OverpayClient } from '../overpay/client.ts';
import { RemedyEngine } from '../overpay/remedy-engine.ts';
import { LiveZcashWatchScanner, OfflineWatchScanner } from '../zcash/watcher.ts';
import type { WatchOnlyScanner, ZcashNetworkName } from '../zcash/watcher.ts';
import { createOverruleHttpServer } from './app.ts';
import { BillingReconciler } from './billing.ts';
import { RateService } from './rates.ts';
import { loadOrCreateHmacSecret, OverruleStore } from './store.ts';

export interface OverruleApp {
  server: Server;
  scanner: WatchOnlyScanner;
  store: OverruleStore;
  overpayLive: boolean;
  judgeMode: boolean;
}

/** Wires the full application from `process.env`; shared by the local server and the Vercel function. */
export async function createAppFromEnv(dataDir: string): Promise<OverruleApp> {
  const network: ZcashNetworkName = process.env.ZCASH_NETWORK === 'mainnet' ? 'mainnet' : 'testnet';
  const lightwalletdUrl = process.env.LIGHTWALLETD_URL || 'https://testnet.zec.rocks:443';
  const ufvk = (process.env.MERCHANT_UFVK || '').trim();
  const birthdayHeight = Number(process.env.MERCHANT_BIRTHDAY_HEIGHT || 4_762_500);
  const requiredConfirmations = Math.max(1, Number(process.env.REQUIRED_CONFIRMATIONS || 1));
  const judgeMode = String(process.env.JUDGE_MODE ?? 'true').toLowerCase() !== 'false';

  const singleCaseUsdCents = Math.round(Number(process.env.SINGLE_CASE_USD || 0.4) * 100);
  const aidPack3UsdCents = Math.round(Number(process.env.AID_PACK_3_USD || 1.05) * 100);
  const testnetScale = Number(process.env.TESTNET_PRICE_SCALE || 0.1);

  const resolvedDataDir = resolve(process.cwd(), dataDir);
  const dbPath = join(resolvedDataDir, 'overrule.sqlite');
  const hmacSecret = loadOrCreateHmacSecret(resolvedDataDir, process.env.REFUND_SIGNING_SECRET);
  const store = new OverruleStore(dbPath, hmacSecret);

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
    Number(process.env.FALLBACK_ZEC_USD || 40),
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

  return { server, scanner, store, overpayLive: overpay.isConfigured, judgeMode };
}
