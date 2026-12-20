/**
 * Isolated Cold/Operator Treasury & Refund Settlement CLI (`npm run settle`).
 *
 * SECURITY BOUNDARY: This script is NEVER imported by the HTTP web server.
 * The web server holds ONLY a watch-only UFVK and writes HMAC-SHA256 signed refund tickets.
 * Note on Trust Model: Because the web server signs refund tickets with `REFUND_SIGNING_SECRET`
 * (or `.data/refund-hmac.key`), HMAC verification detects accidental/SQLite-injection tampering
 * and enforces strict operator dry-run review + hard ZEC payout caps before any cold spend.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { OverpayClient } from '../overpay/client.ts';
import { loadOrCreateHmacSecret, OverruleStore } from '../server/store.ts';
import type { RefundTicket } from '../server/store.ts';
import { formatZatoshisToZec, ZATOSHIS_PER_ZEC } from '../zcash/zip321.ts';

const MAX_DAILY_RELOAD_ZATOSHIS = 5_000_000n; // 0.05 ZEC hard daily treasury sweep cap

function loadDotEnv(): Record<string, string> {
  const envPath = join(process.cwd(), '.env');
  const out: Record<string, string> = {};
  if (!existsSync(envPath)) return out;
  for (const line of readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
  }
  return out;
}

async function main(): Promise<void> {
  const fileEnv = loadDotEnv();
  const dataDirName = process.env.DATA_DIR || fileEnv.DATA_DIR || '.data';
  const resolvedDataDir = join(process.cwd(), dataDirName);
  const dbPath = join(resolvedDataDir, 'overrule.sqlite');
  const envSecret = process.env.REFUND_SIGNING_SECRET || fileEnv.REFUND_SIGNING_SECRET || undefined;
  const overpayToken = process.env.OVERPAY_TOKEN || fileEnv.OVERPAY_TOKEN || null;
  const overpayBaseUrl = process.env.OVERPAY_BASE_URL || fileEnv.OVERPAY_BASE_URL || 'https://overpay.com';

  if (!existsSync(dbPath)) {
    console.log(`[settle] No SQLite database at ${dbPath} yet. Start the server or run an order first.`);
    return;
  }

  const hmacSecret = loadOrCreateHmacSecret(resolvedDataDir, envSecret);
  const store = new OverruleStore(dbPath, hmacSecret);
  const overpay = new OverpayClient({ baseUrl: overpayBaseUrl, token: overpayToken });

  try {
    const econ = store.getEconomicsSummary();
    const recent = store.listRecentOrders(500);
    const zecRefundTickets: Array<{ ticket: RefundTicket; signatureValid: boolean; paymentMode: string }> = [];
    const voucherOnlyTickets: Array<{ ticket: RefundTicket; signatureValid: boolean; paymentMode: string }> = [];

    for (const ord of recent) {
      if (ord.refundTicketJson) {
        const parsed = JSON.parse(ord.refundTicketJson) as RefundTicket;
        // Fail closed: always cryptographically verify HMAC-SHA256 signature (never default to true!)
        const valid = store.verifyRefundTicketSignature(parsed);
        if (BigInt(parsed.refundZatoshis) > 0n) {
          zecRefundTickets.push({ ticket: parsed, signatureValid: valid, paymentMode: ord.paymentMode });
        } else {
          voucherOnlyTickets.push({ ticket: parsed, signatureValid: valid, paymentMode: ord.paymentMode });
        }
      }
    }

    const telemetry = await overpay.getAccountTelemetry();
    const zecUsd = Number(process.env.FALLBACK_ZEC_USD || fileEnv.FALLBACK_ZEC_USD || 650);

    // Self-funding treasury math: strictly computed ONLY from LIVE non-simulated Zcash revenue (`liveNetMarginCents` & `liveKeptZatoshis`).
    // Judge Mode simulated orders NEVER inflate treasury reload sweeps!
    const liveKeptZats = BigInt(econ.liveKeptZatoshis);
    const liveReloadUsd = Math.max(0, (econ.liveNetMarginCents / 100) * 0.15);
    const rawReloadZats = BigInt(Math.floor((liveReloadUsd / zecUsd) * Number(ZATOSHIS_PER_ZEC)));
    const cappedByReserve = rawReloadZats <= liveKeptZats ? rawReloadZats : liveKeptZats;
    const reloadZatoshis =
      cappedByReserve <= MAX_DAILY_RELOAD_ZATOSHIS ? cappedByReserve : MAX_DAILY_RELOAD_ZATOSHIS;

    // Break-even ZEC price derived from actual live ZEC received vs live Overpay AI spend (or modeled $0.40 = 0.01 ZEC @ $40/ZEC)
    const liveZecReceived = Number(liveKeptZats) / Number(ZATOSHIS_PER_ZEC);
    const breakEvenZecPrice =
      liveZecReceived > 0 && econ.liveInferenceCapturedCents > 0
        ? Number(((econ.liveInferenceCapturedCents / 100) / liveZecReceived).toFixed(2))
        : econ.completedCases > 0 && econ.totalInferenceCapturedCents > 0
          ? Number(((econ.totalInferenceCapturedCents / 100) / (econ.completedCases * 0.01)).toFixed(2))
          : 0;

    console.log('=== Overrule Offline Treasury & Refund Audit (Dry-Run) ===');
    console.log(
      `Orders Breakdown           : ${econ.liveZcashOrdersCount} live Zcash | ${econ.simulatedOrdersCount} Judge-Mode SIMULATED`,
    );
    console.log(`Completed Actionable Cases : ${econ.completedCases} (+ ${econ.aidPacksSold} Aid Packs)`);
    console.log(
      `Outcome-Refunded Cases     : ${econ.refundedCases} (sunk AI cost: $${(econ.sunkRefundInferenceCents / 100).toFixed(4)})`,
    );
    console.log(
      `All-Mode P&L (incl. Sim)   : Kept $${(econ.keptRevenueCents / 100).toFixed(4)} | AI Cost $${(econ.totalInferenceCapturedCents / 100).toFixed(4)} | Net $${(econ.netMarginCents / 100).toFixed(4)} (${econ.grossMarginPercent}%)`,
    );
    console.log(
      `Live-Only Zcash P&L        : Kept $${(econ.liveKeptRevenueCents / 100).toFixed(4)} (${formatZatoshisToZec(liveKeptZats)} TAZ) | Live AI Cost $${(econ.liveInferenceCapturedCents / 100).toFixed(4)} | Live Net $${(econ.liveNetMarginCents / 100).toFixed(4)}`,
    );
    console.log(`Break-Even ZEC Price       : $${breakEvenZecPrice}/ZEC`);
    console.log(
      `Overpay Allowance Address  : ${telemetry.allowanceAddress ?? 'Configure OVERPAY_TOKEN to query live u1... allowance address'}`,
    );
    console.log(
      `Recommended Treasury Sweep : ${formatZatoshisToZec(reloadZatoshis)} ZEC (15% of LIVE net profit only; simulated orders excluded)`,
    );

    console.log(`\nQueued On-Chain ZEC Refund Tickets (${zecRefundTickets.length}):`);
    for (const item of zecRefundTickets) {
      console.log(
        `  - ${item.ticket.ticketId} | order=${item.ticket.orderId} | mode=${item.paymentMode} | reason=${item.ticket.reason} | amount=${formatZatoshisToZec(BigInt(item.ticket.refundZatoshis))} TAZ | HMAC=${item.signatureValid ? 'VALID' : 'INVALID (DO NOT PAY!)'}`,
      );
      if (item.ticket.zip321Uri) {
        console.log(`    ZIP-321 Refund URI: ${item.ticket.zip321Uri}`);
      }
    }

    if (voucherOnlyTickets.length > 0) {
      console.log(`\nZero-ZEC Replacement Voucher Refund Records (${voucherOnlyTickets.length} — no on-chain spend):`);
      for (const item of voucherOnlyTickets) {
        console.log(
          `  - ${item.ticket.ticketId} | order=${item.ticket.orderId} | mode=${item.paymentMode} | reason=${item.ticket.reason} | HMAC=${item.signatureValid ? 'VALID' : 'INVALID'} | voucherReplaced=${item.ticket.replacementVoucherActivated}`,
        );
      }
    }
  } finally {
    store.close();
  }
}

main().catch((err) => {
  console.error('[settle] Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
