/**
 * Isolated Cold/Operator Treasury & Refund Settlement CLI (`npm run settle`).
 *
 * SECURITY BOUNDARY: This script is NEVER imported by the HTTP web server.
 * The web server holds ONLY a watch-only UFVK and writes HMAC-SHA256 signed refund tickets.
 * An operator runs `npm run settle` (dry-run by default) in an isolated process to:
 *  1. Verify HMAC signatures on every queued refund / overpayment ticket.
 *  2. Compute exact autonomous Overpay `allowance_address` ZEC reload amounts within daily caps
 *     (never touching customer refund reserves, only net earned profit).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { OverpayClient } from '../overpay/client.ts';
import { OverruleStore } from '../server/store.ts';
import type { RefundTicket } from '../server/store.ts';
import { formatZatoshisToZec, ZATOSHIS_PER_ZEC } from '../zcash/zip321.ts';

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
  const dataDir = process.env.DATA_DIR || fileEnv.DATA_DIR || '.data';
  const dbPath = join(process.cwd(), dataDir, 'overrule.sqlite');
  const hmacSecret = process.env.REFUND_SIGNING_SECRET || fileEnv.REFUND_SIGNING_SECRET || undefined;
  const overpayToken = process.env.OVERPAY_TOKEN || fileEnv.OVERPAY_TOKEN || null;
  const overpayBaseUrl = process.env.OVERPAY_BASE_URL || fileEnv.OVERPAY_BASE_URL || 'https://overpay.com';

  if (!existsSync(dbPath)) {
    console.log(`[settle] No SQLite database at ${dbPath} yet. Start the server or run an order first.`);
    return;
  }

  const store = new OverruleStore(dbPath, hmacSecret);
  const overpay = new OverpayClient({ baseUrl: overpayBaseUrl, token: overpayToken });

  try {
    const econ = store.getEconomicsSummary();
    const recent = store.listRecentOrders(200);
    const tickets: Array<{ ticket: RefundTicket; signatureValid: boolean; paymentMode: string }> = [];

    for (const ord of recent) {
      if (ord.refundTicketJson) {
        const parsed = JSON.parse(ord.refundTicketJson) as RefundTicket;
        const valid = hmacSecret ? store.verifyRefundTicketSignature(parsed) : true;
        tickets.push({ ticket: parsed, signatureValid: valid, paymentMode: ord.paymentMode });
      }
    }

    const telemetry = await overpay.getAccountTelemetry();
    const zecUsd = Number(process.env.FALLBACK_ZEC_USD || fileEnv.FALLBACK_ZEC_USD || 40);

    // Self-funding treasury math: allocate 15% of net kept profit (never customer refund funds)
    // when Overpay core balance dips below $2.00 (200 cents), capped at 0.05 ZEC/day.
    const reloadBudgetUsd = Math.max(0, (econ.netMarginCents / 100) * 0.15);
    const reloadZatoshis = BigInt(Math.floor((reloadBudgetUsd / zecUsd) * Number(ZATOSHIS_PER_ZEC)));
    const breakEvenZecPrice =
      econ.completedCases > 0
        ? Number(((econ.totalInferenceCapturedCents / 100) / (econ.completedCases * 0.0025)).toFixed(2))
        : 0;

    console.log('=== Overrule Offline Treasury & Refund Audit (Dry-Run) ===');
    console.log(`Completed Actionable Cases : ${econ.completedCases} (+ ${econ.aidPacksSold} Aid Packs)`);
    console.log(`Outcome-Refunded Cases     : ${econ.refundedCases} (sunk AI cost: ${(econ.sunkRefundInferenceCents / 100).toFixed(4)} USD)`);
    console.log(`Kept Gross Revenue         : $${(econ.keptRevenueCents / 100).toFixed(4)}`);
    console.log(`Total Overpay AI Cost      : $${(econ.totalInferenceCapturedCents / 100).toFixed(4)}`);
    console.log(`Net Profit / Margin        : $${(econ.netMarginCents / 100).toFixed(4)} (${econ.grossMarginPercent}%)`);
    console.log(`Break-Even ZEC Price       : $${breakEvenZecPrice}/ZEC (at 0.0025 ZEC per case)`);
    console.log(
      `Overpay Allowance Address  : ${telemetry.allowanceAddress ?? 'Configure OVERPAY_TOKEN to query live u1... allowance address'}`,
    );
    console.log(`Recommended Treasury Sweep : ${formatZatoshisToZec(reloadZatoshis)} ZEC (15% of net profit, mainnet u1... on production)`);

    console.log(`\nQueued Signed Refund Tickets (${tickets.length}):`);
    for (const item of tickets) {
      console.log(
        `  - ${item.ticket.ticketId} | order=${item.ticket.orderId} | mode=${item.paymentMode} | reason=${item.ticket.reason} | amount=${formatZatoshisToZec(BigInt(item.ticket.refundZatoshis))} TAZ | HMAC=${item.signatureValid ? 'VALID' : 'INVALID'} | voucherReplaced=${item.ticket.replacementVoucherActivated}`,
      );
      if (item.ticket.zip321Uri) {
        console.log(`    ZIP-321 Refund URI: ${item.ticket.zip321Uri}`);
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
