import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { extname, join, normalize } from 'node:path';
import type { OverpayClient } from '../overpay/client.ts';
import type { RemedyEngine, RemedyExecutionReport } from '../overpay/remedy-engine.ts';
import { scrubResidualServerSecrets } from '../privacy/pii-vault.ts';
import type { WatchOnlyScanner } from '../zcash/watcher.ts';
import { formatZatoshisToZec, isShieldedAddress, renderZip321QrSvg } from '../zcash/zip321.ts';
import type { BillingReconciler } from './billing.ts';
import { SAMPLE_CASE_PRESETS, VERIFIED_TESTNET_PROOFS } from './presets.ts';
import type { RateService } from './rates.ts';
import type { CaseCategory, OrderKind, OrderRecord, OverruleStore, UiLanguage } from './store.ts';

const MAX_BODY_BYTES = 65_536;
const VALID_CATEGORIES = new Set<CaseCategory>([
  'mfo_debt',
  'medical_bill',
  'workplace_penalty',
  'family_exit',
  'aid_pool',
]);
const VALID_LANGUAGES = new Set<UiLanguage>(['en', 'ru', 'kz']);

export interface AppDependencies {
  store: OverruleStore;
  scanner: WatchOnlyScanner;
  billing: BillingReconciler;
  rates: RateService;
  overpay: OverpayClient;
  remedy: RemedyEngine;
  judgeMode: boolean;
  publicDir: string;
  piiVaultTsPath: string;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) {
      throw Object.assign(new Error('Request payload exceeds 64 KB limit'), { statusCode: 413 });
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw Object.assign(new Error('JSON body must be an object'), { statusCode: 400 });
  }
  return parsed as Record<string, unknown>;
}

function serializeOrderForClient(
  order: OrderRecord,
  billing: BillingReconciler,
  qrSvg?: string,
  paymentsCount = 0,
) {
  const dueZatoshis =
    order.receivedZatoshis < order.priceZatoshis
      ? order.priceZatoshis - order.receivedZatoshis
      : 0n;
  const zip321Uri = billing.buildOrderPaymentUri(order);

  return {
    orderId: order.orderId,
    orderIndex: order.orderIndex,
    kind: order.kind,
    category: order.category,
    language: order.language,
    status: order.status,
    paymentMode: order.paymentMode,
    isSimulatedPayment: order.paymentMode === 'judge_simulated',
    shieldedAddress: order.shieldedAddress,
    expectedMemo: order.expectedMemo,
    zip321Uri,
    qrSvg: qrSvg ?? null,
    priceUsdCents: order.priceUsdCents,
    priceUsdFormatted: `$${(order.priceUsdCents / 100).toFixed(2)}`,
    priceKzt: order.priceKzt,
    priceZatoshis: order.priceZatoshis.toString(),
    priceZec: formatZatoshisToZec(order.priceZatoshis),
    receivedZatoshis: order.receivedZatoshis.toString(),
    receivedZec: formatZatoshisToZec(order.receivedZatoshis),
    dueZatoshis: dueZatoshis.toString(),
    dueZec: formatZatoshisToZec(dueZatoshis),
    overpaidZatoshis: order.overpaidZatoshis.toString(),
    overpaidZec: formatZatoshisToZec(order.overpaidZatoshis),
    piiRedactedCount: order.piiRedactedCount,
    primaryTxid: order.primaryTxid,
    explorerUrl:
      order.primaryTxid && !order.primaryTxid.startsWith('SIMULATED_')
        ? `https://testnet.zecblock.com/tx/${order.primaryTxid}`
        : null,
    minedHeight: order.minedHeight,
    confirmations: order.confirmations,
    paymentsCount,
    reorgAlert: order.reorgAlert,
    inferenceMode: order.inferenceMode,
    isSimulatedInference: order.inferenceMode === 'judge_simulated',
    overpaySessionId: order.overpaySessionId,
    overpayDrafterOrderId: order.overpayDrafterOrderId,
    overpayAuditorOrderId: order.overpayAuditorOrderId,
    authorizedCents: order.authorizedCents,
    capturedCents: order.capturedCents,
    releasedCents: order.releasedCents,
    groundedFindingsCount: order.groundedFindingsCount,
    outcomeVerdict: order.outcomeVerdict,
    refundTicket: order.refundTicketJson ? JSON.parse(order.refundTicketJson) : null,
    createdAt: order.createdAt,
    expiresAt: order.expiresAt,
    paidAt: order.paidAt,
    completedAt: order.completedAt,
  };
}

export function createOverruleHttpServer(deps: AppDependencies): Server {
  // Ephemeral RAM-only vault for redacted inputs awaiting payment; purged immediately after inference!
  const ephemeralRedactedDocs = new Map<string, { text: string; expiresAt: number }>();
  // Short-lived RAM cache (15 min) of placeholder-only completed reports so page reloads don't lose results
  const ephemeralPlaceholderReports = new Map<string, { report: RemedyExecutionReport; expiresAt: number }>();

  let lastChainPollAt = 0;
  let chainPollInFlight: Promise<unknown> | null = null;
  const compiledPiiVaultJs = stripTypeScriptTypes(readFileSync(deps.piiVaultTsPath, 'utf8'));

  function sweepEphemeralMemory(): void {
    const now = Date.now();
    for (const [k, v] of ephemeralRedactedDocs) {
      if (v.expiresAt <= now) ephemeralRedactedDocs.delete(k);
    }
    for (const [k, v] of ephemeralPlaceholderReports) {
      if (v.expiresAt <= now) ephemeralPlaceholderReports.delete(k);
    }
  }

  async function maybePollChain(force = false): Promise<void> {
    if (deps.scanner.mode !== 'live-lightwalletd') return;
    const now = Date.now();
    if (!force && now - lastChainPollAt < 4_500) return;
    if (chainPollInFlight) {
      await chainPollInFlight;
      return;
    }
    lastChainPollAt = now;
    chainPollInFlight = deps.billing
      .pollAndReconcile()
      .catch(() => null)
      .finally(() => {
        chainPollInFlight = null;
      });
    await chainPollInFlight;
  }

  return createServer(async (req, res) => {
    try {
      sweepEphemeralMemory();
      const method = req.method || 'GET';
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = url.pathname;

      // 1. Shared Browser ES Module for Client-Side Reversible PII Vault
      if (method === 'GET' && pathname === '/vendor/pii-vault.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-cache',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(compiledPiiVaultJs);
        return;
      }

      // 2. Bootstrap endpoint: modes, live rates, pricing, Overpay models, presets, real testnet proofs
      if (method === 'GET' && pathname === '/api/bootstrap') {
        const [rates, tip, rateCard] = await Promise.all([
          deps.rates.getRates(),
          deps.scanner.getChainTip().catch(() => ({ height: 4_763_969, hash: null })),
          deps.overpay.getInferenceRateCard(),
        ]);
        const catalog = deps.billing.getCatalogPricing(rates);

        sendJson(res, 200, {
          app: 'Overrule',
          version: '1.0.0',
          network: deps.scanner.network,
          zcashWatchMode: deps.scanner.mode,
          zcashLive: deps.scanner.mode === 'live-lightwalletd',
          overpayLive: deps.overpay.isConfigured,
          judgeMode: deps.judgeMode,
          chainTipHeight: tip.height,
          rates,
          catalog: {
            testnetScale: catalog.testnetScale,
            single_case: {
              listUsdCents: catalog.single_case.listUsdCents,
              listUsd: `$${(catalog.single_case.listUsdCents / 100).toFixed(2)}`,
              listKzt: catalog.single_case.listKzt,
              testnetZatoshis: catalog.single_case.testnetZatoshis.toString(),
              testnetZec: formatZatoshisToZec(catalog.single_case.testnetZatoshis),
            },
            aid_pack_3: {
              listUsdCents: catalog.aid_pack_3.listUsdCents,
              listUsd: `$${(catalog.aid_pack_3.listUsdCents / 100).toFixed(2)}`,
              listKzt: catalog.aid_pack_3.listKzt,
              testnetZatoshis: catalog.aid_pack_3.testnetZatoshis.toString(),
              testnetZec: formatZatoshisToZec(catalog.aid_pack_3.testnetZatoshis),
            },
          },
          overpayRateCard: rateCard,
          presets: SAMPLE_CASE_PRESETS,
          verifiedTestnetProofs: VERIFIED_TESTNET_PROOFS,
        });
        return;
      }

      // 3. Create Shielded Zcash Order (single_case or 3-voucher aid_pack_3)
      if (method === 'POST' && pathname === '/api/orders') {
        const body = await readJsonBody(req);
        const kind: OrderKind = body.kind === 'aid_pack_3' ? 'aid_pack_3' : 'single_case';
        const rawCategory = String(body.category || (kind === 'aid_pack_3' ? 'aid_pool' : 'mfo_debt')) as CaseCategory;
        const category: CaseCategory = VALID_CATEGORIES.has(rawCategory) ? rawCategory : 'mfo_debt';
        const rawLang = String(body.language || 'ru') as UiLanguage;
        const language: UiLanguage = VALID_LANGUAGES.has(rawLang) ? rawLang : 'ru';
        const piiRedactedCount = Math.max(0, Math.min(500, Number(body.piiRedactedCount ?? 0)));

        const refundShieldedAddress =
          typeof body.refundShieldedAddress === 'string' && body.refundShieldedAddress.trim().length > 0
            ? body.refundShieldedAddress.trim()
            : null;
        if (refundShieldedAddress && !isShieldedAddress(refundShieldedAddress, deps.scanner.network)) {
          sendJson(res, 400, {
            error: 'invalid_refund_address',
            message: `Refund address must be a shielded ${deps.scanner.network} address (utest1... / ztestsapling1...). Transparent addresses are refused to prevent de-shielding.`,
          });
          return;
        }

        const refundVoucherHash =
          typeof body.refundVoucherHash === 'string' && /^[0-9a-f]{64}$/.test(body.refundVoucherHash)
            ? body.refundVoucherHash
            : null;

        let redactedText = '';
        let aidPackTokenHashes: string[] | undefined;

        if (kind === 'single_case') {
          redactedText = typeof body.redactedText === 'string' ? body.redactedText.trim() : '';
          if (redactedText.length < 20 || redactedText.length > 24_000) {
            sendJson(res, 400, {
              error: 'invalid_document_length',
              message: 'Redacted document text must be between 20 and 24,000 characters.',
            });
            return;
          }
          // Defense-in-depth scrub before storing even in ephemeral RAM
          redactedText = scrubResidualServerSecrets(redactedText).cleanText;
        } else {
          if (!Array.isArray(body.aidPackTokenHashes) || body.aidPackTokenHashes.length !== 3) {
            sendJson(res, 400, {
              error: 'invalid_voucher_commitments',
              message: 'Aid Pack requires exactly 3 client-generated SHA-256 token commitments.',
            });
            return;
          }
          aidPackTokenHashes = body.aidPackTokenHashes.map((h) => String(h).trim().toLowerCase());
          if (
            aidPackTokenHashes.some((h) => !/^[0-9a-f]{64}$/.test(h)) ||
            new Set(aidPackTokenHashes).size !== 3
          ) {
            sendJson(res, 400, {
              error: 'invalid_voucher_commitments',
              message: 'Each voucher commitment must be a unique 64-character hex SHA-256 digest.',
            });
            return;
          }
        }

        const rates = await deps.rates.getRates();
        const created = await deps.billing.createZcashOrder({
          kind,
          category,
          language,
          rates,
          piiRedactedCount,
          refundShieldedAddress,
          refundVoucherHash,
          aidPackTokenHashes,
        });

        if (kind === 'single_case') {
          ephemeralRedactedDocs.set(created.order.orderId, {
            text: redactedText,
            expiresAt: Date.now() + 25 * 60 * 1000,
          });
        }

        const qrSvg = await renderZip321QrSvg(created.zip321Uri);
        sendJson(res, 201, {
          order: serializeOrderForClient(created.order, deps.billing, qrSvg, 0),
        });
        return;
      }

      // 4. Redeem Anonymous Group Aid Voucher (Zero wallet required for beneficiary!)
      if (method === 'POST' && pathname === '/api/orders/redeem-voucher') {
        const body = await readJsonBody(req);
        const voucherCode = typeof body.voucherCode === 'string' ? body.voucherCode.trim() : '';
        if (voucherCode.length < 8 || voucherCode.length > 128) {
          sendJson(res, 400, { error: 'invalid_voucher', message: 'Enter a valid Overrule Aid Voucher code.' });
          return;
        }
        const redactedTextRaw = typeof body.redactedText === 'string' ? body.redactedText.trim() : '';
        if (redactedTextRaw.length < 20 || redactedTextRaw.length > 24_000) {
          sendJson(res, 400, {
            error: 'invalid_document_length',
            message: 'Redacted document text must be between 20 and 24,000 characters.',
          });
          return;
        }
        const rawCategory = String(body.category || 'mfo_debt') as CaseCategory;
        const category: CaseCategory = VALID_CATEGORIES.has(rawCategory) ? rawCategory : 'mfo_debt';
        const rawLang = String(body.language || 'ru') as UiLanguage;
        const language: UiLanguage = VALID_LANGUAGES.has(rawLang) ? rawLang : 'ru';
        const piiRedactedCount = Math.max(0, Math.min(500, Number(body.piiRedactedCount ?? 0)));
        const refundVoucherHash =
          typeof body.refundVoucherHash === 'string' && /^[0-9a-f]{64}$/.test(body.refundVoucherHash)
            ? body.refundVoucherHash
            : null;

        const rates = await deps.rates.getRates();
        const created = await deps.billing.createZcashOrder({
          kind: 'single_case',
          category,
          language,
          rates,
          piiRedactedCount,
          refundVoucherHash,
        });

        const redeemed = deps.store.redeemAidVoucherForOrder(voucherCode, created.order.orderId);
        if (!redeemed) {
          sendJson(res, 402, {
            error: 'voucher_invalid_or_used',
            message: 'This Aid Voucher is invalid, not yet funded on Zcash, or has already been redeemed.',
          });
          return;
        }

        ephemeralRedactedDocs.set(created.order.orderId, {
          text: scrubResidualServerSecrets(redactedTextRaw).cleanText,
          expiresAt: Date.now() + 25 * 60 * 1000,
        });

        const updated = deps.store.getOrder(created.order.orderId)!;
        sendJson(res, 201, {
          order: serializeOrderForClient(updated, deps.billing),
        });
        return;
      }

      // 5. Order Status Poll (triggers watch-only Zcash scan when order is pending)
      const orderMatch = pathname.match(/^\/api\/orders\/([A-Za-z0-9_-]+)$/);
      if (method === 'GET' && orderMatch) {
        const orderId = orderMatch[1]!;
        let order = deps.store.getOrder(orderId);
        if (!order) {
          sendJson(res, 404, { error: 'order_not_found', message: 'Order not found.' });
          return;
        }

        if (
          order.paymentMode === 'zcash_testnet' &&
          (order.status === 'awaiting_payment' ||
            order.status === 'seen_mempool' ||
            order.status === 'partially_paid')
        ) {
          await maybePollChain(url.searchParams.get('force') === '1');
          order = deps.store.getOrder(orderId)!;
        }

        const payments = deps.store.getPaymentsForOrder(orderId);
        const qrSvg = await renderZip321QrSvg(deps.billing.buildOrderPaymentUri(order));
        const cachedReport = ephemeralPlaceholderReports.get(orderId)?.report ?? null;

        sendJson(res, 200, {
          order: serializeOrderForClient(order, deps.billing, qrSvg, payments.length),
          observedPayments: payments.map((p) => ({
            txid: p.txid,
            outputIndex: p.outputIndex,
            amountZec: formatZatoshisToZec(p.amountZatoshis),
            matchedBy: p.matchedBy,
            minedHeight: p.minedHeight,
            confirmations: p.confirmations,
            status: p.status,
          })),
          report: cachedReport,
        });
        return;
      }

      // 6. Explicit Judge Mode Simulated Payment (Strictly disabled when JUDGE_MODE=false!)
      const simMatch = pathname.match(/^\/api\/orders\/([A-Za-z0-9_-]+)\/simulate-pay$/);
      if (method === 'POST' && simMatch) {
        if (!deps.judgeMode) {
          sendJson(res, 403, {
            error: 'judge_mode_disabled',
            message: 'Simulated payments are disabled when JUDGE_MODE=false.',
          });
          return;
        }
        const orderId = simMatch[1]!;
        const order = deps.store.getOrder(orderId);
        if (!order) {
          sendJson(res, 404, { error: 'order_not_found', message: 'Order not found.' });
          return;
        }
        try {
          const updated = deps.store.simulateJudgePayment(orderId);
          sendJson(res, 200, {
            order: serializeOrderForClient(updated, deps.billing),
          });
        } catch (err) {
          sendJson(res, 410, {
            error: 'order_expired',
            message: err instanceof Error ? err.message : 'Order cannot be simulated',
          });
        }
        return;
      }

      // 7. Execute 2-Pass Overpay Inference + Deterministic Quote Verification + Outcome Guarantee
      const execMatch = pathname.match(/^\/api\/orders\/([A-Za-z0-9_-]+)\/execute$/);
      if (method === 'POST' && execMatch) {
        const orderId = execMatch[1]!;
        let order = deps.store.getOrder(orderId);
        if (!order) {
          sendJson(res, 404, { error: 'order_not_found', message: 'Order not found.' });
          return;
        }
        if (order.kind === 'aid_pack_3') {
          sendJson(res, 400, {
            error: 'aid_pack_not_executable',
            message: 'Aid Pack orders mint anonymous vouchers; redeem an individual voucher to run a case.',
          });
          return;
        }

        // Return cached report idempotently if already completed/refunded
        if (order.status === 'completed' || order.status === 'refunded_no_finding') {
          const cached = ephemeralPlaceholderReports.get(orderId)?.report ?? null;
          sendJson(res, 200, {
            order: serializeOrderForClient(order, deps.billing),
            report: cached,
            ephemeralPurged: true,
          });
          return;
        }

        // Recheck live chain once if awaiting payment
        if (order.paymentMode === 'zcash_testnet' && order.status !== 'paid') {
          await maybePollChain(true);
          order = deps.store.getOrder(orderId)!;
        }

        if (order.status !== 'paid') {
          sendJson(res, 402, {
            error: 'payment_required',
            status: order.status,
            dueZec: formatZatoshisToZec(
              order.receivedZatoshis < order.priceZatoshis ? order.priceZatoshis - order.receivedZatoshis : order.priceZatoshis,
            ),
            message:
              order.status === 'partially_paid'
                ? 'Order is partially paid. Please complete the remaining ZEC balance shown in the QR.'
                : 'Order must be confirmed paid before running Overpay AI analysis.',
          });
          return;
        }

        const locked = deps.store.tryAcquireProcessingLock(orderId);
        if (!locked) {
          sendJson(res, 409, {
            error: 'execution_in_progress',
            message: 'Inference is already running for this order.',
          });
          return;
        }

        const docHolder = ephemeralRedactedDocs.get(orderId);
        ephemeralRedactedDocs.delete(orderId); // Purge prompt immediately from waiting vault!

        if (!docHolder) {
          const refundUri = deps.billing.buildRefundZip321Uri(
            order.orderId,
            order.receivedZatoshis > 0n ? order.receivedZatoshis : order.priceZatoshis,
            order.refundShieldedAddress,
          );
          const refunded = deps.store.refundOrderOnFailedOutcome({
            orderId,
            reason: 'upstream_inference_failed',
            inferenceMode: deps.overpay.isConfigured ? 'overpay_live' : 'judge_simulated',
            overpaySessionId: null,
            drafterOrderId: null,
            auditorOrderId: null,
            authorizedCents: 0,
            capturedCents: 0,
            releasedCents: 0,
            zip321RefundUri: refundUri,
          });
          sendJson(res, 410, {
            error: 'ephemeral_ram_expired',
            message: 'Ephemeral RAM buffer expired; automatic refund & replacement voucher unlocked.',
            order: serializeOrderForClient(refunded.order, deps.billing),
          });
          return;
        }

        try {
          const report = await deps.remedy.executeTwoPassRemedy({
            orderId: order.orderId,
            category: order.category,
            language: order.language,
            redactedDocumentText: docHolder.text,
          });

          let finalOrder: OrderRecord;
          if (report.outcomeVerdict === 'NO_ACTIONABLE_CLAIM' || report.findings.length === 0) {
            const refundUri = deps.billing.buildRefundZip321Uri(
              order.orderId,
              order.receivedZatoshis > 0n ? order.receivedZatoshis : order.priceZatoshis,
              order.refundShieldedAddress,
            );
            const refunded = deps.store.refundOrderOnFailedOutcome({
              orderId: order.orderId,
              reason: 'no_grounded_finding',
              inferenceMode: report.inferenceMode,
              overpaySessionId: report.overpaySessionId,
              drafterOrderId: report.drafterOrderId,
              auditorOrderId: report.auditorOrderId,
              authorizedCents: report.authorizedCents,
              capturedCents: report.capturedCents,
              releasedCents: report.releasedCents,
              zip321RefundUri: refundUri,
            });
            finalOrder = refunded.order;
          } else {
            finalOrder = deps.store.completeOrderActionable({
              orderId: order.orderId,
              inferenceMode: report.inferenceMode,
              overpaySessionId: report.overpaySessionId,
              drafterOrderId: report.drafterOrderId,
              auditorOrderId: report.auditorOrderId,
              authorizedCents: report.authorizedCents,
              capturedCents: report.capturedCents,
              releasedCents: report.releasedCents,
              groundedFindingsCount: report.findings.length,
            });
          }

          ephemeralPlaceholderReports.set(order.orderId, {
            report,
            expiresAt: Date.now() + 15 * 60 * 1000,
          });

          sendJson(res, 200, {
            order: serializeOrderForClient(finalOrder, deps.billing),
            report,
            ephemeralPurged: true,
          });
          return;
        } catch (err) {
          // Upstream Overpay failure -> Never strand customer funds! Trigger automatic refund & replacement voucher!
          const refundUri = deps.billing.buildRefundZip321Uri(
            order.orderId,
            order.receivedZatoshis > 0n ? order.receivedZatoshis : order.priceZatoshis,
            order.refundShieldedAddress,
          );
          const refunded = deps.store.refundOrderOnFailedOutcome({
            orderId: order.orderId,
            reason: 'upstream_inference_failed',
            inferenceMode: deps.overpay.isConfigured ? 'overpay_live' : 'judge_simulated',
            overpaySessionId: null,
            drafterOrderId: null,
            auditorOrderId: null,
            authorizedCents: 0,
            capturedCents: 0,
            releasedCents: 0,
            zip321RefundUri: refundUri,
          });
          sendJson(res, 502, {
            error: 'overpay_inference_failed',
            message:
              err instanceof Error
                ? `${err.message} — Automatic Outcome Guarantee refund & replacement voucher unlocked.`
                : 'Inference failed; automatic refund unlocked.',
            order: serializeOrderForClient(refunded.order, deps.billing),
          });
          return;
        }
      }

      // 8. Live Unit Economics, P&L Ledger & Overpay Allowance Telemetry
      if (method === 'GET' && pathname === '/api/economics') {
        const [summary, recent, rateCard, telemetry, rates] = await Promise.all([
          Promise.resolve(deps.store.getEconomicsSummary()),
          Promise.resolve(deps.store.listRecentOrders(25)),
          deps.overpay.getInferenceRateCard(),
          deps.overpay.getAccountTelemetry(),
          deps.rates.getRates(),
        ]);

        sendJson(res, 200, {
          summary,
          rates,
          overpayTelemetry: telemetry,
          overpayRateCard: rateCard,
          recentLedger: recent.map((o) => ({
            orderId: o.orderId,
            kind: o.kind,
            category: o.category,
            status: o.status,
            paymentMode: o.paymentMode,
            isSimulatedPayment: o.paymentMode === 'judge_simulated',
            inferenceMode: o.inferenceMode,
            isSimulatedInference: o.inferenceMode === 'judge_simulated',
            priceUsdCents: o.priceUsdCents,
            capturedCents: o.capturedCents,
            netMarginCents:
              o.status === 'completed'
                ? Number(((o.paymentMode === 'aid_voucher' ? 0 : o.priceUsdCents) - o.capturedCents).toFixed(4))
                : o.status === 'refunded_no_finding'
                  ? Number((-o.capturedCents).toFixed(4))
                  : 0,
            piiRedactedCount: o.piiRedactedCount,
            groundedFindingsCount: o.groundedFindingsCount,
            primaryTxid: o.primaryTxid,
            createdAt: o.createdAt,
          })),
        });
        return;
      }

      // 9. Static Frontend Assets (`public/`)
      if (method === 'GET') {
        const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const safePath = normalize(join(deps.publicDir, relPath));
        if (!safePath.startsWith(normalize(deps.publicDir)) || !existsSync(safePath)) {
          sendJson(res, 404, { error: 'not_found', message: 'Not found' });
          return;
        }
        const ext = extname(safePath).toLowerCase();
        const mime =
          ext === '.html'
            ? 'text/html; charset=utf-8'
            : ext === '.css'
              ? 'text/css; charset=utf-8'
              : ext === '.js'
                ? 'application/javascript; charset=utf-8'
                : ext === '.svg'
                  ? 'image/svg+xml'
                  : 'application/octet-stream';
        const content = readFileSync(safePath);
        res.writeHead(200, {
          'Content-Type': mime,
          'Cache-Control': 'no-cache',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          'X-Frame-Options': 'DENY',
        });
        res.end(content);
        return;
      }

      sendJson(res, 405, { error: 'method_not_allowed', message: 'Method not allowed' });
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'statusCode' in err && typeof err.statusCode === 'number'
          ? err.statusCode
          : 500;
      sendJson(res, code, {
        error: 'server_error',
        message: err instanceof Error ? err.message : 'Unexpected error',
      });
    }
  });
}
