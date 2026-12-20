import { randomBytes } from 'node:crypto';
import type { ChainScanSnapshot, WatchOnlyScanner } from '../zcash/watcher.ts';
import { buildZip321Uri, isShieldedAddress, ZATOSHIS_PER_ZEC } from '../zcash/zip321.ts';
import type { CaseCategory, OrderKind, OrderRecord, OverruleStore, UiLanguage } from './store.ts';

export interface ExchangeRates {
  zecUsd: number;
  usdKzt: number;
  zecKzt: number;
  source: 'coingecko_live' | 'fallback_configured';
  fetchedAt: string;
}

export interface ReconciliationReport {
  chainTipHeight: number;
  reorgDetected: boolean;
  matchedOutputs: number;
  rejectedReplays: number;
  orphanedByReorg: number;
  touchedOrders: string[];
}

/** Converts USD cents to integer zatoshis using pure BigInt integer math (zero IEEE-754 float drift, rounded up to 100 zatoshis). */
export function quoteUsdCentsToZatoshis(
  usdCents: number,
  zecUsdRate: number,
  testnetScale = 0.1,
): bigint {
  if (zecUsdRate <= 0) throw new RangeError('ZEC/USD rate must be positive');
  const centsBig = BigInt(Math.round(usdCents));
  const scaleMicro = BigInt(Math.round(testnetScale * 1_000_000));
  const rateMicroUsd = BigInt(Math.round(zecUsdRate * 1_000_000));
  // Effective USD = (centsBig / 100) * (scaleMicro / 1e6); Zatoshis = Effective USD * 1e8 / (rateMicroUsd / 1e6)
  // Canceling 1e6 and 100 into 1e8 cleanly: zatoshis = (centsBig * scaleMicro * 1_000_000n) / rateMicroUsd
  const numerator = centsBig * scaleMicro * 1_000_000n;
  const denominator = rateMicroUsd;
  const exactZats = (numerator + denominator - 1n) / denominator;
  const roundedHundreds = ((exactZats + 99n) / 100n) * 100n;
  return roundedHundreds < 10_000n ? 10_000n : roundedHundreds;
}

export class BillingReconciler {
  readonly #store: OverruleStore;
  readonly #scanner: WatchOnlyScanner;
  readonly #requiredConfirmations: number;
  readonly #singleCaseUsdCents: number;
  readonly #aidPack3UsdCents: number;
  readonly #testnetScale: number;

  constructor(params: {
    store: OverruleStore;
    scanner: WatchOnlyScanner;
    requiredConfirmations?: number;
    singleCaseUsdCents?: number;
    aidPack3UsdCents?: number;
    testnetScale?: number;
  }) {
    this.#store = params.store;
    this.#scanner = params.scanner;
    this.#requiredConfirmations = Math.max(1, params.requiredConfirmations ?? 1);
    this.#singleCaseUsdCents = params.singleCaseUsdCents ?? 40;
    this.#aidPack3UsdCents = params.aidPack3UsdCents ?? 105;
    this.#testnetScale = params.testnetScale ?? 0.1;
  }

  getCatalogPricing(rates: ExchangeRates) {
    const singleZats = quoteUsdCentsToZatoshis(this.#singleCaseUsdCents, rates.zecUsd, this.#testnetScale);
    const packZats = quoteUsdCentsToZatoshis(this.#aidPack3UsdCents, rates.zecUsd, this.#testnetScale);
    return {
      testnetScale: this.#testnetScale,
      single_case: {
        listUsdCents: this.#singleCaseUsdCents,
        listKzt: Math.round((this.#singleCaseUsdCents / 100) * rates.usdKzt),
        testnetZatoshis: singleZats,
      },
      aid_pack_3: {
        listUsdCents: this.#aidPack3UsdCents,
        listKzt: Math.round((this.#aidPack3UsdCents / 100) * rates.usdKzt),
        testnetZatoshis: packZats,
      },
    };
  }

  async createZcashOrder(params: {
    kind: OrderKind;
    category: CaseCategory;
    language: UiLanguage;
    rates: ExchangeRates;
    piiRedactedCount: number;
    refundShieldedAddress?: string | null;
    refundVoucherHash?: string | null;
    aidPackTokenHashes?: string[];
    ttlSeconds?: number;
  }): Promise<{ order: OrderRecord; zip321Uri: string; remainingDueZatoshis: bigint }> {
    if (params.refundShieldedAddress) {
      if (!isShieldedAddress(params.refundShieldedAddress, this.#scanner.network)) {
        throw new Error(
          `Refund address must be a shielded ${this.#scanner.network} address (transparent addresses rejected to protect privacy)`,
        );
      }
    }

    const catalog = this.getCatalogPricing(params.rates);
    const tier = params.kind === 'aid_pack_3' ? catalog.aid_pack_3 : catalog.single_case;
    const orderIndex = this.#store.allocateOrderIndex();
    const orderId = `ord_${randomBytes(6).toString('hex')}`;
    const shieldedAddress = await this.#scanner.deriveOrderAddress(orderIndex);
    const expectedMemo = `OVERRULE:${orderId}`;

    const order = this.#store.createOrder({
      orderId,
      orderIndex,
      kind: params.kind,
      category: params.category,
      language: params.language,
      paymentMode: 'zcash_testnet',
      shieldedAddress,
      expectedMemo,
      priceUsdCents: tier.listUsdCents,
      priceKzt: tier.listKzt,
      priceZatoshis: tier.testnetZatoshis,
      zecUsdRate: params.rates.zecUsd,
      usdKztRate: params.rates.usdKzt,
      piiRedactedCount: params.piiRedactedCount,
      refundShieldedAddress: params.refundShieldedAddress ?? null,
      refundVoucherHash: params.refundVoucherHash ?? null,
      aidPackTokenHashes: params.aidPackTokenHashes,
      ttlSeconds: params.ttlSeconds,
    });

    const zip321Uri = this.buildOrderPaymentUri(order);
    return {
      order,
      zip321Uri,
      remainingDueZatoshis: order.priceZatoshis,
    };
  }

  /**
   * Builds a strict single-recipient ZIP-321 URI.
   * For partially paid (underpaid) orders, automatically requests ONLY the exact remaining due zatoshis!
   */
  buildOrderPaymentUri(order: OrderRecord): string {
    const due =
      order.receivedZatoshis < order.priceZatoshis
        ? order.priceZatoshis - order.receivedZatoshis
        : order.priceZatoshis;
    return buildZip321Uri({
      address: order.shieldedAddress,
      amountZatoshis: due,
      memoText: order.expectedMemo,
      label: 'Overrule Shielded Desk',
      message: order.kind === 'aid_pack_3' ? 'Overrule 3x Anonymous Aid Pack' : `Overrule Case ${order.orderId}`,
    });
  }

  buildRefundZip321Uri(orderId: string, refundZatoshis: bigint, destinationAddress: string | null): string | null {
    if (!destinationAddress || !isShieldedAddress(destinationAddress, this.#scanner.network)) {
      return null;
    }
    return buildZip321Uri({
      address: destinationAddress,
      amountZatoshis: refundZatoshis,
      memoText: `OVERRULE-REFUND:${orderId}`,
      label: 'Overrule Refund',
      message: `Outcome Guarantee Refund for ${orderId}`,
    });
  }

  /** Runs a live scan on the watch-only wallet and reconciles all outputs & potential chain reorgs. */
  async pollAndReconcile(): Promise<ReconciliationReport> {
    const snapshot = await this.#scanner.scanIncoming();
    return this.reconcileSnapshot(snapshot);
  }

  /**
   * Pure deterministic snapshot reconciler (used both by live `pollAndReconcile` and by adversarial reorg/replay tests).
   * Matches incoming outputs by:
   *  1. Exact diversified per-order shielded Unified Address + matching memo (`diversified_address_and_memo`)
   *  2. Exact diversified per-order shielded Unified Address even when memo was stripped (`unstoppable-wallet-android#10080`)
   *  3. Exact encrypted memo tag `OVERRULE:<orderId>` fallback (if payer reused default merchant address)
   */
  reconcileSnapshot(snapshot: ChainScanSnapshot): ReconciliationReport {
    const prevTip = this.#store.getLastChainTip();
    const reorgByHeight = prevTip > 0 && snapshot.chainTipHeight < prevTip;
    this.#store.setLastChainTip(snapshot.chainTipHeight);

    const watchableOrders = this.#store.listWatchableOrders();
    const byAddress = new Map<string, OrderRecord>();
    const byMemo = new Map<string, OrderRecord>();
    for (const o of watchableOrders) {
      byAddress.set(o.shieldedAddress, o);
      byMemo.set(o.expectedMemo, o);
    }

    const touchedOrders = new Set<string>();
    const seenKeysInSnapshot = new Set<string>();
    let matchedOutputs = 0;
    let rejectedReplays = 0;

    for (const out of snapshot.outputs) {
      if (out.amountZatoshis <= 0n) continue;

      let matchedOrder: OrderRecord | undefined;
      let matchedBy:
        | 'diversified_address_and_memo'
        | 'diversified_address_memo_stripped'
        | 'memo_fallback'
        | null = null;

      const addrMatch = out.address ? byAddress.get(out.address) : undefined;
      const memoTrimmed = out.memoText?.trim() ?? '';
      const memoMatch = memoTrimmed ? byMemo.get(memoTrimmed) : undefined;

      if (addrMatch) {
        matchedOrder = addrMatch;
        matchedBy =
          memoMatch && memoMatch.orderId === addrMatch.orderId
            ? 'diversified_address_and_memo'
            : 'diversified_address_memo_stripped';
      } else if (memoMatch) {
        matchedOrder = memoMatch;
        matchedBy = 'memo_fallback';
      }

      if (!matchedOrder || !matchedBy) continue;

      const key = `${out.txid}:${out.outputIndex}`;
      seenKeysInSnapshot.add(key);

      const upsert = this.#store.upsertObservedPayment({
        txid: out.txid,
        outputIndex: out.outputIndex,
        orderId: matchedOrder.orderId,
        recipientAddress: out.address,
        amountZatoshis: out.amountZatoshis,
        memoText: out.memoText,
        matchedBy,
        minedHeight: out.minedHeight,
        confirmations: out.confirmations,
        requiredConfirmations: this.#requiredConfirmations,
      });

      if (!upsert.accepted) {
        rejectedReplays += 1;
        continue;
      }

      matchedOutputs += 1;
      touchedOrders.add(matchedOrder.orderId);
    }

    // Reorg / Orphan Detection: check if any previously observed chain payment disappeared from wallet history!
    let orphanedByReorg = 0;
    if (this.#scanner.mode === 'live-lightwalletd' || snapshot.outputs.length > 0 || reorgByHeight) {
      const priorChainPayments = this.#store.listAllConfirmedChainPayments();
      for (const prior of priorChainPayments) {
        const key = `${prior.txid}:${prior.outputIndex}`;
        if (!seenKeysInSnapshot.has(key)) {
          this.#store.markPaymentOrphaned(prior.txid, prior.outputIndex);
          orphanedByReorg += 1;
          touchedOrders.add(prior.orderId);
        }
      }
    }

    for (const orderId of touchedOrders) {
      this.#store.recalculateOrderSettlement(orderId, (excess, dest) =>
        this.buildRefundZip321Uri(orderId, excess, dest),
      );
    }

    return {
      chainTipHeight: snapshot.chainTipHeight,
      reorgDetected: reorgByHeight || orphanedByReorg > 0,
      matchedOutputs,
      rejectedReplays,
      orphanedByReorg,
      touchedOrders: [...touchedOrders],
    };
  }
}
