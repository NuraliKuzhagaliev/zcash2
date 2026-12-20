import { DatabaseSync } from 'node:sqlite';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export type OrderKind = 'single_case' | 'aid_pack_3';
export type CaseCategory = 'mfo_debt' | 'medical_bill' | 'workplace_penalty' | 'family_exit' | 'aid_pool';
export type UiLanguage = 'en' | 'ru' | 'kz';

export type OrderStatus =
  | 'awaiting_payment'
  | 'seen_mempool'
  | 'partially_paid'
  | 'paid'
  | 'processing'
  | 'completed'
  | 'refunded_no_finding'
  | 'expired'
  | 'reorg_review';

export type PaymentMode = 'zcash_testnet' | 'aid_voucher' | 'judge_simulated';

export interface OrderRecord {
  orderId: string;
  orderIndex: number;
  kind: OrderKind;
  category: CaseCategory;
  language: UiLanguage;
  status: OrderStatus;
  paymentMode: PaymentMode;
  shieldedAddress: string;
  expectedMemo: string;
  priceUsdCents: number;
  priceKzt: number;
  priceZatoshis: bigint;
  receivedZatoshis: bigint;
  overpaidZatoshis: bigint;
  zecUsdRate: number;
  usdKztRate: number;
  piiRedactedCount: number;
  refundShieldedAddress: string | null;
  refundVoucherHash: string | null;
  refundTicketJson: string | null;
  primaryTxid: string | null;
  minedHeight: number | null;
  confirmations: number;
  reorgAlert: boolean;
  overpaySessionId: string | null;
  overpayDrafterOrderId: string | null;
  overpayAuditorOrderId: string | null;
  inferenceMode: 'overpay_live' | 'judge_simulated' | null;
  authorizedCents: number;
  capturedCents: number;
  releasedCents: number;
  groundedFindingsCount: number;
  outcomeVerdict: 'ACTIONABLE' | 'NO_ACTIONABLE_CLAIM' | 'UPSTREAM_ERROR' | null;
  createdAt: string;
  expiresAt: string;
  paidAt: string | null;
  completedAt: string | null;
}

export interface ObservedPaymentRecord {
  txid: string;
  outputIndex: number;
  orderId: string;
  recipientAddress: string | null;
  amountZatoshis: bigint;
  memoText: string | null;
  matchedBy: 'diversified_address_and_memo' | 'diversified_address_memo_stripped' | 'memo_fallback';
  minedHeight: number | null;
  confirmations: number;
  status: 'mempool' | 'confirmed' | 'orphaned_reorg';
  firstSeenAt: string;
  updatedAt: string;
}

export interface RefundTicket {
  ticketId: string;
  orderId: string;
  reason: 'no_grounded_finding' | 'upstream_inference_failed' | 'overpayment_excess';
  refundZatoshis: string;
  destinationAddress: string | null;
  zip321Uri: string | null;
  replacementVoucherActivated: boolean;
  issuedAt: string;
  hmacSha256: string;
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export class OverruleStore {
  readonly #db: DatabaseSync;
  readonly #hmacSecret: string;

  constructor(dbPath: string, hmacSecret?: string) {
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.#db = new DatabaseSync(dbPath);
    this.#hmacSecret = hmacSecret && hmacSecret.length >= 16 ? hmacSecret : randomBytes(32).toString('hex');
    this.#initSchema();
  }

  #initSchema(): void {
    this.#db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS meta_counters (
        name TEXT PRIMARY KEY,
        val INTEGER NOT NULL
      );

      INSERT OR IGNORE INTO meta_counters (name, val) VALUES ('next_order_index', 1);
      INSERT OR IGNORE INTO meta_counters (name, val) VALUES ('last_chain_tip', 0);

      CREATE TABLE IF NOT EXISTS orders (
        order_id TEXT PRIMARY KEY,
        order_index INTEGER NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        category TEXT NOT NULL,
        language TEXT NOT NULL,
        status TEXT NOT NULL,
        payment_mode TEXT NOT NULL,
        shielded_address TEXT NOT NULL,
        expected_memo TEXT NOT NULL,
        price_usd_cents INTEGER NOT NULL,
        price_kzt INTEGER NOT NULL,
        price_zatoshis TEXT NOT NULL,
        received_zatoshis TEXT NOT NULL DEFAULT '0',
        overpaid_zatoshis TEXT NOT NULL DEFAULT '0',
        zec_usd_rate REAL NOT NULL,
        usd_kzt_rate REAL NOT NULL,
        pii_redacted_count INTEGER NOT NULL DEFAULT 0,
        refund_shielded_address TEXT,
        refund_voucher_hash TEXT,
        refund_ticket_json TEXT,
        primary_txid TEXT,
        mined_height INTEGER,
        confirmations INTEGER NOT NULL DEFAULT 0,
        reorg_alert INTEGER NOT NULL DEFAULT 0,
        overpay_session_id TEXT,
        overpay_drafter_order_id TEXT,
        overpay_auditor_order_id TEXT,
        inference_mode TEXT,
        authorized_cents REAL NOT NULL DEFAULT 0,
        captured_cents REAL NOT NULL DEFAULT 0,
        released_cents REAL NOT NULL DEFAULT 0,
        grounded_findings_count INTEGER NOT NULL DEFAULT 0,
        outcome_verdict TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        paid_at TEXT,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS observed_payments (
        txid TEXT NOT NULL,
        output_index INTEGER NOT NULL,
        order_id TEXT NOT NULL REFERENCES orders(order_id),
        recipient_address TEXT,
        amount_zatoshis TEXT NOT NULL,
        memo_text TEXT,
        matched_by TEXT NOT NULL,
        mined_height INTEGER,
        confirmations INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (txid, output_index)
      );

      CREATE TABLE IF NOT EXISTS aid_vouchers (
        token_sha256 TEXT PRIMARY KEY,
        source_order_id TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        activated_at TEXT,
        redeemed_at TEXT,
        redeemed_by_order_id TEXT
      );
    `);
  }

  allocateOrderIndex(): number {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.#db
        .prepare(`SELECT val FROM meta_counters WHERE name = 'next_order_index'`)
        .get() as { val: number };
      const allocated = row.val;
      this.#db
        .prepare(`UPDATE meta_counters SET val = ? WHERE name = 'next_order_index'`)
        .run(allocated + 1);
      this.#db.exec('COMMIT');
      return allocated;
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  getLastChainTip(): number {
    const row = this.#db
      .prepare(`SELECT val FROM meta_counters WHERE name = 'last_chain_tip'`)
      .get() as { val: number };
    return row.val;
  }

  setLastChainTip(height: number): void {
    this.#db
      .prepare(`UPDATE meta_counters SET val = ? WHERE name = 'last_chain_tip'`)
      .run(height);
  }

  createOrder(input: {
    orderId: string;
    orderIndex: number;
    kind: OrderKind;
    category: CaseCategory;
    language: UiLanguage;
    status?: OrderStatus;
    paymentMode: PaymentMode;
    shieldedAddress: string;
    expectedMemo: string;
    priceUsdCents: number;
    priceKzt: number;
    priceZatoshis: bigint;
    zecUsdRate: number;
    usdKztRate: number;
    piiRedactedCount: number;
    refundShieldedAddress?: string | null;
    refundVoucherHash?: string | null;
    aidPackTokenHashes?: string[];
    ttlSeconds?: number;
  }): OrderRecord {
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + (input.ttlSeconds ?? 1200) * 1000).toISOString();
    const initialStatus = input.status ?? 'awaiting_payment';
    const paidAt = initialStatus === 'paid' ? createdAt : null;

    this.#db.exec('BEGIN IMMEDIATE');
    try {
      this.#db
        .prepare(`
          INSERT INTO orders (
            order_id, order_index, kind, category, language, status, payment_mode,
            shielded_address, expected_memo, price_usd_cents, price_kzt, price_zatoshis,
            zec_usd_rate, usd_kzt_rate, pii_redacted_count,
            refund_shielded_address, refund_voucher_hash, created_at, expires_at, paid_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          input.orderId,
          input.orderIndex,
          input.kind,
          input.category,
          input.language,
          initialStatus,
          input.paymentMode,
          input.shieldedAddress,
          input.expectedMemo,
          input.priceUsdCents,
          input.priceKzt,
          input.priceZatoshis.toString(),
          input.zecUsdRate,
          input.usdKztRate,
          input.piiRedactedCount,
          input.refundShieldedAddress ?? null,
          input.refundVoucherHash ?? null,
          createdAt,
          expiresAt,
          paidAt,
        );

      if (input.aidPackTokenHashes && input.aidPackTokenHashes.length > 0) {
        const stmt = this.#db.prepare(`
          INSERT INTO aid_vouchers (token_sha256, source_order_id, status, created_at, activated_at)
          VALUES (?, ?, ?, ?, ?)
        `);
        const vStatus = initialStatus === 'paid' ? 'active' : 'pending_payment';
        for (const hash of input.aidPackTokenHashes) {
          if (!/^[0-9a-f]{64}$/.test(hash)) {
            throw new Error('Aid voucher commitment must be a 64-char lowercase hex SHA-256 digest');
          }
          stmt.run(hash, input.orderId, vStatus, createdAt, initialStatus === 'paid' ? createdAt : null);
        }
      }

      this.#db.exec('COMMIT');
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }

    return this.getOrder(input.orderId)!;
  }

  getOrder(orderId: string): OrderRecord | null {
    const row = this.#db
      .prepare(`SELECT * FROM orders WHERE order_id = ?`)
      .get(orderId) as Record<string, unknown> | undefined;
    return row ? this.#mapOrder(row) : null;
  }

  listWatchableOrders(): OrderRecord[] {
    const rows = this.#db
      .prepare(`
        SELECT * FROM orders
        WHERE payment_mode = 'zcash_testnet'
        ORDER BY order_index ASC
      `)
      .all() as Record<string, unknown>[];
    return rows.map((r) => this.#mapOrder(r));
  }

  listRecentOrders(limit = 30): OrderRecord[] {
    const rows = this.#db
      .prepare(`SELECT * FROM orders ORDER BY order_index DESC LIMIT ?`)
      .all(limit) as Record<string, unknown>[];
    return rows.map((r) => this.#mapOrder(r));
  }

  getPaymentsForOrder(orderId: string): ObservedPaymentRecord[] {
    const rows = this.#db
      .prepare(`SELECT * FROM observed_payments WHERE order_id = ? ORDER BY first_seen_at ASC`)
      .all(orderId) as Record<string, unknown>[];
    return rows.map((r) => this.#mapPayment(r));
  }

  getObservedPayment(txid: string, outputIndex: number): ObservedPaymentRecord | null {
    const row = this.#db
      .prepare(`SELECT * FROM observed_payments WHERE txid = ? AND output_index = ?`)
      .get(txid, outputIndex) as Record<string, unknown> | undefined;
    return row ? this.#mapPayment(row) : null;
  }

  listAllConfirmedChainPayments(): ObservedPaymentRecord[] {
    const rows = this.#db
      .prepare(`
        SELECT op.* FROM observed_payments op
        JOIN orders o ON o.order_id = op.order_id
        WHERE o.payment_mode = 'zcash_testnet' AND op.status != 'orphaned_reorg'
      `)
      .all() as Record<string, unknown>[];
    return rows.map((r) => this.#mapPayment(r));
  }

  upsertObservedPayment(input: {
    txid: string;
    outputIndex: number;
    orderId: string;
    recipientAddress: string | null;
    amountZatoshis: bigint;
    memoText: string | null;
    matchedBy: ObservedPaymentRecord['matchedBy'];
    minedHeight: number | null;
    confirmations: number;
    requiredConfirmations: number;
  }): { accepted: boolean; conflictOrderId?: string } {
    const existing = this.getObservedPayment(input.txid, input.outputIndex);
    if (existing && existing.orderId !== input.orderId) {
      // Anti-replay: this exact note (txid, outputIndex) is already bound to a different order!
      return { accepted: false, conflictOrderId: existing.orderId };
    }

    const now = new Date().toISOString();
    const status: ObservedPaymentRecord['status'] =
      input.minedHeight !== null && input.confirmations >= input.requiredConfirmations
        ? 'confirmed'
        : 'mempool';

    if (!existing) {
      this.#db
        .prepare(`
          INSERT INTO observed_payments (
            txid, output_index, order_id, recipient_address, amount_zatoshis,
            memo_text, matched_by, mined_height, confirmations, status, first_seen_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          input.txid,
          input.outputIndex,
          input.orderId,
          input.recipientAddress,
          input.amountZatoshis.toString(),
          input.memoText,
          input.matchedBy,
          input.minedHeight,
          input.confirmations,
          status,
          now,
          now,
        );
    } else {
      this.#db
        .prepare(`
          UPDATE observed_payments
          SET mined_height = ?, confirmations = ?, status = ?, updated_at = ?
          WHERE txid = ? AND output_index = ?
        `)
        .run(input.minedHeight, input.confirmations, status, now, input.txid, input.outputIndex);
    }
    return { accepted: true };
  }

  markPaymentOrphaned(txid: string, outputIndex: number): void {
    const now = new Date().toISOString();
    this.#db
      .prepare(`
        UPDATE observed_payments
        SET status = 'orphaned_reorg', mined_height = NULL, confirmations = 0, updated_at = ?
        WHERE txid = ? AND output_index = ?
      `)
      .run(now, txid, outputIndex);
  }

  /**
   * Recomputes an order's exact accounting state from its non-orphaned observed_payments.
   * Handles underpayment, exact payment, overpayment, duplicate notes, and chain reorgs atomically.
   */
  recalculateOrderSettlement(orderId: string, issueOverpaymentTicketUri: (excess: bigint, dest: string | null) => string | null): OrderRecord {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const order = this.getOrder(orderId);
      if (!order) throw new Error(`Unknown order ${orderId}`);

      const payments = this.getPaymentsForOrder(orderId);
      let confirmedSum = 0n;
      let mempoolSum = 0n;
      let latestTxid: string | null = null;
      let latestHeight: number | null = null;
      let maxConf = 0;

      for (const p of payments) {
        if (p.status === 'confirmed') {
          confirmedSum += p.amountZatoshis;
          latestTxid = p.txid;
          latestHeight = p.minedHeight;
          if (p.confirmations > maxConf) maxConf = p.confirmations;
        } else if (p.status === 'mempool') {
          mempoolSum += p.amountZatoshis;
          if (!latestTxid) latestTxid = p.txid;
        }
      }

      const hadOrphan = payments.some((p) => p.status === 'orphaned_reorg');
      const now = new Date().toISOString();
      const overpaid = confirmedSum > order.priceZatoshis ? confirmedSum - order.priceZatoshis : 0n;

      let nextStatus: OrderStatus = order.status;
      let paidAt = order.paidAt;
      let reorgAlert = order.reorgAlert;
      let refundTicketJson = order.refundTicketJson;

      const terminalFulfilled =
        order.status === 'processing' ||
        order.status === 'completed' ||
        order.status === 'refunded_no_finding';

      if (confirmedSum >= order.priceZatoshis) {
        if (!terminalFulfilled) {
          nextStatus = order.kind === 'aid_pack_3' ? 'completed' : 'paid';
        }
        if (!paidAt) paidAt = now;

        // Activate any aid_pack_3 vouchers tied to this order
        if (order.kind === 'aid_pack_3') {
          this.#db
            .prepare(`
              UPDATE aid_vouchers
              SET status = 'active', activated_at = COALESCE(activated_at, ?)
              WHERE source_order_id = ? AND status IN ('pending_payment', 'revoked_reorg')
            `)
            .run(now, order.orderId);
        }

        // If overpaid and no ticket issued yet, issue a signed overpayment excess ticket
        if (overpaid > 0n && !refundTicketJson) {
          const uri = issueOverpaymentTicketUri(overpaid, order.refundShieldedAddress);
          const ticket = this.buildSignedRefundTicket({
            orderId: order.orderId,
            reason: 'overpayment_excess',
            refundZatoshis: overpaid,
            destinationAddress: order.refundShieldedAddress,
            zip321Uri: uri,
            replacementVoucherActivated: false,
          });
          refundTicketJson = JSON.stringify(ticket);
        }
      } else {
        // Confirmed funds do NOT cover full price (either underpaid, still in mempool, or rolled back by a reorg!)
        if (hadOrphan) {
          if (order.kind === 'aid_pack_3') {
            this.#db
              .prepare(`
                UPDATE aid_vouchers
                SET status = 'revoked_reorg'
                WHERE source_order_id = ? AND status = 'active'
              `)
              .run(order.orderId);
          }
          if (terminalFulfilled && order.kind !== 'aid_pack_3') {
            reorgAlert = true;
            nextStatus = 'reorg_review';
          }
        }

        if (!terminalFulfilled || order.kind === 'aid_pack_3') {
          if (confirmedSum > 0n) {
            nextStatus = 'partially_paid';
          } else if (mempoolSum > 0n) {
            nextStatus = 'seen_mempool';
          } else {
            nextStatus = 'awaiting_payment';
          }
          paidAt = null;
        }
      }

      const completedAt =
        order.kind === 'aid_pack_3' && nextStatus === 'completed'
          ? (order.completedAt ?? now)
          : order.completedAt;

      this.#db
        .prepare(`
          UPDATE orders
          SET status = ?, received_zatoshis = ?, overpaid_zatoshis = ?,
              primary_txid = ?, mined_height = ?, confirmations = ?,
              reorg_alert = ?, refund_ticket_json = ?, paid_at = ?, completed_at = ?
          WHERE order_id = ?
        `)
        .run(
          nextStatus,
          confirmedSum.toString(),
          overpaid.toString(),
          latestTxid,
          latestHeight,
          maxConf,
          reorgAlert ? 1 : 0,
          refundTicketJson,
          paidAt,
          completedAt,
          orderId,
        );

      this.#db.exec('COMMIT');
      return this.getOrder(orderId)!;
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  /** Marks an order paid ONLY in explicit Judge Simulation Mode (`sim_txid`), clearly tagged. */
  simulateJudgePayment(orderId: string): OrderRecord {
    const now = new Date().toISOString();
    const simTxid = `SIMULATED_${randomBytes(12).toString('hex')}`;
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const order = this.getOrder(orderId);
      if (!order) throw new Error('Order not found');
      if (order.status !== 'awaiting_payment' && order.status !== 'partially_paid') {
        return order;
      }
      if (new Date(order.expiresAt).getTime() <= Date.now()) {
        this.#db.prepare(`UPDATE orders SET status = 'expired' WHERE order_id = ?`).run(orderId);
        this.#db.exec('COMMIT');
        throw new Error('Order quote expired');
      }

      const nextStatus: OrderStatus = order.kind === 'aid_pack_3' ? 'completed' : 'paid';
      this.#db
        .prepare(`
          UPDATE orders
          SET status = ?, payment_mode = 'judge_simulated',
              received_zatoshis = price_zatoshis, primary_txid = ?,
              confirmations = 1, paid_at = ?, completed_at = ?
          WHERE order_id = ?
        `)
        .run(
          nextStatus,
          simTxid,
          now,
          order.kind === 'aid_pack_3' ? now : null,
          orderId,
        );

      if (order.kind === 'aid_pack_3') {
        this.#db
          .prepare(`
            UPDATE aid_vouchers
            SET status = 'active', activated_at = ?
            WHERE source_order_id = ? AND status = 'pending_payment'
          `)
          .run(now, orderId);
      }
      this.#db.exec('COMMIT');
      return this.getOrder(orderId)!;
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Atomically redeems an active client-minted Aid Voucher by checking `SHA-256(plaintextToken)`
   * without storing the plaintext token anywhere in SQLite.
   */
  redeemAidVoucherForOrder(plaintextToken: string, orderId: string): boolean {
    const hash = sha256Hex(plaintextToken.trim());
    const now = new Date().toISOString();
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const res = this.#db
        .prepare(`
          UPDATE aid_vouchers
          SET status = 'redeemed', redeemed_at = ?, redeemed_by_order_id = ?
          WHERE token_sha256 = ? AND status = 'active'
        `)
        .run(now, orderId, hash);

      if (res.changes !== 1) {
        this.#db.exec('ROLLBACK');
        return false;
      }

      this.#db
        .prepare(`
          UPDATE orders
          SET status = 'paid', payment_mode = 'aid_voucher', paid_at = ?
          WHERE order_id = ?
        `)
        .run(now, orderId);

      this.#db.exec('COMMIT');
      return true;
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  getVoucherStatusByHash(hash: string): { status: string; sourceOrderId: string } | null {
    const row = this.#db
      .prepare(`SELECT status, source_order_id FROM aid_vouchers WHERE token_sha256 = ?`)
      .get(hash) as { status: string; source_order_id: string } | undefined;
    return row ? { status: row.status, sourceOrderId: row.source_order_id } : null;
  }

  /**
   * Atomic claim lock before executing Overpay AI inference: ensures concurrent callers
   * can NEVER run two paid Overpay calls on the same paid order.
   */
  tryAcquireProcessingLock(orderId: string): boolean {
    const res = this.#db
      .prepare(`UPDATE orders SET status = 'processing' WHERE order_id = ? AND status = 'paid'`)
      .run(orderId);
    return res.changes === 1;
  }

  completeOrderActionable(params: {
    orderId: string;
    inferenceMode: 'overpay_live' | 'judge_simulated';
    overpaySessionId: string | null;
    drafterOrderId: string | null;
    auditorOrderId: string | null;
    authorizedCents: number;
    capturedCents: number;
    releasedCents: number;
    groundedFindingsCount: number;
  }): OrderRecord {
    const now = new Date().toISOString();
    this.#db
      .prepare(`
        UPDATE orders
        SET status = 'completed',
            inference_mode = ?,
            overpay_session_id = ?,
            overpay_drafter_order_id = ?,
            overpay_auditor_order_id = ?,
            authorized_cents = ?,
            captured_cents = ?,
            released_cents = ?,
            grounded_findings_count = ?,
            outcome_verdict = 'ACTIONABLE',
            completed_at = ?
        WHERE order_id = ?
      `)
      .run(
        params.inferenceMode,
        params.overpaySessionId,
        params.drafterOrderId,
        params.auditorOrderId,
        params.authorizedCents,
        params.capturedCents,
        params.releasedCents,
        params.groundedFindingsCount,
        now,
        params.orderId,
      );
    return this.getOrder(params.orderId)!;
  }

  /**
   * Outcome Guarantee Refund Path:
   * Triggered when 0 source-grounded claims pass verification or Overpay inference fails.
   * 1. Records sunk Overpay inference cost honestly (`captured_cents`) while marking revenue refunded.
   * 2. Immediately activates the customer's blind `refund_voucher_hash` commitment so they can re-run free.
   * 3. Signs an HMAC-authenticated ZIP-321 Refund Ticket for the isolated offline settlement CLI.
   */
  refundOrderOnFailedOutcome(params: {
    orderId: string;
    reason: 'no_grounded_finding' | 'upstream_inference_failed';
    inferenceMode: 'overpay_live' | 'judge_simulated';
    overpaySessionId: string | null;
    drafterOrderId: string | null;
    auditorOrderId: string | null;
    authorizedCents: number;
    capturedCents: number;
    releasedCents: number;
    zip321RefundUri: string | null;
  }): { order: OrderRecord; ticket: RefundTicket } {
    const now = new Date().toISOString();
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const order = this.getOrder(params.orderId);
      if (!order) throw new Error('Order not found');

      let replacementActivated = false;
      if (order.refundVoucherHash && /^[0-9a-f]{64}$/.test(order.refundVoucherHash)) {
        this.#db
          .prepare(`
            INSERT OR REPLACE INTO aid_vouchers (token_sha256, source_order_id, status, created_at, activated_at)
            VALUES (?, ?, 'active', ?, ?)
          `)
          .run(order.refundVoucherHash, `refund:${order.orderId}`, now, now);
        replacementActivated = true;
      }

      const refundAmount = order.receivedZatoshis > 0n ? order.receivedZatoshis : order.priceZatoshis;
      const ticket = this.buildSignedRefundTicket({
        orderId: order.orderId,
        reason: params.reason,
        refundZatoshis: refundAmount,
        destinationAddress: order.refundShieldedAddress,
        zip321Uri: params.zip321RefundUri,
        replacementVoucherActivated: replacementActivated,
      });

      this.#db
        .prepare(`
          UPDATE orders
          SET status = 'refunded_no_finding',
              inference_mode = ?,
              overpay_session_id = ?,
              overpay_drafter_order_id = ?,
              overpay_auditor_order_id = ?,
              authorized_cents = ?,
              captured_cents = ?,
              released_cents = ?,
              grounded_findings_count = 0,
              outcome_verdict = ?,
              refund_ticket_json = ?,
              completed_at = ?
          WHERE order_id = ?
        `)
        .run(
          params.inferenceMode,
          params.overpaySessionId,
          params.drafterOrderId,
          params.auditorOrderId,
          params.authorizedCents,
          params.capturedCents,
          params.releasedCents,
          params.reason === 'no_grounded_finding' ? 'NO_ACTIONABLE_CLAIM' : 'UPSTREAM_ERROR',
          JSON.stringify(ticket),
          now,
          params.orderId,
        );

      this.#db.exec('COMMIT');
      return { order: this.getOrder(params.orderId)!, ticket };
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  buildSignedRefundTicket(input: {
    orderId: string;
    reason: RefundTicket['reason'];
    refundZatoshis: bigint;
    destinationAddress: string | null;
    zip321Uri: string | null;
    replacementVoucherActivated: boolean;
  }): RefundTicket {
    const ticketId = `rfd_${randomBytes(8).toString('hex')}`;
    const issuedAt = new Date().toISOString();
    const canonical = [
      ticketId,
      input.orderId,
      input.reason,
      input.refundZatoshis.toString(),
      input.destinationAddress ?? 'voucher-only',
      issuedAt,
    ].join('|');
    const hmacSha256 = createHmac('sha256', this.#hmacSecret).update(canonical, 'utf8').digest('hex');
    return {
      ticketId,
      orderId: input.orderId,
      reason: input.reason,
      refundZatoshis: input.refundZatoshis.toString(),
      destinationAddress: input.destinationAddress,
      zip321Uri: input.zip321Uri,
      replacementVoucherActivated: input.replacementVoucherActivated,
      issuedAt,
      hmacSha256,
    };
  }

  verifyRefundTicketSignature(ticket: RefundTicket): boolean {
    const canonical = [
      ticket.ticketId,
      ticket.orderId,
      ticket.reason,
      ticket.refundZatoshis,
      ticket.destinationAddress ?? 'voucher-only',
      ticket.issuedAt,
    ].join('|');
    const expected = createHmac('sha256', this.#hmacSecret).update(canonical, 'utf8').digest('hex');
    return expected === ticket.hmacSha256;
  }

  /** Computes real-time Unit Economics & P&L metrics across all orders (live vs simulated clearly separated). */
  getEconomicsSummary(): {
    totalOrders: number;
    completedCases: number;
    refundedCases: number;
    aidPacksSold: number;
    activeAidVouchers: number;
    redeemedAidVouchers: number;
    grossRevenueCents: number;
    refundedRevenueCents: number;
    keptRevenueCents: number;
    totalInferenceCapturedCents: number;
    sunkRefundInferenceCents: number;
    netMarginCents: number;
    grossMarginPercent: number;
    avgCostPerCaseCents: number;
    coverageMultiple: number | null;
    liveZcashOrdersCount: number;
    simulatedOrdersCount: number;
  } {
    const all = this.listRecentOrders(1000);
    let completedCases = 0;
    let refundedCases = 0;
    let aidPacksSold = 0;
    let grossRevenueCents = 0;
    let refundedRevenueCents = 0;
    let totalInferenceCapturedCents = 0;
    let sunkRefundInferenceCents = 0;
    let liveZcashOrdersCount = 0;
    let simulatedOrdersCount = 0;

    for (const o of all) {
      if (o.paymentMode === 'zcash_testnet' && o.paidAt) liveZcashOrdersCount += 1;
      if (o.paymentMode === 'judge_simulated' && o.paidAt) simulatedOrdersCount += 1;

      // Aid voucher redemptions were already paid for when the Aid Pack was purchased (avoid double-counting revenue!)
      const bringsDirectRevenue = o.paymentMode !== 'aid_voucher';

      if (o.status === 'completed') {
        if (o.kind === 'aid_pack_3') {
          aidPacksSold += 1;
        } else {
          completedCases += 1;
        }
        if (bringsDirectRevenue) {
          grossRevenueCents += o.priceUsdCents;
        }
        totalInferenceCapturedCents += o.capturedCents;
      } else if (o.status === 'refunded_no_finding') {
        refundedCases += 1;
        if (bringsDirectRevenue) {
          grossRevenueCents += o.priceUsdCents;
          refundedRevenueCents += o.priceUsdCents;
        }
        totalInferenceCapturedCents += o.capturedCents;
        sunkRefundInferenceCents += o.capturedCents;
      }
    }

    const vCounts = this.#db
      .prepare(`
        SELECT
          SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_cnt,
          SUM(CASE WHEN status = 'redeemed' THEN 1 ELSE 0 END) AS redeemed_cnt
        FROM aid_vouchers
      `)
      .get() as { active_cnt: number | null; redeemed_cnt: number | null };

    const keptRevenueCents = Math.max(0, grossRevenueCents - refundedRevenueCents);
    const netMarginCents = Number((keptRevenueCents - totalInferenceCapturedCents).toFixed(4));
    const grossMarginPercent =
      keptRevenueCents > 0 ? Number(((netMarginCents / keptRevenueCents) * 100).toFixed(2)) : 0;
    const totalInferences = completedCases + refundedCases;
    const avgCostPerCaseCents =
      totalInferences > 0 ? Number((totalInferenceCapturedCents / totalInferences).toFixed(4)) : 0;
    const coverageMultiple =
      totalInferenceCapturedCents > 0
        ? Number((keptRevenueCents / totalInferenceCapturedCents).toFixed(1))
        : null;

    return {
      totalOrders: all.length,
      completedCases,
      refundedCases,
      aidPacksSold,
      activeAidVouchers: vCounts.active_cnt ?? 0,
      redeemedAidVouchers: vCounts.redeemed_cnt ?? 0,
      grossRevenueCents: Number(grossRevenueCents.toFixed(4)),
      refundedRevenueCents: Number(refundedRevenueCents.toFixed(4)),
      keptRevenueCents: Number(keptRevenueCents.toFixed(4)),
      totalInferenceCapturedCents: Number(totalInferenceCapturedCents.toFixed(4)),
      sunkRefundInferenceCents: Number(sunkRefundInferenceCents.toFixed(4)),
      netMarginCents,
      grossMarginPercent,
      avgCostPerCaseCents,
      coverageMultiple,
      liveZcashOrdersCount,
      simulatedOrdersCount,
    };
  }

  close(): void {
    this.#db.close();
  }

  #mapOrder(row: Record<string, unknown>): OrderRecord {
    return {
      orderId: String(row.order_id),
      orderIndex: Number(row.order_index),
      kind: row.kind as OrderKind,
      category: row.category as CaseCategory,
      language: row.language as UiLanguage,
      status: row.status as OrderStatus,
      paymentMode: row.payment_mode as PaymentMode,
      shieldedAddress: String(row.shielded_address),
      expectedMemo: String(row.expected_memo),
      priceUsdCents: Number(row.price_usd_cents),
      priceKzt: Number(row.price_kzt),
      priceZatoshis: BigInt(String(row.price_zatoshis)),
      receivedZatoshis: BigInt(String(row.received_zatoshis)),
      overpaidZatoshis: BigInt(String(row.overpaid_zatoshis)),
      zecUsdRate: Number(row.zec_usd_rate),
      usdKztRate: Number(row.usd_kzt_rate),
      piiRedactedCount: Number(row.pii_redacted_count),
      refundShieldedAddress: (row.refund_shielded_address as string | null) ?? null,
      refundVoucherHash: (row.refund_voucher_hash as string | null) ?? null,
      refundTicketJson: (row.refund_ticket_json as string | null) ?? null,
      primaryTxid: (row.primary_txid as string | null) ?? null,
      minedHeight: row.mined_height !== null && row.mined_height !== undefined ? Number(row.mined_height) : null,
      confirmations: Number(row.confirmations),
      reorgAlert: Number(row.reorg_alert) === 1,
      overpaySessionId: (row.overpay_session_id as string | null) ?? null,
      overpayDrafterOrderId: (row.overpay_drafter_order_id as string | null) ?? null,
      overpayAuditorOrderId: (row.overpay_auditor_order_id as string | null) ?? null,
      inferenceMode: (row.inference_mode as OrderRecord['inferenceMode']) ?? null,
      authorizedCents: Number(row.authorized_cents),
      capturedCents: Number(row.captured_cents),
      releasedCents: Number(row.released_cents),
      groundedFindingsCount: Number(row.grounded_findings_count),
      outcomeVerdict: (row.outcome_verdict as OrderRecord['outcomeVerdict']) ?? null,
      createdAt: String(row.created_at),
      expiresAt: String(row.expires_at),
      paidAt: (row.paid_at as string | null) ?? null,
      completedAt: (row.completed_at as string | null) ?? null,
    };
  }

  #mapPayment(row: Record<string, unknown>): ObservedPaymentRecord {
    return {
      txid: String(row.txid),
      outputIndex: Number(row.output_index),
      orderId: String(row.order_id),
      recipientAddress: (row.recipient_address as string | null) ?? null,
      amountZatoshis: BigInt(String(row.amount_zatoshis)),
      memoText: (row.memo_text as string | null) ?? null,
      matchedBy: row.matched_by as ObservedPaymentRecord['matchedBy'],
      minedHeight: row.mined_height !== null && row.mined_height !== undefined ? Number(row.mined_height) : null,
      confirmations: Number(row.confirmations),
      status: row.status as ObservedPaymentRecord['status'],
      firstSeenAt: String(row.first_seen_at),
      updatedAt: String(row.updated_at),
    };
  }
}
