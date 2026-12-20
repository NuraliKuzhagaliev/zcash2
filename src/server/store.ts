import { DatabaseSync } from 'node:sqlite';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

export type OrderKind = 'single_case' | 'aid_pack_3';
export type CaseCategory = 'mfo_debt' | 'medical_bill' | 'workplace_penalty' | 'family_exit' | 'aid_pool';
export type UiLanguage = 'en' | 'ru' | 'kz';

export type OrderStatus =
  | 'awaiting_payment'
  | 'seen_unconfirmed'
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
  usedReplacementVoucher: boolean;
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
  outcomeVerdict: 'ACTIONABLE' | 'NO_ACTIONABLE_CLAIM' | 'UPSTREAM_ERROR' | 'EXPIRED_LATE_REFUND' | null;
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
  /** Stores ONLY a verified protocol tag (`OVERRULE:ord_...`) or null — never arbitrary user memo PII. */
  protocolMemoTag: string | null;
  matchedBy: 'diversified_address_and_memo' | 'diversified_address_memo_stripped' | 'memo_fallback';
  minedHeight: number | null;
  confirmations: number;
  status: 'mempool' | 'unconfirmed_mined' | 'confirmed' | 'orphaned_reorg';
  firstSeenAt: string;
  updatedAt: string;
}

export interface RefundTicket {
  ticketId: string;
  orderId: string;
  reason: 'no_grounded_finding' | 'upstream_inference_failed' | 'overpayment_excess' | 'expired_late_payment';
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

/**
 * Loads `REFUND_SIGNING_SECRET` from env or persists a 256-bit secret to `<dataDir>/refund-hmac.key` (mode 0600)
 * so HMAC ticket verification remains deterministic across server restarts and `npm run settle` runs.
 */
export function loadOrCreateHmacSecret(dataDir: string, envSecret?: string | null): string {
  if (envSecret && envSecret.trim().length >= 32) {
    return envSecret.trim();
  }
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const keyFile = join(dataDir, 'refund-hmac.key');
  if (existsSync(keyFile)) {
    const existing = readFileSync(keyFile, 'utf8').trim();
    if (existing.length >= 32) return existing;
  }
  const generated = randomBytes(32).toString('hex');
  writeFileSync(keyFile, `${generated}\n`, { encoding: 'utf8', mode: 0o600 });
  return generated;
}

export class OverruleStore {
  readonly #db: DatabaseSync;
  readonly #hmacSecret: string;

  /**
   * `firstOrderIndex` seeds the address counter of a new database. A random start keeps addresses unique on hosts
   * without a persistent disk, where every restart begins with an empty database.
   */
  constructor(dbPath: string, hmacSecret: string, firstOrderIndex = 1) {
    if (!hmacSecret || hmacSecret.length < 16) {
      throw new Error('OverruleStore requires a non-empty HMAC signing secret (>= 16 chars)');
    }
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.#db = new DatabaseSync(dbPath);
    this.#hmacSecret = hmacSecret;
    this.#initSchema();
    this.#db
      .prepare(`INSERT OR IGNORE INTO meta_counters (name, val) VALUES ('next_order_index', ?)`)
      .run(firstOrderIndex);
  }

  #initSchema(): void {
    this.#db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS meta_counters (
        name TEXT PRIMARY KEY,
        val INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS meta_kv (
        key TEXT PRIMARY KEY,
        val TEXT NOT NULL
      );

      INSERT OR IGNORE INTO meta_counters (name, val) VALUES ('last_chain_tip', 0);

      CREATE TABLE IF NOT EXISTS orders (
        order_id TEXT PRIMARY KEY,
        order_index INTEGER NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        category TEXT NOT NULL,
        language TEXT NOT NULL,
        status TEXT NOT NULL,
        payment_mode TEXT NOT NULL,
        used_replacement_voucher INTEGER NOT NULL DEFAULT 0,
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

      CREATE INDEX IF NOT EXISTS idx_orders_watch ON orders(payment_mode, status);

      CREATE TABLE IF NOT EXISTS observed_payments (
        txid TEXT NOT NULL,
        output_index INTEGER NOT NULL,
        order_id TEXT NOT NULL REFERENCES orders(order_id),
        recipient_address TEXT,
        amount_zatoshis TEXT NOT NULL,
        protocol_memo_tag TEXT,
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
        is_replacement_hop INTEGER NOT NULL DEFAULT 0,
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

  getLastChainCheckpoint(): { height: number; hash: string | null } {
    const hRow = this.#db
      .prepare(`SELECT val FROM meta_counters WHERE name = 'last_chain_tip'`)
      .get() as { val: number };
    const hashRow = this.#db
      .prepare(`SELECT val FROM meta_kv WHERE key = 'last_chain_tip_hash'`)
      .get() as { val: string } | undefined;
    return { height: hRow.val, hash: hashRow?.val ?? null };
  }

  setLastChainCheckpoint(height: number, hash: string | null): void {
    this.#db
      .prepare(`UPDATE meta_counters SET val = ? WHERE name = 'last_chain_tip'`)
      .run(height);
    if (hash) {
      this.#db
        .prepare(`INSERT OR REPLACE INTO meta_kv (key, val) VALUES ('last_chain_tip_hash', ?)`)
        .run(hash);
    }
  }

  /** Transitions stale unpaid Zcash orders past `expires_at` to `expired`. */
  expireStaleOrders(): number {
    const now = new Date().toISOString();
    const res = this.#db
      .prepare(`
        UPDATE orders
        SET status = 'expired'
        WHERE status = 'awaiting_payment'
          AND received_zatoshis = '0'
          AND expires_at <= ?
      `)
      .run(now);
    return Number(res.changes);
  }

  createOrder(input: {
    orderId: string;
    orderIndex: number;
    kind: OrderKind;
    category: CaseCategory;
    language: UiLanguage;
    status?: OrderStatus;
    paymentMode: PaymentMode;
    usedReplacementVoucher?: boolean;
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
            order_id, order_index, kind, category, language, status, payment_mode, used_replacement_voucher,
            shielded_address, expected_memo, price_usd_cents, price_kzt, price_zatoshis,
            zec_usd_rate, usd_kzt_rate, pii_redacted_count,
            refund_shielded_address, refund_voucher_hash, created_at, expires_at, paid_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          input.orderId,
          input.orderIndex,
          input.kind,
          input.category,
          input.language,
          initialStatus,
          input.paymentMode,
          input.usedReplacementVoucher ? 1 : 0,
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
          INSERT INTO aid_vouchers (token_sha256, source_order_id, is_replacement_hop, status, created_at, activated_at)
          VALUES (?, ?, 0, ?, ?, ?)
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

  /**
   * Read-only pre-check for an Aid Voucher: creates ZERO orders and mutates ZERO rows on invalid guesses!
   */
  checkAidVoucherAvailability(plaintextToken: string): { available: boolean; isReplacementHop: boolean } {
    const hash = sha256Hex(plaintextToken.trim());
    const row = this.#db
      .prepare(`SELECT status, is_replacement_hop FROM aid_vouchers WHERE token_sha256 = ?`)
      .get(hash) as { status: string; is_replacement_hop: number } | undefined;
    if (!row || row.status !== 'active') {
      return { available: false, isReplacementHop: false };
    }
    return { available: true, isReplacementHop: row.is_replacement_hop === 1 };
  }

  /**
   * Atomically creates a voucher-settled order and redeems the active voucher in ONE transaction.
   * Failed voucher attempts create zero zombie orders and allocate zero Zcash diversified addresses!
   */
  createAndRedeemVoucherOrder(input: {
    plaintextToken: string;
    orderId: string;
    category: CaseCategory;
    language: UiLanguage;
    priceUsdCents: number;
    priceKzt: number;
    priceZatoshis: bigint;
    zecUsdRate: number;
    usdKztRate: number;
    piiRedactedCount: number;
    refundVoucherHash?: string | null;
  }): OrderRecord | null {
    const hash = sha256Hex(input.plaintextToken.trim());
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + 1200 * 1000).toISOString();

    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const vRow = this.#db
        .prepare(`SELECT status, is_replacement_hop FROM aid_vouchers WHERE token_sha256 = ?`)
        .get(hash) as { status: string; is_replacement_hop: number } | undefined;

      if (!vRow || vRow.status !== 'active') {
        this.#db.exec('ROLLBACK');
        return null;
      }

      const counterRow = this.#db
        .prepare(`SELECT val FROM meta_counters WHERE name = 'next_order_index'`)
        .get() as { val: number };
      const orderIndex = counterRow.val;
      this.#db
        .prepare(`UPDATE meta_counters SET val = ? WHERE name = 'next_order_index'`)
        .run(orderIndex + 1);

      const usedReplacement = vRow.is_replacement_hop === 1;
      // Replacement vouchers are capped at 1 hop to prevent infinite Overpay credit drain loops
      const allowedRefundHash = usedReplacement ? null : (input.refundVoucherHash ?? null);

      this.#db
        .prepare(`
          INSERT INTO orders (
            order_id, order_index, kind, category, language, status, payment_mode, used_replacement_voucher,
            shielded_address, expected_memo, price_usd_cents, price_kzt, price_zatoshis,
            zec_usd_rate, usd_kzt_rate, pii_redacted_count,
            refund_shielded_address, refund_voucher_hash, created_at, expires_at, paid_at
          ) VALUES (?, ?, 'single_case', ?, ?, 'paid', 'aid_voucher', ?, 'aid-voucher-redeemed', ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
        `)
        .run(
          input.orderId,
          orderIndex,
          input.category,
          input.language,
          usedReplacement ? 1 : 0,
          `OVERRULE:${input.orderId}`,
          input.priceUsdCents,
          input.priceKzt,
          input.priceZatoshis.toString(),
          input.zecUsdRate,
          input.usdKztRate,
          input.piiRedactedCount,
          allowedRefundHash,
          createdAt,
          expiresAt,
          createdAt,
        );

      const upd = this.#db
        .prepare(`
          UPDATE aid_vouchers
          SET status = 'redeemed', redeemed_at = ?, redeemed_by_order_id = ?
          WHERE token_sha256 = ? AND status = 'active'
        `)
        .run(createdAt, input.orderId, hash);

      if (upd.changes !== 1) {
        this.#db.exec('ROLLBACK');
        return null;
      }

      this.#db.exec('COMMIT');
      return this.getOrder(input.orderId)!;
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  getOrder(orderId: string): OrderRecord | null {
    const row = this.#db
      .prepare(`SELECT * FROM orders WHERE order_id = ?`)
      .get(orderId) as Record<string, unknown> | undefined;
    return row ? this.#mapOrder(row) : null;
  }

  /** Returns bounded recent watchable Zcash orders so chain scans remain O(active) rather than unbounded full-table scans. */
  listWatchableOrders(limit = 500): OrderRecord[] {
    const rows = this.#db
      .prepare(`
        SELECT * FROM orders
        WHERE payment_mode = 'zcash_testnet'
        ORDER BY order_index DESC
        LIMIT ?
      `)
      .all(limit) as Record<string, unknown>[];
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

  listAllActiveChainPayments(): ObservedPaymentRecord[] {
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
    protocolMemoTag: string | null;
    matchedBy: ObservedPaymentRecord['matchedBy'];
    minedHeight: number | null;
    confirmations: number;
    requiredConfirmations: number;
  }): { accepted: boolean; conflictOrderId?: string } {
    const existing = this.getObservedPayment(input.txid, input.outputIndex);
    if (existing && existing.orderId !== input.orderId) {
      return { accepted: false, conflictOrderId: existing.orderId };
    }

    const now = new Date().toISOString();
    const status: ObservedPaymentRecord['status'] =
      input.minedHeight === null
        ? 'mempool'
        : input.confirmations >= input.requiredConfirmations
          ? 'confirmed'
          : 'unconfirmed_mined';

    // Privacy invariant: persist ONLY strict `OVERRULE:ord_...` protocol tags — never raw arbitrary user memos!
    const safeTag =
      input.protocolMemoTag && /^OVERRULE:[A-Za-z0-9_-]{3,40}$/.test(input.protocolMemoTag)
        ? input.protocolMemoTag
        : null;

    if (!existing) {
      this.#db
        .prepare(`
          INSERT INTO observed_payments (
            txid, output_index, order_id, recipient_address, amount_zatoshis,
            protocol_memo_tag, matched_by, mined_height, confirmations, status, first_seen_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          input.txid,
          input.outputIndex,
          input.orderId,
          input.recipientAddress,
          input.amountZatoshis.toString(),
          safeTag,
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
   * Handles underpayment, exact payment, multi-tx overpayment ticket refresh, late payment on expired quotes, and chain reorgs atomically.
   */
  recalculateOrderSettlement(
    orderId: string,
    issueRefundTicketUri: (amountZats: bigint, dest: string | null) => string | null,
  ): OrderRecord {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const order = this.getOrder(orderId);
      if (!order) throw new Error(`Unknown order ${orderId}`);

      const payments = this.getPaymentsForOrder(orderId);
      let confirmedSum = 0n;
      let unconfirmedSum = 0n;
      let latestTxid: string | null = null;
      let latestHeight: number | null = null;
      let maxConf = 0;

      for (const p of payments) {
        if (p.status === 'confirmed') {
          confirmedSum += p.amountZatoshis;
          latestTxid = p.txid;
          latestHeight = p.minedHeight;
          if (p.confirmations > maxConf) maxConf = p.confirmations;
        } else if (p.status === 'mempool' || p.status === 'unconfirmed_mined') {
          unconfirmedSum += p.amountZatoshis;
          if (!latestTxid) latestTxid = p.txid;
        }
      }

      const hadOrphan = payments.some((p) => p.status === 'orphaned_reorg');
      const now = new Date().toISOString();

      // If an order already expired before funds arrived, never strand late ZEC: queue a full refund ticket!
      if (order.status === 'expired' && confirmedSum > 0n) {
        const uri = issueRefundTicketUri(confirmedSum, order.refundShieldedAddress);
        const ticket = this.buildSignedRefundTicket({
          orderId: order.orderId,
          reason: 'expired_late_payment',
          refundZatoshis: confirmedSum,
          destinationAddress: order.refundShieldedAddress,
          zip321Uri: uri,
          replacementVoucherActivated: false,
        });
        this.#db
          .prepare(`
            UPDATE orders
            SET status = 'expired',
                outcome_verdict = 'EXPIRED_LATE_REFUND',
                received_zatoshis = ?,
                primary_txid = ?,
                mined_height = ?,
                confirmations = ?,
                refund_ticket_json = ?,
                completed_at = COALESCE(completed_at, ?)
            WHERE order_id = ?
          `)
          .run(
            confirmedSum.toString(),
            latestTxid,
            latestHeight,
            maxConf,
            JSON.stringify(ticket),
            now,
            orderId,
          );
        this.#db.exec('COMMIT');
        return this.getOrder(orderId)!;
      }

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

        if (order.kind === 'aid_pack_3') {
          this.#db
            .prepare(`
              UPDATE aid_vouchers
              SET status = 'active', activated_at = COALESCE(activated_at, ?)
              WHERE source_order_id = ? AND status IN ('pending_payment', 'revoked_reorg')
            `)
            .run(now, order.orderId);
        }

        // Issue or refresh overpayment excess ticket if total overpayment grew across multiple txs
        if (overpaid > 0n) {
          const existingTicket = refundTicketJson ? (JSON.parse(refundTicketJson) as RefundTicket) : null;
          const shouldIssueOrRefresh =
            !existingTicket ||
            (existingTicket.reason === 'overpayment_excess' && BigInt(existingTicket.refundZatoshis) !== overpaid);
          if (shouldIssueOrRefresh) {
            const uri = issueRefundTicketUri(overpaid, order.refundShieldedAddress);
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
        }
      } else {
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
          } else if (unconfirmedSum > 0n) {
            nextStatus = 'seen_unconfirmed';
          } else {
            nextStatus = new Date(order.expiresAt).getTime() <= Date.now() ? 'expired' : 'awaiting_payment';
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

  /** Marks an order paid ONLY in explicit Judge Simulation Mode (`SIMULATED_...`), clearly tagged. */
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
        .run(nextStatus, simTxid, now, order.kind === 'aid_pack_3' ? now : null, orderId);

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

  /** Legacy helper for direct unit tests: redeems an active Aid Voucher onto an existing unpaid order. */
  redeemAidVoucherForOrder(plaintextToken: string, orderId: string): boolean {
    const hash = sha256Hex(plaintextToken.trim());
    const now = new Date().toISOString();
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const vRow = this.#db
        .prepare(`SELECT status, is_replacement_hop FROM aid_vouchers WHERE token_sha256 = ?`)
        .get(hash) as { status: string; is_replacement_hop: number } | undefined;
      if (!vRow || vRow.status !== 'active') {
        this.#db.exec('ROLLBACK');
        return false;
      }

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
          SET status = 'paid', payment_mode = 'aid_voucher', used_replacement_voucher = ?, paid_at = ?
          WHERE order_id = ?
        `)
        .run(vRow.is_replacement_hop === 1 ? 1 : 0, now, orderId);

      this.#db.exec('COMMIT');
      return true;
    } catch (err) {
      this.#db.exec('ROLLBACK');
      throw err;
    }
  }

  getVoucherStatusByHash(hash: string): { status: string; sourceOrderId: string; isReplacementHop: boolean } | null {
    const row = this.#db
      .prepare(`SELECT status, source_order_id, is_replacement_hop FROM aid_vouchers WHERE token_sha256 = ?`)
      .get(hash) as { status: string; source_order_id: string; is_replacement_hop: number } | undefined;
    return row
      ? {
          status: row.status,
          sourceOrderId: row.source_order_id,
          isReplacementHop: row.is_replacement_hop === 1,
        }
      : null;
  }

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
   * Outcome Guarantee Refund Path (Strictly 100% compensation — never 200% double-dip!):
   *  - Direct Zcash orders WITH a `refundShieldedAddress`: issue an on-chain HMAC-signed ZIP-321 ZEC refund ticket
   *    for `receivedZatoshis` (`replacementVoucherActivated = false`).
   *  - Orders WITHOUT a `refundShieldedAddress` (or voucher / Judge Mode orders): set `refundZatoshis = 0n` (zero ZEC
   *    queued in `settle.ts` for voucher/simulated orders) and activate a single-hop replacement voucher (`is_replacement_hop = 1`)
   *    ONLY if this order was not itself already paid by a replacement voucher (preventing infinite credit-drain loops!).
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

      const eligibleForOnChainZecRefund =
        order.paymentMode === 'zcash_testnet' &&
        order.receivedZatoshis > 0n &&
        order.refundShieldedAddress !== null &&
        params.zip321RefundUri !== null;

      let replacementActivated = false;
      if (
        !eligibleForOnChainZecRefund &&
        !order.usedReplacementVoucher &&
        order.refundVoucherHash &&
        /^[0-9a-f]{64}$/.test(order.refundVoucherHash)
      ) {
        this.#db
          .prepare(`
            INSERT OR REPLACE INTO aid_vouchers (token_sha256, source_order_id, is_replacement_hop, status, created_at, activated_at)
            VALUES (?, ?, 1, 'active', ?, ?)
          `)
          .run(order.refundVoucherHash, `refund:${order.orderId}`, now, now);
        replacementActivated = true;
      }

      const refundZatoshis = eligibleForOnChainZecRefund ? order.receivedZatoshis : 0n;
      const ticket = this.buildSignedRefundTicket({
        orderId: order.orderId,
        reason: params.reason,
        refundZatoshis,
        destinationAddress: eligibleForOnChainZecRefund ? order.refundShieldedAddress : null,
        zip321Uri: eligibleForOnChainZecRefund ? params.zip321RefundUri : null,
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
    if (!ticket || typeof ticket.hmacSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(ticket.hmacSha256)) {
      return false;
    }
    const canonical = [
      ticket.ticketId,
      ticket.orderId,
      ticket.reason,
      ticket.refundZatoshis,
      ticket.destinationAddress ?? 'voucher-only',
      ticket.issuedAt,
    ].join('|');
    const expectedHex = createHmac('sha256', this.#hmacSecret).update(canonical, 'utf8').digest('hex');
    return timingSafeEqual(Buffer.from(expectedHex, 'hex'), Buffer.from(ticket.hmacSha256.toLowerCase(), 'hex'));
  }

  /**
   * Computes full-table SQL Unit Economics & P&L metrics (zero row-limit truncation),
   * separating non-simulated (`live`) Zcash orders from Judge Mode (`simulated`) orders
   * so offline treasury sweeps never spend phantom simulated revenue!
   */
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
    liveKeptRevenueCents: number;
    liveInferenceCapturedCents: number;
    liveNetMarginCents: number;
    liveKeptZatoshis: string;
  } {
    const agg = this.#db
      .prepare(`
        SELECT
          COUNT(*) AS total_orders,
          SUM(CASE WHEN status = 'completed' AND kind = 'single_case' THEN 1 ELSE 0 END) AS completed_cases,
          SUM(CASE WHEN status = 'refunded_no_finding' THEN 1 ELSE 0 END) AS refunded_cases,
          SUM(CASE WHEN status = 'completed' AND kind = 'aid_pack_3' THEN 1 ELSE 0 END) AS aid_packs_sold,
          SUM(CASE WHEN payment_mode = 'zcash_testnet' AND paid_at IS NOT NULL THEN 1 ELSE 0 END) AS live_zec_cnt,
          SUM(CASE WHEN payment_mode = 'judge_simulated' AND paid_at IS NOT NULL THEN 1 ELSE 0 END) AS sim_cnt,
          SUM(CASE WHEN status IN ('completed', 'refunded_no_finding') AND payment_mode != 'aid_voucher' THEN price_usd_cents ELSE 0 END) AS gross_rev,
          SUM(CASE WHEN status = 'refunded_no_finding' AND payment_mode != 'aid_voucher' THEN price_usd_cents ELSE 0 END) AS refunded_rev,
          SUM(CASE WHEN status IN ('completed', 'refunded_no_finding') THEN captured_cents ELSE 0 END) AS total_ai_cost,
          SUM(CASE WHEN status = 'refunded_no_finding' THEN captured_cents ELSE 0 END) AS sunk_refund_cost,
          SUM(CASE WHEN status = 'completed' AND payment_mode = 'zcash_testnet' THEN price_usd_cents ELSE 0 END) AS live_kept_rev,
          SUM(CASE WHEN status IN ('completed', 'refunded_no_finding') AND inference_mode = 'overpay_live' THEN captured_cents ELSE 0 END) AS live_ai_cost
        FROM orders
      `)
      .get() as Record<string, number | null>;

    const liveZatsRows = this.#db
      .prepare(`
        SELECT received_zatoshis, overpaid_zatoshis
        FROM orders
        WHERE status = 'completed' AND payment_mode = 'zcash_testnet'
      `)
      .all() as Array<{ received_zatoshis: string; overpaid_zatoshis: string }>;

    let liveKeptZats = 0n;
    for (const r of liveZatsRows) {
      const rec = BigInt(r.received_zatoshis);
      const ovp = BigInt(r.overpaid_zatoshis);
      if (rec > ovp) liveKeptZats += rec - ovp;
    }

    const vCounts = this.#db
      .prepare(`
        SELECT
          SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_cnt,
          SUM(CASE WHEN status = 'redeemed' THEN 1 ELSE 0 END) AS redeemed_cnt
        FROM aid_vouchers
      `)
      .get() as { active_cnt: number | null; redeemed_cnt: number | null };

    const completedCases = Number(agg.completed_cases ?? 0);
    const refundedCases = Number(agg.refunded_cases ?? 0);
    const grossRevenueCents = Number((agg.gross_rev ?? 0).toFixed(4));
    const refundedRevenueCents = Number((agg.refunded_rev ?? 0).toFixed(4));
    const keptRevenueCents = Math.max(0, Number((grossRevenueCents - refundedRevenueCents).toFixed(4)));
    const totalInferenceCapturedCents = Number((agg.total_ai_cost ?? 0).toFixed(4));
    const sunkRefundInferenceCents = Number((agg.sunk_refund_cost ?? 0).toFixed(4));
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

    const liveKeptRevenueCents = Number((agg.live_kept_rev ?? 0).toFixed(4));
    const liveInferenceCapturedCents = Number((agg.live_ai_cost ?? 0).toFixed(4));
    const liveNetMarginCents = Number((liveKeptRevenueCents - liveInferenceCapturedCents).toFixed(4));

    return {
      totalOrders: Number(agg.total_orders ?? 0),
      completedCases,
      refundedCases,
      aidPacksSold: Number(agg.aid_packs_sold ?? 0),
      activeAidVouchers: vCounts.active_cnt ?? 0,
      redeemedAidVouchers: vCounts.redeemed_cnt ?? 0,
      grossRevenueCents,
      refundedRevenueCents,
      keptRevenueCents,
      totalInferenceCapturedCents,
      sunkRefundInferenceCents,
      netMarginCents,
      grossMarginPercent,
      avgCostPerCaseCents,
      coverageMultiple,
      liveZcashOrdersCount: Number(agg.live_zec_cnt ?? 0),
      simulatedOrdersCount: Number(agg.sim_cnt ?? 0),
      liveKeptRevenueCents,
      liveInferenceCapturedCents,
      liveNetMarginCents,
      liveKeptZatoshis: liveKeptZats.toString(),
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
      usedReplacementVoucher: Number(row.used_replacement_voucher) === 1,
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
      minedHeight:
        row.mined_height !== null && row.mined_height !== undefined ? Number(row.mined_height) : null,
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
      protocolMemoTag: (row.protocol_memo_tag as string | null) ?? null,
      matchedBy: row.matched_by as ObservedPaymentRecord['matchedBy'],
      minedHeight:
        row.mined_height !== null && row.mined_height !== undefined ? Number(row.mined_height) : null,
      confirmations: Number(row.confirmations),
      status: row.status as ObservedPaymentRecord['status'],
      firstSeenAt: String(row.first_seen_at),
      updatedAt: String(row.updated_at),
    };
  }
}
