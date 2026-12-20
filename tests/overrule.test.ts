import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { OverpayClient } from '../src/overpay/client.ts';
import { isExcerptGroundedInSource, RemedyEngine } from '../src/overpay/remedy-engine.ts';
import {
  isLikelyKazakhIinOrBin,
  isValidLuhnCard,
  redactIntoVault,
  rehydrateWithVault,
  scrubResidualServerSecrets,
} from '../src/privacy/pii-vault.ts';
import { createOverruleHttpServer } from '../src/server/app.ts';
import { BillingReconciler } from '../src/server/billing.ts';
import { RateService } from '../src/server/rates.ts';
import { OverruleStore, sha256Hex } from '../src/server/store.ts';
import type { ChainScanSnapshot, WatchOnlyScanner } from '../src/zcash/watcher.ts';
import {
  buildZip321Uri,
  formatZatoshisToZec,
  parseZecToZatoshis,
  parseZip321Uri,
} from '../src/zcash/zip321.ts';

/** Controllable fake watch-only scanner for deterministic adversarial tests (replay, underpay, double-pay, reorg). */
class ControllableWatchScanner implements WatchOnlyScanner {
  readonly mode = 'live-lightwalletd' as const;
  readonly network = 'testnet' as const;
  tipHeight = 4_764_000;
  outputs: ChainScanSnapshot['outputs'] = [];

  async deriveOrderAddress(orderIndex: number): Promise<string> {
    return `utest1diversifiedorder${orderIndex.toString().padStart(4, '0')}shieldedironwoodreceiver`;
  }

  async getChainTip(): Promise<{ height: number; hash: string | null }> {
    return { height: this.tipHeight, hash: `0000blockhash${this.tipHeight}` };
  }

  async scanIncoming(): Promise<ChainScanSnapshot> {
    return {
      chainTipHeight: this.tipHeight,
      chainTipHash: `0000blockhash${this.tipHeight}`,
      outputs: [...this.outputs],
    };
  }

  async close(): Promise<void> {}
}

describe('1. ZIP-321 Strict Parser, Zatoshi Precision & Wallet Compatibility', () => {
  it('roundtrips exact bigint zatoshis and UTF-8 memos without float drift', () => {
    assert.equal(formatZatoshisToZec(250_000n), '0.0025');
    assert.equal(formatZatoshisToZec(100_000_000n), '1');
    assert.equal(parseZecToZatoshis('0.12500000'), 12_500_000n);

    const addr = 'utest1shieldedorderaddressxyz';
    const uri = buildZip321Uri({
      address: addr,
      amountZatoshis: 250_000n,
      memoText: 'OVERRULE:ord_abc123',
      label: 'Overrule Desk',
      message: 'Case #1',
    });
    const parsed = parseZip321Uri(uri);
    assert.equal(parsed.address, addr);
    assert.equal(parsed.amountZatoshis, 250_000n);
    assert.equal(parsed.memoText, 'OVERRULE:ord_abc123');
    assert.equal(parsed.label, 'Overrule Desk');
  });

  it('accepts uppercase ZCASH: scheme (ABNF compliance) and enforces 512-byte memo bound', () => {
    const parsed = parseZip321Uri('ZCASH:utest1abc?amount=0.01');
    assert.equal(parsed.amountZatoshis, 1_000_000n);

    const exact512 = 'a'.repeat(512);
    assert.doesNotThrow(() =>
      buildZip321Uri({ address: 'utest1abc', amountZatoshis: 1000n, memoText: exact512 }),
    );
    assert.throws(
      () => buildZip321Uri({ address: 'utest1abc', amountZatoshis: 1000n, memoText: 'a'.repeat(513) }),
      RangeError,
    );
  });

  it('rejects multi-recipient .N URIs, unknown req-* params, and memos on transparent/TEX addresses', () => {
    assert.throws(
      () => parseZip321Uri('zcash:utest1a?amount=0.01&address.1=utest1b&amount.1=0.01'),
      /Multi-recipient/,
    );
    assert.throws(
      () => parseZip321Uri('zcash:utest1a?amount=0.01&req-future=1'),
      /Unsupported required/,
    );
    assert.throws(
      () => buildZip321Uri({ address: 'tmTransparentAddr123', amountZatoshis: 1000n, memoText: 'leak' }),
      /forbids memo/,
    );
    assert.throws(
      () => parseZip321Uri('zcash:textest1xyz?amount=0.01&memo=T1ZFUlJVTEU'),
      /forbids memo/,
    );
  });
});

describe('2. Client-Side Reversible PII Vault & Defense-in-Depth Scrubber', () => {
  it('masks RU/KZ names, 12-digit IIN, KZ IBAN, Luhn cards, phones, emails and restores locally', () => {
    assert.equal(isLikelyKazakhIinOrBin('940815301247'), true);
    assert.equal(isValidLuhnCard('4532015112830366'), true);
    assert.equal(isValidLuhnCard('4532015112830367'), false);

    const raw = [
      'Заёмщик: Нұрпейісова Айгерім Болатқызы, ИИН: 981124400518',
      'Тел.: +7 (707) 812-39-10, Email: aigerim.n@mail.kz',
      'IBAN: KZ19722S000009182736, Карта: 4532 0151 1283 0366',
      'Кредитор: ТОО МФО БыстрыйЗайм-КЗ, сумма штрафа 44 800 ₸.',
    ].join('\n');

    const res = redactIntoVault(raw, ['ТОО МФО БыстрыйЗайм-КЗ']);
    assert.ok(!res.redactedText.includes('Нұрпейісова'));
    assert.ok(!res.redactedText.includes('981124400518'));
    assert.ok(!res.redactedText.includes('812-39-10'));
    assert.ok(!res.redactedText.includes('aigerim.n@mail.kz'));
    assert.ok(!res.redactedText.includes('KZ19722S000009182736'));
    assert.ok(!res.redactedText.includes('4532 0151 1283 0366'));
    assert.ok(!res.redactedText.includes('БыстрыйЗайм-КЗ'));
    // Preserves non-PII financial dispute amount
    assert.ok(res.redactedText.includes('44 800 ₸'));

    const restored = rehydrateWithVault(res.redactedText, res.entries);
    assert.equal(restored, raw);
  });

  it('scrubs leaked Zcash viewing/spending keys and API tokens on the server', () => {
    const dirty = 'My key is uviewtest1abcdefghijklmnopqrstuvwxyz0123456789abcdef and sk-proj1234567890123456789012';
    const scrubbed = scrubResidualServerSecrets(dirty);
    assert.ok(scrubbed.scrubbedCount >= 2);
    assert.ok(!scrubbed.cleanText.includes('uviewtest1'));
    assert.ok(!scrubbed.cleanText.includes('sk-proj'));
  });
});

describe('3. Adversarial Payment Attacks (Replay, Tampering, Underpay, Double-Pay, Reorg)', () => {
  const sampleRates = {
    zecUsd: 40,
    usdKzt: 525,
    zecKzt: 21_000,
    source: 'fallback_configured' as const,
    fetchedAt: new Date().toISOString(),
  };

  it('handles Underpayment -> Partial QR Re-Quote -> Memo-Stripped Completion (Unstoppable #10080)', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({
      store,
      scanner,
      singleCaseUsdCents: 40,
      testnetScale: 0.1, // $0.04 at $40/ZEC = 100,000 zatoshis (0.001 TAZ)
    });

    const { order } = await billing.createZcashOrder({
      kind: 'single_case',
      category: 'mfo_debt',
      language: 'ru',
      rates: sampleRates,
      piiRedactedCount: 4,
    });
    assert.equal(order.priceZatoshis, 100_000n);

    // 1. Customer underpays only 40,000 zatoshis
    scanner.outputs = [
      {
        txid: 'tx_underpay_part1_000000000000000000000000000000000000000000000001',
        outputIndex: 0,
        address: order.shieldedAddress,
        amountZatoshis: 40_000n,
        memoText: order.expectedMemo,
        minedHeight: 4_764_000,
        blockTime: 1_797_700_000,
        confirmations: 1,
      },
    ];
    await billing.pollAndReconcile();
    const partial = store.getOrder(order.orderId)!;
    assert.equal(partial.status, 'partially_paid');
    assert.equal(partial.receivedZatoshis, 40_000n);

    // Re-quoted ZIP-321 URI must ask ONLY for remaining 60,000 zatoshis (0.0006 ZEC)
    const remainingUri = billing.buildOrderPaymentUri(partial);
    assert.equal(parseZip321Uri(remainingUri).amountZatoshis, 60_000n);

    // 2. Customer pays remaining 60,000 zatoshis from a mobile wallet that DROPS the memo!
    scanner.outputs.push({
      txid: 'tx_underpay_part2_000000000000000000000000000000000000000000000002',
      outputIndex: 0,
      address: order.shieldedAddress,
      amountZatoshis: 60_000n,
      memoText: null, // Stripped memo!
      minedHeight: 4_764_001,
      blockTime: 1_797_700_075,
      confirmations: 1,
    });
    await billing.pollAndReconcile();
    const settled = store.getOrder(order.orderId)!;
    assert.equal(settled.status, 'paid');
    assert.equal(settled.receivedZatoshis, 100_000n);
    const payments = store.getPaymentsForOrder(order.orderId);
    assert.equal(payments[1]!.matchedBy, 'diversified_address_memo_stripped');
    store.close();
  });

  it('prevents Replay Attack of an already-credited (txid, outputIndex) note onto another order', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });

    const o1 = (
      await billing.createZcashOrder({
        kind: 'single_case',
        category: 'mfo_debt',
        language: 'en',
        rates: sampleRates,
        piiRedactedCount: 1,
      })
    ).order;
    const o2 = (
      await billing.createZcashOrder({
        kind: 'single_case',
        category: 'medical_bill',
        language: 'en',
        rates: sampleRates,
        piiRedactedCount: 1,
      })
    ).order;

    // Pay Order #1
    scanner.outputs = [
      {
        txid: 'tx_legit_note_0000000000000000000000000000000000000000000000000009',
        outputIndex: 0,
        address: o1.shieldedAddress,
        amountZatoshis: o1.priceZatoshis,
        memoText: o1.expectedMemo,
        minedHeight: 4_764_000,
        blockTime: 1_797_700_000,
        confirmations: 2,
      },
    ];
    await billing.pollAndReconcile();
    assert.equal(store.getOrder(o1.orderId)!.status, 'paid');

    // Attacker attempts to replay the exact same (txid, outputIndex=0) claiming Order #2's address/memo
    const replayReport = billing.reconcileSnapshot({
      chainTipHeight: 4_764_001,
      chainTipHash: 'hash2',
      outputs: [
        ...scanner.outputs,
        {
          txid: 'tx_legit_note_0000000000000000000000000000000000000000000000000009',
          outputIndex: 0,
          address: o2.shieldedAddress,
          amountZatoshis: o2.priceZatoshis,
          memoText: o2.expectedMemo,
          minedHeight: 4_764_000,
          blockTime: 1_797_700_000,
          confirmations: 2,
        },
      ],
    });

    assert.equal(replayReport.rejectedReplays, 1);
    assert.equal(store.getOrder(o2.orderId)!.status, 'awaiting_payment');
    assert.equal(store.getOrder(o2.orderId)!.receivedZatoshis, 0n);
    store.close();
  });

  it('handles Double Payment / Overpayment with signed excess refund ticket & single execution lock', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });
    const refundDest = 'utest1customerprivatewalletshieldedrefundaddr';

    const { order } = await billing.createZcashOrder({
      kind: 'single_case',
      category: 'workplace_penalty',
      language: 'ru',
      rates: sampleRates,
      piiRedactedCount: 3,
      refundShieldedAddress: refundDest,
    });

    // Customer accidentally sends TWO separate transactions of 100,000 zatoshis each (2x price!)
    scanner.outputs = [
      {
        txid: 'tx_double_1_000000000000000000000000000000000000000000000000000011',
        outputIndex: 0,
        address: order.shieldedAddress,
        amountZatoshis: 100_000n,
        memoText: order.expectedMemo,
        minedHeight: 4_764_002,
        blockTime: 1_797_700_100,
        confirmations: 1,
      },
      {
        txid: 'tx_double_2_000000000000000000000000000000000000000000000000000022',
        outputIndex: 0,
        address: order.shieldedAddress,
        amountZatoshis: 100_000n,
        memoText: order.expectedMemo,
        minedHeight: 4_764_002,
        blockTime: 1_797_700_105,
        confirmations: 1,
      },
    ];
    await billing.pollAndReconcile();

    const paid = store.getOrder(order.orderId)!;
    assert.equal(paid.status, 'paid');
    assert.equal(paid.receivedZatoshis, 200_000n);
    assert.equal(paid.overpaidZatoshis, 100_000n);
    assert.ok(paid.refundTicketJson, 'Expected signed overpayment excess refund ticket');

    const ticket = JSON.parse(paid.refundTicketJson!);
    assert.equal(ticket.reason, 'overpayment_excess');
    assert.equal(ticket.refundZatoshis, '100000');
    assert.equal(store.verifyRefundTicketSignature(ticket), true);

    // Concurrent execution lock test: first lock succeeds, second concurrent lock is rejected!
    assert.equal(store.tryAcquireProcessingLock(order.orderId), true);
    assert.equal(store.tryAcquireProcessingLock(order.orderId), false);
    store.close();
  });

  it('handles Block Reorg / Rollback: reverts unexecuted orders, suspends Aid Vouchers, and flags completed reorgs', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });

    const v1 = 'OVR-REORG-TEST-0001';
    const v2 = 'OVR-REORG-TEST-0002';
    const v3 = 'OVR-REORG-TEST-0003';

    const pack = (
      await billing.createZcashOrder({
        kind: 'aid_pack_3',
        category: 'aid_pool',
        language: 'en',
        rates: sampleRates,
        piiRedactedCount: 0,
        aidPackTokenHashes: [sha256Hex(v1), sha256Hex(v2), sha256Hex(v3)],
      })
    ).order;

    const single = (
      await billing.createZcashOrder({
        kind: 'single_case',
        category: 'mfo_debt',
        language: 'en',
        rates: sampleRates,
        piiRedactedCount: 2,
      })
    ).order;

    // Block 4,764,010 mines payments for BOTH the Aid Pack and the Single Case
    scanner.tipHeight = 4_764_010;
    scanner.outputs = [
      {
        txid: 'tx_reorg_pack_00000000000000000000000000000000000000000000000000aa',
        outputIndex: 0,
        address: pack.shieldedAddress,
        amountZatoshis: pack.priceZatoshis,
        memoText: pack.expectedMemo,
        minedHeight: 4_764_010,
        blockTime: 1_797_701_000,
        confirmations: 1,
      },
      {
        txid: 'tx_reorg_single_000000000000000000000000000000000000000000000000bb',
        outputIndex: 0,
        address: single.shieldedAddress,
        amountZatoshis: single.priceZatoshis,
        memoText: single.expectedMemo,
        minedHeight: 4_764_010,
        blockTime: 1_797_701_000,
        confirmations: 1,
      },
    ];
    await billing.pollAndReconcile();
    assert.equal(store.getVoucherStatusByHash(sha256Hex(v1))?.status, 'active');

    // Complete inference on `single` before reorg hits
    assert.equal(store.tryAcquireProcessingLock(single.orderId), true);
    store.completeOrderActionable({
      orderId: single.orderId,
      inferenceMode: 'judge_simulated',
      overpaySessionId: 'sess_1',
      drafterOrderId: 'ord_1',
      auditorOrderId: 'ord_2',
      authorizedCents: 25,
      capturedCents: 0.5,
      releasedCents: 24.5,
      groundedFindingsCount: 2,
    });

    // Now simulate a 2-block chain reorg back to 4,764,009 where BOTH transactions vanished!
    scanner.tipHeight = 4_764_009;
    scanner.outputs = [];
    const reorgReport = await billing.pollAndReconcile();

    assert.equal(reorgReport.reorgDetected, true);
    assert.equal(reorgReport.orphanedByReorg, 2);

    // Aid Pack reverts to awaiting_payment AND vouchers are revoked so double-spender cannot redeem them!
    assert.equal(store.getOrder(pack.orderId)!.status, 'awaiting_payment');
    assert.equal(store.getVoucherStatusByHash(sha256Hex(v1))?.status, 'revoked_reorg');
    const dummyTarget = (
      await billing.createZcashOrder({
        kind: 'single_case',
        category: 'mfo_debt',
        language: 'en',
        rates: sampleRates,
        piiRedactedCount: 0,
      })
    ).order;
    assert.equal(store.redeemAidVoucherForOrder(v1, dummyTarget.orderId), false);

    // Already-fulfilled single case is flagged `reorg_review` (`reorgAlert === true`)
    const afterSingle = store.getOrder(single.orderId)!;
    assert.equal(afterSingle.reorgAlert, true);
    assert.equal(afterSingle.status, 'reorg_review');
    store.close();
  });

  it('blocks Amount Tampering, blocks Simulate-Pay when JUDGE_MODE=false, and enforces Zero-PII SQLite disk invariant', async () => {
    const tmpDb = join(process.cwd(), '.data', `sec-test-${Date.now()}.sqlite`);
    const store = new OverruleStore(tmpDb, 'strict-prod-hmac-secret-999999');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner, singleCaseUsdCents: 40 });
    const rates = new RateService(40, 525);
    const overpay = new OverpayClient({ token: null });
    const remedy = new RemedyEngine({ overpay, judgeModeAllowed: true });

    const srv = createOverruleHttpServer({
      store,
      scanner,
      billing,
      rates,
      overpay,
      remedy,
      judgeMode: false, // Production security mode!
      publicDir: join(process.cwd(), 'public'),
      piiVaultTsPath: join(process.cwd(), 'src', 'privacy', 'pii-vault.ts'),
    });

    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const addrInfo = srv.address() as { port: number };
    const base = `http://127.0.0.1:${addrInfo.port}`;

    try {
      // 1. Attempt price tampering + unredacted raw IIN injection over raw HTTP API
      const createRes = await fetch(`${base}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'single_case',
          category: 'mfo_debt',
          language: 'ru',
          priceUsdCents: 1, // Tampered!
          priceZatoshis: '1', // Tampered!
          status: 'paid', // Tampered!
          redactedText:
            'Ахметов Данияр Серикович ИИН 940815301247 требует убрать незаконный штраф 44 800 ₸ и скрытую комиссию 52 700 ₸.',
          piiRedactedCount: 2,
        }),
      });
      assert.equal(createRes.status, 201);
      const created = (await createRes.json()) as { order: { orderId: string; priceUsdCents: number; status: string } };
      assert.equal(created.order.priceUsdCents, 40, 'Server must ignore client-tampered price');
      assert.equal(created.order.status, 'awaiting_payment', 'Server must ignore client-tampered status');

      // 2. Simulate-pay MUST return 403 when JUDGE_MODE=false
      const simRes = await fetch(`${base}/api/orders/${created.order.orderId}/simulate-pay`, {
        method: 'POST',
      });
      assert.equal(simRes.status, 403);

      // 3. Execute before payment MUST return 402
      const unpaidExec = await fetch(`${base}/api/orders/${created.order.orderId}/execute`, {
        method: 'POST',
      });
      assert.equal(unpaidExec.status, 402);
    } finally {
      srv.close();
      store.close();
    }

    // 4. Inspect raw SQLite + WAL bytes on disk: ZERO PII or raw prompt text!
    for (const suffix of ['', '-wal']) {
      const p = `${tmpDb}${suffix}`;
      if (existsSync(p)) {
        const rawBytes = readFileSync(p, 'utf8');
        assert.ok(!rawBytes.includes('940815301247'), `Raw IIN leaked into ${p}`);
        assert.ok(!rawBytes.includes('Ахметов'), `Raw Name leaked into ${p}`);
        assert.ok(!rawBytes.includes('52 700'), `Prompt text leaked into ${p}`);
        rmSync(p, { force: true });
      }
    }
    rmSync(`${tmpDb}-shm`, { force: true });
  });
});

describe('4. Deterministic Quote Grounding & Overpay Automatic Model Fallback', () => {
  it('verifies real source excerpts and rejects hallucinated quotes', () => {
    const source =
      '1. За 14 дней просрочки начислена договорная пеня 4% в день на общую сумму 44 800 ₸.';
    assert.equal(
      isExcerptGroundedInSource(source, 'договорная пеня 4% в день на общую сумму 44 800 ₸'),
      true,
    );
    assert.equal(
      isExcerptGroundedInSource(source, 'штраф за досрочное погашение в размере 99 000 ₸'),
      false,
    );
  });

  it('automatically falls back to secondary Overpay model on upstream_unavailable without conflicting auth keys', async () => {
    const calls: Array<{ url: string; body: Record<string, unknown> | null }> = [];
    const origFetch = globalThis.fetch;

    let orderCounter = 0;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;
      calls.push({ url, body });

      if (url.endsWith('/api/v1/orders') && init?.method === 'POST') {
        // Verify Overpay OpenAPI rule: NEVER send both spend_authorization_id and authorization_cents
        assert.ok(
          !(body?.spend_authorization_id && body?.authorization_cents),
          'Must not send conflicting authorization parameters',
        );
        orderCounter += 1;
        return new Response(
          JSON.stringify({
            data: { id: `ovp_ord_${orderCounter}`, payment_status: 'paid', fulfillment_status: 'processing' },
            payment: { status: 'fully_paid' },
          }),
          { status: 201 },
        );
      }

      if (url.includes('/api/v1/orders/ovp_ord_1')) {
        // Primary model fails with upstream_unavailable (0¢ charged)
        return new Response(
          JSON.stringify({
            data: {
              id: 'ovp_ord_1',
              fulfillment_status: 'rejected',
              authorized_cents: 25,
              captured_cents: 0,
              released_cents: 25,
              settled_amount_cents: 0,
              rejection: { reason_code: 'upstream_unavailable', message: 'Primary provider busy' },
            },
          }),
          { status: 200 },
        );
      }

      if (url.includes('/api/v1/orders/ovp_ord_2')) {
        return new Response(
          JSON.stringify({
            data: {
              id: 'ovp_ord_2',
              fulfillment_status: 'delivered',
              authorized_cents: 25,
              captured_cents: 0.37,
              released_cents: 24.63,
              settled_amount_cents: 0.37,
              delivered_content: JSON.stringify({
                error: false,
                model: 'deepseek/deepseek-chat',
                description: '{"verdict":"ACTIONABLE"}',
                charged_cents: 0.37,
              }),
            },
          }),
          { status: 200 },
        );
      }

      return new Response('{}', { status: 200 });
    }) as typeof fetch;

    try {
      const client = new OverpayClient({ baseUrl: 'https://overpay.com', token: 'test_token_64_chars' });
      const turn = await client.runMeteredTurn({
        model: 'openai/gpt-5-mini',
        fallbackModel: 'deepseek/deepseek-chat',
        spendAuthorizationId: 'sa_123',
        clientSessionId: 'overrule:test',
        idempotencyKey: 'idem-key-1',
        messages: [{ role: 'user', content: 'Audit test' }],
      });

      assert.equal(turn.usedFallback, true);
      assert.equal(turn.modelUsed, 'deepseek/deepseek-chat');
      assert.equal(turn.capturedCents, 0.37);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
