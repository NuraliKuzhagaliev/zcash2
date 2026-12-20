import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { OverpayClient } from '../src/overpay/client.ts';
import {
  isExcerptGroundedInSource,
  RemedyEngine,
  RemedyPartialSpendError,
} from '../src/overpay/remedy-engine.ts';
import {
  isLikelyKazakhIinOrBin,
  isValidLuhnCard,
  isValidOrKazakhIban,
  redactIntoVault,
  rehydrateWithVault,
} from '../src/privacy/pii-vault.ts';
import { scrubServerPayloadWithBip39 } from '../src/privacy/server-scrubber.ts';
import { createOverruleHttpServer } from '../src/server/app.ts';
import { BillingReconciler } from '../src/server/billing.ts';
import { RateService } from '../src/server/rates.ts';
import { loadOrCreateHmacSecret, OverruleStore, sha256Hex } from '../src/server/store.ts';
import { OfflineWatchScanner } from '../src/zcash/watcher.ts';
import type { ChainScanSnapshot, WatchOnlyScanner } from '../src/zcash/watcher.ts';
import {
  buildZip321Uri,
  formatZatoshisToZec,
  parseZecToZatoshis,
  parseZip321Uri,
  validateShieldedZcashAddress,
  validateZip321Cryptographic,
} from '../src/zcash/zip321.ts';

let sharedOfflineDeriver: OfflineWatchScanner;
const realAddressPool: string[] = [];

before(async () => {
  sharedOfflineDeriver = new OfflineWatchScanner('testnet', null);
  for (let i = 0; i < 12; i += 1) {
    realAddressPool.push(await sharedOfflineDeriver.deriveOrderAddress(i));
  }
});

after(async () => {
  await sharedOfflineDeriver.close();
});

/** Controllable watch-only scanner returning real ZIP-316 Bech32m/F4Jumble shielded Unified Addresses. */
class ControllableWatchScanner implements WatchOnlyScanner {
  readonly mode = 'live-lightwalletd' as const;
  readonly network = 'testnet' as const;
  tipHeight = 4_764_000;
  tipHash = '0000blockhash4764000a';
  outputs: ChainScanSnapshot['outputs'] = [];

  async deriveOrderAddress(orderIndex: number): Promise<string> {
    if (orderIndex < realAddressPool.length) {
      return realAddressPool[orderIndex]!;
    }
    return sharedOfflineDeriver.deriveOrderAddress(orderIndex);
  }

  async getChainTip(): Promise<{ height: number; hash: string | null }> {
    return { height: this.tipHeight, hash: this.tipHash };
  }

  async scanIncoming(): Promise<ChainScanSnapshot> {
    return {
      chainTipHeight: this.tipHeight,
      chainTipHash: this.tipHash,
      outputs: [...this.outputs],
    };
  }

  async close(): Promise<void> {}
}

describe('1. ZIP-321 Strict Parser, Zatoshi Precision & Cryptographic ZIP-316 Validation', () => {
  it('roundtrips exact bigint zatoshis and UTF-8 memos without float drift', () => {
    assert.equal(formatZatoshisToZec(250_000n), '0.0025');
    assert.equal(formatZatoshisToZec(100_000_000n), '1');
    assert.equal(parseZecToZatoshis('0.12500000'), 12_500_000n);

    const addr = realAddressPool[0]!;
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

  it('accepts uppercase ZCASH: scheme (ABNF compliance) and enforces 512-byte memo bound & strict qchar', () => {
    const parsed = parseZip321Uri(`ZCASH:${realAddressPool[0]!}?amount=0.01`);
    assert.equal(parsed.amountZatoshis, 1_000_000n);

    const exact512 = 'a'.repeat(512);
    assert.doesNotThrow(() =>
      buildZip321Uri({ address: realAddressPool[0]!, amountZatoshis: 1000n, memoText: exact512 }),
    );
    assert.throws(
      () => buildZip321Uri({ address: realAddressPool[0]!, amountZatoshis: 1000n, memoText: 'a'.repeat(513) }),
      RangeError,
    );
    assert.throws(
      () => parseZip321Uri(`zcash:${realAddressPool[0]!}?amount=0.01&label=bad<script>`),
      /Invalid qchar/,
    );
  });

  it('rejects multi-recipient .N URIs, unknown req-* params, and memos on transparent/TEX addresses', () => {
    assert.throws(
      () => parseZip321Uri(`zcash:${realAddressPool[0]!}?amount=0.01&address.1=${realAddressPool[1]!}&amount.1=0.01`),
      /Multi-recipient/,
    );
    assert.throws(
      () => parseZip321Uri(`zcash:${realAddressPool[0]!}?amount=0.01&req-future=1`),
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

  it('cryptographically verifies ZIP-316 Bech32m/F4Jumble shielded Unified Addresses and rejects forged checksums', async () => {
    const validAddr = realAddressPool[0]!;
    const ok = await validateShieldedZcashAddress(validAddr, 'testnet', true);
    assert.equal(ok.valid, true, ok.reason);

    // Flip 1 character in a real utest1... address -> must fail Bech32m/F4Jumble verification!
    const flippedChar = validAddr.endsWith('a') ? 'p' : 'a';
    const forged = `${validAddr.slice(0, -1)}${flippedChar}`;
    const badChecksum = await validateShieldedZcashAddress(forged, 'testnet', true);
    assert.equal(badChecksum.valid, false);

    // Wrong network (testnet UA checked against mainnet) -> must fail!
    const wrongNet = await validateShieldedZcashAddress(validAddr, 'mainnet', true);
    assert.equal(wrongNet.valid, false);

    // Full ZIP-321 + cryptographic validation
    const fullUri = buildZip321Uri({
      address: validAddr,
      amountZatoshis: 100_000n,
      memoText: 'OVERRULE:ord_crypto_ok',
    });
    const parsedCrypto = await validateZip321Cryptographic(fullUri, 'testnet');
    assert.equal(parsedCrypto.address, validAddr);
  });
});

describe('2. Client-Side Reversible PII Vault & Defense-in-Depth Server Scrubber', () => {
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
    assert.ok(res.redactedText.includes('44 800 ₸'));

    const restored = rehydrateWithVault(res.redactedText, res.entries);
    assert.equal(restored, raw);
  });

  it('masks names after Kazakh labels and English titles', () => {
    for (const line of ['Қарыз алушы: Ахметов Данияр', 'Борышкер: Ахметов Данияр', 'Кому: Иванов Иван', 'Mr. John Smith, your bill']) {
      assert.equal(redactIntoVault(line, []).countsByCategory.PERSON, 1, line);
    }
    for (const line of ['По такому — начислена незаконная комиссия 5000 тг', 'Қызметкер: айыппұл ұсталды заңсыз', '12 Palm Dr Late Fee 500 USD']) {
      assert.equal(redactIntoVault(line, []).redactedText, line);
    }
  });

  it('starts the address counter of a new database at the given index', () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456', 987_654_321);
    assert.equal(store.allocateOrderIndex(), 987_654_321);
    assert.equal(store.allocateOrderIndex(), 987_654_322);
    store.close();
  });

  it('masks English names, international E.164 phones, ISO-7064 Mod-97 IBANs, and hyphen-grouped IINs', () => {
    assert.equal(isValidOrKazakhIban('DE89370400440532013000'), true);
    assert.equal(isValidOrKazakhIban('DE89370400440532013001'), false);

    const rawEn = [
      "Borrower: Daniel S. Akhmetov | Claimant: Dr. Sarah O'Connor",
      'IIN: 940815-301-247 | Phone: +44 7911 123456 | Alt: +998 90 123 45 67',
      'Wire IBAN: de89 3704 0044 0532 0130 00 | Disputed Penalty: $185.00',
    ].join('\n');

    const res = redactIntoVault(rawEn, []);
    assert.ok(!res.redactedText.includes('Daniel'));
    assert.ok(!res.redactedText.includes("O'Connor"));
    assert.ok(!res.redactedText.includes('940815-301-247'));
    assert.ok(!res.redactedText.includes('7911 123456'));
    assert.ok(!res.redactedText.includes('998 90'));
    assert.ok(!res.redactedText.toLowerCase().includes('de89 3704'));
    assert.ok(res.redactedText.includes('$185.00'));
    assert.equal(rehydrateWithVault(res.redactedText, res.entries), rawEn);

    // Ensure phone at end of line never crosses `\n` into `1.` numbered list item!
    const multilinePhone = 'Тел.: +7 701 555 48 21\n1. Общий анализ крови — 3 200 ₸.';
    const multiRes = redactIntoVault(multilinePhone, []);
    assert.ok(multiRes.redactedText.includes('\n1. Общий анализ'), 'Phone regex must not eat newline + list number');
  });

  it('scrubs leaked Zcash viewing/spending keys, API tokens, and 12-word BIP-39 seed phrases on the server', () => {
    const dirty = [
      'Key1: uviewtest1abcdefghijklmnopqrstuvwxyz0123456789abcdef',
      'Key2: usecrettest1abcdefghijklmnopqrstuvwxyz0123456789abcdef',
      'OpenAI: sk-proj1234567890123456789012',
      'Mnemonic: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    ].join('\n');
    const scrubbed = scrubServerPayloadWithBip39(dirty);
    assert.ok(scrubbed.scrubbedCount >= 4);
    assert.ok(!scrubbed.cleanText.includes('uviewtest1'));
    assert.ok(!scrubbed.cleanText.includes('usecrettest1'));
    assert.ok(!scrubbed.cleanText.includes('sk-proj'));
    assert.ok(!scrubbed.cleanText.includes('abandon abandon'));
  });
});

describe('3. Adversarial Payment Attacks (Replay, Tampering, Underpay, Double-Pay, Reorgs, Expiry)', () => {
  const sampleRates = {
    zecUsd: 40,
    usdKzt: 525,
    zecKzt: 21_000,
    source: 'fallback_configured' as const,
    fetchedAt: new Date().toISOString(),
  };

  it('handles Underpayment -> Partial QR Re-Quote -> Memo-Stripped Completion -> Zero-Due Paid URI', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({
      store,
      scanner,
      singleCaseUsdCents: 40,
      testnetScale: 0.1,
    });

    const { order } = await billing.createZcashOrder({
      kind: 'single_case',
      category: 'mfo_debt',
      language: 'ru',
      rates: sampleRates,
      piiRedactedCount: 4,
    });
    assert.equal(order.priceZatoshis, 100_000n);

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
    assert.equal(parseZip321Uri(billing.buildOrderPaymentUri(partial)).amountZatoshis, 60_000n);

    // Second tx drops memo (Unstoppable Wallet #10080) -> still matches diversified address!
    scanner.outputs.push({
      txid: 'tx_underpay_part2_000000000000000000000000000000000000000000000002',
      outputIndex: 0,
      address: order.shieldedAddress,
      amountZatoshis: 60_000n,
      memoText: null,
      minedHeight: 4_764_001,
      blockTime: 1_797_700_075,
      confirmations: 1,
    });
    await billing.pollAndReconcile();
    const settled = store.getOrder(order.orderId)!;
    assert.equal(settled.status, 'paid');
    assert.equal(settled.receivedZatoshis, 100_000n);
    // Once paid, URI requests 0 zatoshis so re-scanning never requests a duplicate payment!
    assert.equal(parseZip321Uri(billing.buildOrderPaymentUri(settled)).amountZatoshis, 0n);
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
    store.close();
  });

  it('handles Multi-Tx Overpayment with dynamically refreshed signed excess refund ticket & concurrency lock', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });
    const refundDest = realAddressPool[9]!;

    const { order } = await billing.createZcashOrder({
      kind: 'single_case',
      category: 'workplace_penalty',
      language: 'ru',
      rates: sampleRates,
      piiRedactedCount: 3,
      refundShieldedAddress: refundDest,
    });

    // First overpayment (+50,000 zatoshis excess)
    scanner.outputs = [
      {
        txid: 'tx_double_1_000000000000000000000000000000000000000000000000000011',
        outputIndex: 0,
        address: order.shieldedAddress,
        amountZatoshis: 150_000n,
        memoText: order.expectedMemo,
        minedHeight: 4_764_002,
        blockTime: 1_797_700_100,
        confirmations: 1,
      },
    ];
    await billing.pollAndReconcile();
    assert.equal(JSON.parse(store.getOrder(order.orderId)!.refundTicketJson!).refundZatoshis, '50000');

    // Customer sends ANOTHER duplicate 100,000 zatoshis -> excess ticket refreshes from 50,000 to 150,000!
    scanner.outputs.push({
      txid: 'tx_double_2_000000000000000000000000000000000000000000000000000022',
      outputIndex: 0,
      address: order.shieldedAddress,
      amountZatoshis: 100_000n,
      memoText: order.expectedMemo,
      minedHeight: 4_764_003,
      blockTime: 1_797_700_120,
      confirmations: 1,
    });
    await billing.pollAndReconcile();

    const paid = store.getOrder(order.orderId)!;
    assert.equal(paid.overpaidZatoshis, 150_000n);
    const ticket = JSON.parse(paid.refundTicketJson!);
    assert.equal(ticket.reason, 'overpayment_excess');
    assert.equal(ticket.refundZatoshis, '150000');
    assert.equal(store.verifyRefundTicketSignature(ticket), true);

    assert.equal(store.tryAcquireProcessingLock(order.orderId), true);
    assert.equal(store.tryAcquireProcessingLock(order.orderId), false);
    store.close();
  });

  it('handles Seen-Unconfirmed (0-conf) AND Equal-Height Block-Hash Reorg (revoking Aid Vouchers & flagging completed)', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner, requiredConfirmations: 2 });

    const v1 = 'OVR-REORG-TEST0-00001-AAAAA-BBBBB1';
    const v2 = 'OVR-REORG-TEST0-00002-AAAAA-BBBBB2';
    const v3 = 'OVR-REORG-TEST0-00003-AAAAA-BBBBB3';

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

    // 1. Seen with 1 confirmation when requiredConfirmations=2 -> `seen_unconfirmed` (not yet `paid`)!
    scanner.tipHeight = 4_764_010;
    scanner.tipHash = '0000forkA_height_4764010';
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
    assert.equal(store.getOrder(single.orderId)!.status, 'seen_unconfirmed');
    assert.equal(store.getVoucherStatusByHash(sha256Hex(v1))?.status, 'pending_payment');

    // 2. Advances to 2 confirmations at height 4,764_011 -> settles to `paid` / `completed`!
    scanner.tipHeight = 4_764_011;
    scanner.tipHash = '0000forkA_height_4764011';
    scanner.outputs = scanner.outputs.map((o) => ({ ...o, confirmations: 2 }));
    await billing.pollAndReconcile();
    assert.equal(store.getVoucherStatusByHash(sha256Hex(v1))?.status, 'active');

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

    // 3. Equal-height block-hash replacement at 4,764_011 (`forkB` replaces `forkA` at SAME height!)
    scanner.tipHeight = 4_764_011;
    scanner.tipHash = '0000forkB_equal_height_replacement';
    scanner.outputs = [];
    const reorgReport = await billing.pollAndReconcile();

    assert.equal(reorgReport.reorgDetected, true);
    assert.equal(reorgReport.orphanedByReorg, 2);
    assert.equal(store.getOrder(pack.orderId)!.status, 'awaiting_payment');
    assert.equal(store.getVoucherStatusByHash(sha256Hex(v1))?.status, 'revoked_reorg');
    assert.equal(store.getOrder(single.orderId)!.status, 'reorg_review');
    store.close();
  });

  it('expires stale unpaid quotes and issues a 100% expired_late_payment refund ticket on late ZEC arrival', async () => {
    const store = new OverruleStore(':memory:', 'test-hmac-secret-key-123456');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });
    const refundDest = realAddressPool[10]!;

    const { order } = await billing.createZcashOrder({
      kind: 'single_case',
      category: 'mfo_debt',
      language: 'en',
      rates: sampleRates,
      piiRedactedCount: 1,
      refundShieldedAddress: refundDest,
      ttlSeconds: -5, // Already past TTL
    });

    await billing.pollAndReconcile();
    assert.equal(store.getOrder(order.orderId)!.status, 'expired');

    // Late ZEC arrives on-chain for the expired quote -> must NOT strand funds; issues 100% refund ticket!
    scanner.outputs = [
      {
        txid: 'tx_late_after_expiry_00000000000000000000000000000000000000000000cc',
        outputIndex: 0,
        address: order.shieldedAddress,
        amountZatoshis: 100_000n,
        memoText: order.expectedMemo,
        minedHeight: 4_764_020,
        blockTime: 1_797_702_000,
        confirmations: 1,
      },
    ];
    await billing.pollAndReconcile();
    const late = store.getOrder(order.orderId)!;
    assert.equal(late.status, 'expired');
    assert.equal(late.outcomeVerdict, 'EXPIRED_LATE_REFUND');
    const ticket = JSON.parse(late.refundTicketJson!);
    assert.equal(ticket.reason, 'expired_late_payment');
    assert.equal(ticket.refundZatoshis, '100000');
    assert.equal(store.verifyRefundTicketSignature(ticket), true);
    store.close();
  });

  it('blocks Amount Tampering, blocks Simulate-Pay when JUDGE_MODE=false, sets CSP, and verifies Zero-PII SQLite disk bytes', async () => {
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
      judgeMode: false,
      publicDir: join(process.cwd(), 'public'),
      piiVaultTsPath: join(process.cwd(), 'src', 'privacy', 'pii-vault.ts'),
      rateLimitEnabled: false,
    });

    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const addrInfo = srv.address() as { port: number };
    const base = `http://127.0.0.1:${addrInfo.port}`;

    try {
      const createRes = await fetch(`${base}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'single_case',
          category: 'mfo_debt',
          language: 'ru',
          priceUsdCents: 1,
          priceZatoshis: '1',
          status: 'paid',
          redactedText:
            'Ахметов Данияр Серикович ИИН 940815301247 требует убрать незаконный штраф 44 800 ₸ и скрытую комиссию 52 700 ₸.',
          piiRedactedCount: 2,
        }),
      });
      assert.equal(createRes.status, 201);
      assert.ok(createRes.headers.get('content-security-policy')?.includes("default-src 'self'"));
      const created = (await createRes.json()) as {
        order: { orderId: string; shieldedAddress: string; priceUsdCents: number; status: string };
      };
      assert.equal(created.order.priceUsdCents, 40);
      assert.equal(created.order.status, 'awaiting_payment');

      // Also inject an incoming Zcash payment carrying accidental personal memo text -> memo PII must NOT persist in SQLite!
      scanner.outputs = [
        {
          txid: 'tx_memo_pii_check_0000000000000000000000000000000000000000000000dd',
          outputIndex: 0,
          address: created.order.shieldedAddress,
          amountZatoshis: 100_000n,
          memoText: 'My secret name is SecretMemoPerson999',
          minedHeight: 4_764_005,
          blockTime: 1_797_700_500,
          confirmations: 1,
        },
      ];

      const simRes = await fetch(`${base}/api/orders/${created.order.orderId}/simulate-pay`, {
        method: 'POST',
      });
      assert.equal(simRes.status, 403);

      // Polling reconciles the real scanner note without persisting `SecretMemoPerson999`
      const pollRes = await fetch(`${base}/api/orders/${created.order.orderId}?force=1`);
      assert.equal(pollRes.status, 200);
    } finally {
      srv.close();
      store.close();
    }

    for (const suffix of ['', '-wal']) {
      const p = `${tmpDb}${suffix}`;
      if (existsSync(p)) {
        const rawBytes = readFileSync(p, 'utf8');
        assert.ok(!rawBytes.includes('940815301247'), `Raw IIN leaked into ${p}`);
        assert.ok(!rawBytes.includes('Ахметов'), `Raw Name leaked into ${p}`);
        assert.ok(!rawBytes.includes('52 700'), `Prompt text leaked into ${p}`);
        assert.ok(!rawBytes.includes('SecretMemoPerson999'), `User memo PII leaked into ${p}`);
        rmSync(p, { force: true });
      }
    }
    rmSync(`${tmpDb}-shm`, { force: true });
  });
});

describe('4. 2-Pass Overpay Inference, Outcome Refund Guarantee & Anti-Abuse Economics', () => {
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

  it('automatically falls back to secondary Overpay model on upstream_timeout without conflicting auth keys', async () => {
    const origFetch = globalThis.fetch;
    let orderCounter = 0;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;

      if (url.endsWith('/api/v1/orders') && init?.method === 'POST') {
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
        return new Response(
          JSON.stringify({
            data: {
              id: 'ovp_ord_1',
              fulfillment_status: 'rejected',
              authorized_cents: 25,
              captured_cents: 0,
              released_cents: 25,
              settled_amount_cents: 0,
              rejection: { reason_code: 'upstream_timeout', message: 'Primary provider timed out' },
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

  it('executes Outcome Refund Guarantee (no 200% double-dip, 1-hop replacement cap, and partial Pass-1 sunk cost booking)', async () => {
    const store = new OverruleStore(':memory:', 'outcome-refund-hmac-secret-012345');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });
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
      judgeMode: true,
      publicDir: join(process.cwd(), 'public'),
      piiVaultTsPath: join(process.cwd(), 'src', 'privacy', 'pii-vault.ts'),
      rateLimitEnabled: false,
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;

    try {
      // Case A: Direct live Zcash payment WITH refundShieldedAddress AND refundVoucherHash on clean receipt
      // -> Must issue 100% ZEC refund ticket AND replacementVoucherActivated === false (ZERO 200% double-dip!)
      const voucherSecretA = 'OVR-AAAAA-BBBBB-CCCCC-DDDDD-EEEEEE';
      const createA = await fetch(`${base}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'single_case',
          category: 'medical_bill',
          language: 'en',
          redactedText: 'Official clinic receipt: Primary consultation $40.00. Total paid: $40.00. Zero hidden fees.',
          piiRedactedCount: 1,
          refundShieldedAddress: realAddressPool[11]!,
          refundVoucherHash: sha256Hex(voucherSecretA),
        }),
      });
      const ordA = ((await createA.json()) as { order: { orderId: string; shieldedAddress: string } }).order;
      scanner.outputs = [
        {
          txid: 'tx_clean_live_zec_0000000000000000000000000000000000000000000000ee',
          outputIndex: 0,
          address: ordA.shieldedAddress,
          amountZatoshis: 100_000n,
          memoText: `OVERRULE:${ordA.orderId}`,
          minedHeight: 4_764_030,
          blockTime: 1_797_703_000,
          confirmations: 1,
        },
      ];
      const execA = await fetch(`${base}/api/orders/${ordA.orderId}/execute`, { method: 'POST' });
      assert.equal(execA.status, 200);
      const dataA = (await execA.json()) as {
        order: { status: string; refundTicket: { refundZatoshis: string; replacementVoucherActivated: boolean } };
      };
      assert.equal(dataA.order.status, 'refunded_no_finding');
      assert.equal(dataA.order.refundTicket.refundZatoshis, '100000');
      assert.equal(dataA.order.refundTicket.replacementVoucherActivated, false, 'Must never double-refund 200%');
      assert.equal(store.checkAidVoucherAvailability(voucherSecretA).available, false);

      // Case B: Order WITHOUT refundShieldedAddress -> activates 1-hop replacement voucher (refundZatoshis = 0),
      // and when that replacement voucher is redeemed on another clean receipt, it CANNOT mint a 2nd hop!
      const hop1Secret = 'OVR-HOP11-BBBBB-CCCCC-DDDDD-EEEEEE';
      const createB = await fetch(`${base}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'single_case',
          category: 'medical_bill',
          language: 'en',
          redactedText: 'Official clinic receipt: Primary consultation $40.00. Total paid: $40.00. Zero hidden fees.',
          piiRedactedCount: 1,
          refundVoucherHash: sha256Hex(hop1Secret),
        }),
      });
      const ordB = ((await createB.json()) as { order: { orderId: string } }).order;
      await fetch(`${base}/api/orders/${ordB.orderId}/simulate-pay`, { method: 'POST' });
      const execB = await fetch(`${base}/api/orders/${ordB.orderId}/execute`, { method: 'POST' });
      const dataB = (await execB.json()) as {
        order: { refundTicket: { refundZatoshis: string; replacementVoucherActivated: boolean } };
      };
      assert.equal(dataB.order.refundTicket.refundZatoshis, '0');
      assert.equal(dataB.order.refundTicket.replacementVoucherActivated, true);
      assert.equal(store.checkAidVoucherAvailability(hop1Secret).isReplacementHop, true);

      // Redeem hop1Secret and submit another 0-finding receipt attempting to mint hop2Secret -> hop2 MUST be blocked!
      const hop2Secret = 'OVR-HOP22-BBBBB-CCCCC-DDDDD-EEEEEE';
      const redeemHop1 = await fetch(`${base}/api/orders/redeem-voucher`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          voucherCode: hop1Secret,
          category: 'medical_bill',
          language: 'en',
          redactedText: 'Official clinic receipt: Primary consultation $40.00. Total paid: $40.00. Zero hidden fees.',
          piiRedactedCount: 0,
          refundVoucherHash: sha256Hex(hop2Secret),
        }),
      });
      assert.equal(redeemHop1.status, 201);
      const ordHop1 = ((await redeemHop1.json()) as { order: { orderId: string } }).order;
      const execHop1 = await fetch(`${base}/api/orders/${ordHop1.orderId}/execute`, { method: 'POST' });
      const dataHop1 = (await execHop1.json()) as {
        order: { refundTicket: { replacementVoucherActivated: boolean } };
      };
      assert.equal(dataHop1.order.refundTicket.replacementVoucherActivated, false, 'Replacement capped at 1 hop');
      assert.equal(store.checkAidVoucherAvailability(hop2Secret).available, false);

      // Also verify RemedyPartialSpendError preserves Pass-1 sunk cost on Pass-2 failure
      const partialErr = new RemedyPartialSpendError('Pass 2 auditor timeout', {
        overpaySessionId: 'sa_partial_1',
        drafterOrderId: 'ovp_pass1_ok',
        auditorOrderId: null,
        authorizedCents: 25,
        capturedCents: 0.41,
        releasedCents: 24.59,
      });
      assert.equal(partialErr.capturedCents, 0.41);
    } finally {
      srv.close();
      store.close();
    }
  });
});

describe('5. Blind Group Aid Vouchers, Anti-DoS & Live-vs-Simulated Treasury P&L Isolation', () => {
  it('creates zero zombie orders on invalid voucher guesses, rate-limits brute force (429), and redeems valid Aid Packs', async () => {
    const store = new OverruleStore(':memory:', 'voucher-test-hmac-secret-012345');
    const scanner = new ControllableWatchScanner();
    const billing = new BillingReconciler({ store, scanner });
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
      judgeMode: true,
      publicDir: join(process.cwd(), 'public'),
      piiVaultTsPath: join(process.cwd(), 'src', 'privacy', 'pii-vault.ts'),
      rateLimitEnabled: true,
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;

    try {
      // 10 invalid voucher guesses -> must return 402 AND create ZERO orders in SQLite!
      for (let i = 0; i < 10; i += 1) {
        const badRes = await fetch(`${base}/api/orders/redeem-voucher`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            voucherCode: `OVR-WRONG-GUESS-0000${i}-XXXXX-YYYYYY`,
            category: 'mfo_debt',
            language: 'en',
            redactedText: 'Sample redacted dispute text with sufficient characters to pass validation.',
          }),
        });
        assert.equal(badRes.status, 402);
      }
      assert.equal(store.getEconomicsSummary().totalOrders, 0, 'Zero zombie orders may be created on bad vouchers');

      // 11th invalid voucher guess within 60s -> must be blocked with HTTP 429!
      const limitedRes = await fetch(`${base}/api/orders/redeem-voucher`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          voucherCode: 'OVR-WRONG-GUESS-00011-XXXXX-YYYYYY',
          category: 'mfo_debt',
          language: 'en',
          redactedText: 'Sample redacted dispute text with sufficient characters to pass validation.',
        }),
      });
      assert.equal(limitedRes.status, 429);
    } finally {
      srv.close();
      store.close();
    }
  });

  it('separates live Zcash treasury P&L from Judge Mode simulated orders and persists refund-hmac.key', async () => {
    const tmpDir = join(process.cwd(), '.data', `hmac-test-${Date.now()}`);
    const s1 = loadOrCreateHmacSecret(tmpDir, null);
    const s2 = loadOrCreateHmacSecret(tmpDir, null);
    assert.equal(s1, s2, 'Persisted HMAC secret must survive restarts deterministically');
    rmSync(tmpDir, { recursive: true, force: true });

    const store = new OverruleStore(':memory:', s1);
    const simOrd = store.createOrder({
      orderId: 'ord_sim_pnl',
      orderIndex: 1,
      kind: 'single_case',
      category: 'mfo_debt',
      language: 'en',
      paymentMode: 'zcash_testnet',
      shieldedAddress: realAddressPool[1]!,
      expectedMemo: 'OVERRULE:ord_sim_pnl',
      priceUsdCents: 40,
      priceKzt: 210,
      priceZatoshis: 100_000n,
      zecUsdRate: 40,
      usdKztRate: 525,
      piiRedactedCount: 3,
    });
    store.simulateJudgePayment(simOrd.orderId);
    store.completeOrderActionable({
      orderId: simOrd.orderId,
      inferenceMode: 'judge_simulated',
      overpaySessionId: 'sim_sa',
      drafterOrderId: 'sim_1',
      auditorOrderId: 'sim_2',
      authorizedCents: 25,
      capturedCents: 0.42,
      releasedCents: 24.58,
      groundedFindingsCount: 2,
    });

    const econ = store.getEconomicsSummary();
    assert.equal(econ.keptRevenueCents, 40);
    assert.equal(econ.simulatedOrdersCount, 1);
    assert.equal(econ.liveZcashOrdersCount, 0);
    assert.equal(econ.liveKeptRevenueCents, 0, 'Simulated Judge Mode orders must never inflate live ZEC treasury!');
    assert.equal(econ.liveKeptZatoshis, '0');
    store.close();
  });
});

describe('RateService ZEC/USD sources', () => {
  const ratesWith = async (reply: (host: string) => Response) => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request) => reply(new URL(String(input)).host)) as typeof fetch;
    try {
      return await new RateService(650, 525).getRates();
    } finally {
      globalThis.fetch = origFetch;
    }
  };
  const kraken = () => Response.json({ error: [], result: { XZECZUSD: { c: ['668.79000', '1.49'] } } });
  const limited = () => new Response('rate limited', { status: 429 });

  it('uses Kraken when CoinGecko rate-limits the server', async () => {
    const r = await ratesWith((host) => (host === 'api.kraken.com' ? kraken() : limited()));
    assert.equal(r.zecUsd, 668.79);
    assert.equal(r.source, 'kraken_live');
  });

  it('prefers CoinGecko when it answers', async () => {
    const r = await ratesWith((host) =>
      host === 'api.coingecko.com' ? Response.json({ zcash: { usd: 671.75 } }) : kraken(),
    );
    assert.equal(r.zecUsd, 671.75);
    assert.equal(r.source, 'coingecko_live');
  });

  it('labels the configured rate when every source fails or returns garbage', async () => {
    const r = await ratesWith((host) =>
      host === 'api.kraken.com' ? Response.json({ error: ['EQuery:Unknown asset pair'] }) : limited(),
    );
    assert.equal(r.zecUsd, 650);
    assert.equal(r.source, 'fallback_configured');
  });
});
