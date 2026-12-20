/**
 * Live Zcash Testnet End-to-End Watch-Only Detection Proof (`npm run test:live`).
 *
 * Connects `LiveZcashWatchScanner` directly to `https://testnet.zec.rocks:443`, verifies the
 * canonical NU8 testnet checkpoint, imports a public read-only Zcash Testnet Unified Full Viewing Key
 * (`uviewtest1...` with real mined Ironwood shielded transactions at blocks 4,762,673..4,762,739,
 * published under MIT license by `gennadiy0041/zcash-build-weekend-kz`), scans live compact blocks,
 * trial-decrypts the real shielded notes & ZIP-302 memos on-chain, feeds them into `OverruleStore`
 * + `BillingReconciler`, and verifies automatic `awaiting_payment -> paid` settlement!
 *
 * Requires NO wallet, NO spending keys, and NO faucet coins — reproducible by any judge in ~15s.
 */
import assert from 'node:assert/strict';
import { LiveZcashWatchScanner } from '../zcash/watcher.ts';
import { formatZatoshisToZec, validateShieldedZcashAddress } from '../zcash/zip321.ts';
import { BillingReconciler } from '../server/billing.ts';
import { OverruleStore } from '../server/store.ts';

// Public read-only Zcash Testnet audit UFVK with 6 mined Ironwood transactions at heights 4,762,673..4,762,739
// Attribution: public testnet demo fixture from gennadiy0041/zcash-build-weekend-kz (MIT License)
const PUBLIC_TESTNET_AUDIT_UFVK =
  'uviewtest1wtyalf7xlk9ecycc663a9f5ayff5mz629j50sf7z5fgnf0rcvpu7tratnk9vcz5awl4vg4f2f242pth52yzmjkegy70hvlnnwxulxkzmcav3yuvtmpjvya204kk8qt0uq49v6ygc30dn3a9nwahczssxe3cvl8qmr87qesp50u0t4uku09jm88gtgfme6yea6nlft4akfqqnddx35ff6tu6djd2845sfqtyu6nzdjcy3sw86uyxu8z2vgxgxns4zvk89ldhnj6r5x7cyru8hgyzvxsccyst4f5m5gykr2pze9q7u7744cxgya08ec0kqat29e3gzwlln7etrekxf9h98yareth0kdsxz9h7aqsw8q8jnypyrrcayp0ja8xw9llelynn4snvmr0zgx4mntcu28c2ft45pz6zkh4q6nntfyu9nkjxyfk8wdzvwea6hzc9r2qhanlwvvx5gkqr0ek7hacnunay5vpdc99a58sa9p6qvzuc6kgdn';

const PUBLIC_TESTNET_BIRTHDAY = 4_762_661;
const EXPECTED_REAL_TXID = 'b6c7cab77db31bfaf4dde3c1c39fbcfb10613394388d54dc16bdcc51c3f33c88';

async function main(): Promise<void> {
  const lightwalletdUrl = process.env.LIGHTWALLETD_URL || 'https://testnet.zec.rocks:443';
  console.log(`[test:live] Connecting Watch-Only UFVK Scanner to ${lightwalletdUrl}...`);

  const scanner = await LiveZcashWatchScanner.connect({
    lightwalletdUrl,
    network: 'testnet',
    ufvk: PUBLIC_TESTNET_AUDIT_UFVK,
    birthdayHeight: PUBLIC_TESTNET_BIRTHDAY,
    channelIdleMs: 0,
  });

  const store = new OverruleStore(':memory:', 'live_testnet_verification_hmac_secret_32b');
  try {
    // Derive address #0 and #1 of this watch-only UFVK and verify full ZIP-316 Bech32m/F4Jumble cryptographic validity
    const watchedAddress = await scanner.deriveOrderAddress(0);
    const secondOrderAddress = await scanner.deriveOrderAddress(1);
    const addrCheck0 = await validateShieldedZcashAddress(watchedAddress, 'testnet', true);
    const addrCheck1 = await validateShieldedZcashAddress(secondOrderAddress, 'testnet', true);
    assert.equal(addrCheck0.valid, true, `Order #0 address failed ZIP-316 check: ${addrCheck0.reason}`);
    assert.equal(addrCheck1.valid, true, `Order #1 address failed ZIP-316 check: ${addrCheck1.reason}`);
    assert.notEqual(watchedAddress, secondOrderAddress, 'Diversified order addresses must be distinct');
    console.log(`[test:live] Derived watch-only shielded Unified Address: ${watchedAddress}`);

    const order = store.createOrder({
      orderId: 'ord_live_testnet_check',
      orderIndex: 0,
      kind: 'single_case',
      category: 'mfo_debt',
      language: 'ru',
      paymentMode: 'zcash_testnet',
      shieldedAddress: watchedAddress,
      expectedMemo: 'OVERRULE:ord_live_testnet_check',
      priceUsdCents: 40,
      priceKzt: 210,
      priceZatoshis: 1_000n,
      zecUsdRate: 40,
      usdKztRate: 525,
      piiRedactedCount: 5,
    });
    assert.equal(order.status, 'awaiting_payment');

    console.log(`[test:live] Scanning Zcash Testnet compact blocks from height ${PUBLIC_TESTNET_BIRTHDAY}...`);
    const reconciler = new BillingReconciler({
      store,
      scanner,
      requiredConfirmations: 1,
    });

    const snapshot = await scanner.scanIncoming();
    const rawTxOutput = snapshot.outputs.find((o) => o.txid === EXPECTED_REAL_TXID);
    assert.ok(rawTxOutput, `Expected real mined testnet txid ${EXPECTED_REAL_TXID} to be trial-decrypted`);
    assert.ok(rawTxOutput.memoText && rawTxOutput.memoText.length > 0, 'Expected decrypted ZIP-302 memo');

    const report = reconciler.reconcileSnapshot(snapshot);
    console.log(`[test:live] Scan complete at chain tip height ${report.chainTipHeight}!`);
    console.log(`[test:live] Matched shielded outputs: ${report.matchedOutputs}`);

    const settled = store.getOrder('ord_live_testnet_check')!;
    const payments = store.getPaymentsForOrder('ord_live_testnet_check');

    assert.equal(settled.status, 'paid', `Expected order status 'paid', got '${settled.status}'`);
    assert.ok(payments.length >= 1, 'Expected at least 1 real decrypted shielded payment on testnet');

    const foundExpected = payments.find((p) => p.txid === EXPECTED_REAL_TXID);
    assert.ok(foundExpected, `Expected ${EXPECTED_REAL_TXID} in reconciled order payments`);
    assert.ok(foundExpected.minedHeight !== null && foundExpected.minedHeight >= 4_762_673);
    assert.ok(foundExpected.confirmations >= 100);
    assert.equal(
      foundExpected.protocolMemoTag,
      null,
      'Non-protocol user memo text must never be persisted to SQLite',
    );

    const rawMemoByKey = new Map(snapshot.outputs.map((o) => [`${o.txid}:${o.outputIndex}`, o.memoText ?? '']));

    console.log('\n=== LIVE ZCASH TESTNET VERIFICATION PASSED ===');
    console.log(`Order Status       : ${settled.status.toUpperCase()}`);
    console.log(`Decrypted Notes    : ${payments.length} real Ironwood shielded outputs`);
    for (const p of payments.slice(0, 6)) {
      const decryptedMemo = rawMemoByKey.get(`${p.txid}:${p.outputIndex}`) ?? '';
      console.log(
        `  - txid=${p.txid} | height=${p.minedHeight} (${p.confirmations} confs) | amount=${formatZatoshisToZec(p.amountZatoshis)} TAZ | matchedBy=${p.matchedBy} | decryptedMemo=${decryptedMemo.slice(0, 36)}...`,
      );
    }
  } finally {
    store.close();
    await scanner.close();
  }
}

main().catch((err) => {
  console.error('[test:live] FAILED:', err);
  process.exit(1);
});
