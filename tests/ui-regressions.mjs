// Browser regressions: letter identity, retry after a failed run, no interference while a paid case runs, demo copy.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { OverpayClient } from '../src/overpay/client.ts';
import { RemedyEngine } from '../src/overpay/remedy-engine.ts';
import { createOverruleHttpServer } from '../src/server/app.ts';
import { BillingReconciler } from '../src/server/billing.ts';
import { RateService } from '../src/server/rates.ts';
import { OverruleStore } from '../src/server/store.ts';
import { OfflineWatchScanner } from '../src/zcash/watcher.ts';

const root = process.cwd();
const store = new OverruleStore(':memory:', 'ui-regression-audit-secret-0123456789');
const scanner = new OfflineWatchScanner('testnet', null);
const overpay = new OverpayClient({ token: null });
const srv = createOverruleHttpServer({
  store,
  scanner,
  billing: new BillingReconciler({ store, scanner }),
  rates: new RateService(40, 525),
  overpay,
  remedy: new RemedyEngine({ overpay, judgeModeAllowed: true }),
  judgeMode: true,
  publicDir: join(root, 'public'),
  piiVaultTsPath: join(root, 'src', 'privacy', 'pii-vault.ts'),
  rateLimitEnabled: false,
});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${srv.address().port}`;

let browser;
for (const channel of ['msedge', 'chrome', undefined]) {
  browser = await chromium.launch({ headless: true, ...(channel ? { channel } : {}) }).catch(() => null);
  if (browser) break;
}
assert.ok(browser, 'No Chromium/Edge/Chrome browser available');

async function openDesk() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  await page.addInitScript(() => {
    navigator.clipboard.writeText = async (text) => {
      window.copied = text;
    };
  });
  await page.goto(url);
  await page.waitForSelector('.preset-card');
  return page;
}
const invoice = async (page) => {
  await page.click('#btn-create-invoice');
  await page.waitForSelector('#btn-simulate-pay:visible');
};
const copied = async (page) => {
  await page.click('#btn-copy-doc');
  return page.evaluate(() => window.copied);
};

const cases = {
  async 'letter keeps the identity it was ordered with'() {
    const page = await openDesk();
    await invoice(page);
    await page.click('#btn-simulate-pay');
    await page.waitForSelector('#result-section:visible');
    const original = await copied(page);
    assert.match(original, /Daniel S\. Akhmetov/);
    await page.locator('.preset-card').nth(1).click();
    assert.equal(await copied(page), original, 'another preset must not change the letter');
    await page.fill('#raw-doc-input', '');
    assert.equal(await copied(page), original, 'an empty workspace must not change the letter');
    await page.click('.lang-btn[data-lang="ru"]');
    assert.equal(await copied(page), original, 'a language switch must not change the letter');
  },
  async 'a paid order can be retried after the run fails'() {
    const page = await openDesk();
    await page.route('**/execute', (r) => r.fulfill({ status: 502, contentType: 'text/html', body: '<html>bad</html>' }));
    await invoice(page);
    await page.click('#btn-simulate-pay');
    await page.waitForSelector('#btn-execute-ai:visible');
    assert.match(await page.textContent('#order-form-error'), /still paid/);
    await page.unroute('**/execute');
    await page.click('#btn-execute-ai');
    await page.waitForSelector('#result-section:visible');
    assert.ok(await page.isHidden('#order-form-error'));
  },
  async 'nothing can replace or clear a case while it runs'() {
    const page = await openDesk();
    await invoice(page);
    await page.click('#btn-simulate-pay');
    await page.waitForSelector('#analysis-loading-card:visible');
    for (const id of ['btn-clear-doc', 'btn-create-invoice', 'btn-redeem-voucher']) {
      assert.ok(await page.locator(`#${id}`).isDisabled(), `${id} must be locked`);
    }
    await page.locator('.preset-card').nth(1).click();
    await page.waitForSelector('#result-section:visible');
    const letter = await copied(page);
    assert.match(letter, /Daniel S\. Akhmetov/);
    assert.doesNotMatch(letter, /\{\{/);
    assert.ok(await page.locator('#btn-clear-doc').isEnabled());
  },
  async 'the previous invoice cannot be paid while a new one is being created'() {
    const page = await openDesk();
    await invoice(page);
    await page.route('**/api/orders', async (r) => {
      await new Promise((done) => setTimeout(done, 700));
      await r.continue();
    });
    await page.locator('.preset-card').nth(1).click();
    await page.click('#btn-create-invoice');
    assert.ok(await page.locator('#btn-simulate-pay').isDisabled());
    await page.waitForSelector('#btn-simulate-pay:enabled');
    await page.click('#btn-simulate-pay');
    await page.waitForSelector('#result-section:visible');
    assert.match(await copied(page), /Aigerim B\. Nurpeisova/);
  },
  async 'a refund shows and applies the voucher of its own order'() {
    const page = await openDesk();
    await page.locator('.preset-card').nth(3).click();
    await invoice(page);
    await page.click('#btn-simulate-pay');
    await page.waitForSelector('#branch-refunded:visible');
    const code = await page.textContent('#refund-replacement-voucher');
    assert.match(code, /^OVR-/);
    await page.fill('#refund-zec-addr', 'not-an-address');
    await page.click('#btn-create-invoice');
    await page.waitForSelector('#order-form-error:visible');
    await page.click('#btn-use-replacement');
    assert.equal(await page.inputValue('#voucher-code-input'), code);
  },
  async 'the hero sample is masked by the real engine in every language'() {
    const page = await openDesk();
    const leaks = await page.evaluate(async () => {
      const { I18N } = await import('/i18n.js');
      const { redactIntoVault } = await import('/vendor/pii-vault.js');
      const found = [];
      for (const [lang, strings] of Object.entries(I18N)) {
        const originals = [...strings.heroDoc.matchAll(/\[\[[A-Z]+_\d+\|([^\]]+)\]\]/g)].map((m) => m[1]);
        const plain = strings.heroDoc.replace(/\[\[[A-Z]+_\d+\|([^\]]+)\]\]/g, '$1');
        const { redactedText } = redactIntoVault(plain, []);
        found.push(...originals.filter((o) => redactedText.includes(o)).map((o) => `${lang}: ${o}`));
      }
      return found;
    });
    assert.deepEqual(leaks, []);
  },
};

let failed = 0;
try {
  await Promise.all(
    Object.entries(cases).map(async ([name, run]) => {
      try {
        await run();
        console.log(`ok   ${name}`);
      } catch (err) {
        failed += 1;
        console.error(`FAIL ${name}\n${err instanceof Error ? err.message : err}`);
      }
    }),
  );
} finally {
  await browser.close();
  srv.close();
  await scanner.close();
  store.close();
}
assert.equal(failed, 0, `${failed} browser regression(s) failed`);
