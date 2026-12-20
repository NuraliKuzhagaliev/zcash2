import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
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
const outDir = process.argv[2] || join(root, '.data', 'ui-screenshots');
mkdirSync(outDir, { recursive: true });

const store = new OverruleStore(':memory:', 'ui-responsive-audit-secret-0123456789');
const scanner = new OfflineWatchScanner('testnet', null);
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
  publicDir: join(root, 'public'),
  piiVaultTsPath: join(root, 'src', 'privacy', 'pii-vault.ts'),
  rateLimitEnabled: false,
});

await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;
const url = `http://127.0.0.1:${port}`;

let browser;
for (const channel of ['msedge', 'chrome', undefined]) {
  try {
    browser = await chromium.launch({ headless: true, ...(channel ? { channel } : {}) });
    console.log(`[test:ui] Launched headless browser via channel=${channel || 'bundled'}`);
    break;
  } catch {
    // Try next available local browser channel
  }
}
if (!browser) {
  srv.close();
  await scanner.close();
  store.close();
  throw new Error('No Chromium/Edge/Chrome browser available for Playwright UI audit');
}

const viewports = [
  { name: '1440', width: 1440, height: 920 },
  { name: '768', width: 768, height: 1024 },
  { name: '390', width: 390, height: 844 },
];

const errors = [];

try {
  for (const vp of viewports) {
    const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
    const page = await ctx.newPage();
    page.on('pageerror', (e) => errors.push(`[${vp.name}] pageerror: ${e.message}`));

    await page.goto(url, { waitUntil: 'networkidle' });
    await page.waitForSelector('#presets-grid .preset-card');
    assert.equal(await page.evaluate(() => document.documentElement.lang), 'en', 'UI must open in English');
    assert.match(await page.textContent('#btn-create-invoice'), /Create Shielded Zcash Invoice/);

    await page.click('#btn-toggle-vault');
    await page.click('#btn-create-invoice');
    await page.waitForSelector('#active-checkout-card:not(.hidden)');
    await page.screenshot({ path: join(outDir, `desk-checkout-${vp.name}.png`), fullPage: true });

    const overflow1 = await page.evaluate(() => ({
      scrollW: document.documentElement.scrollWidth,
      innerW: window.innerWidth,
    }));
    console.log(`[test:ui] [${vp.name}px] checkout scrollWidth=${overflow1.scrollW} innerWidth=${overflow1.innerW}`);
    assert.ok(
      overflow1.scrollW <= overflow1.innerW,
      `Horizontal overflow on ${vp.name}px checkout: ${overflow1.scrollW} > ${overflow1.innerW}`,
    );

    await page.click('#btn-simulate-pay');
    await page.waitForSelector('#result-section:not(.hidden)');
    await page.screenshot({ path: join(outDir, `desk-result-${vp.name}.png`), fullPage: true });

    if (vp.name === '390') {
      await page.click('#btn-clear-doc');
      await page.fill('#refund-zec-addr', 'tmTransparentBadAddr123');
      await page.click('#btn-create-invoice');
      await page.screenshot({ path: join(outDir, `mobile-empty-error-390.png`), fullPage: false });

      await page.fill('#refund-zec-addr', '');
      await page.locator('#presets-grid .preset-card').nth(3).click();
      await page.click('#btn-create-invoice');
      await page.waitForSelector('#btn-simulate-pay:not(.hidden)');
      await page.click('#btn-simulate-pay');
      await page.waitForSelector('#branch-refunded:not(.hidden)');
      await page.screenshot({ path: join(outDir, `mobile-refund-390.png`), fullPage: true });
    }

    if (vp.name === '768') {
      await page.click('.lang-btn[data-lang="kz"]');
      await page.click('.tab-btn[data-tab="aid"]');
      await page.click('#btn-aid-mint');
      await page.waitForSelector('#aid-checkout-box:not(.hidden)');
      await page.screenshot({ path: join(outDir, `tablet-aid-kz-768.png`), fullPage: true });
    }

    if (vp.name === '1440') {
      await page.click('.lang-btn[data-lang="en"]');
      await page.click('.tab-btn[data-tab="econ"]');
      await page.waitForTimeout(250);
      await page.screenshot({ path: join(outDir, `desktop-econ-en-1440.png`), fullPage: true });
    }

    const overflow2 = await page.evaluate(() => ({
      scrollW: document.documentElement.scrollWidth,
      innerW: window.innerWidth,
    }));
    console.log(`[test:ui] [${vp.name}px] final scrollWidth=${overflow2.scrollW} innerWidth=${overflow2.innerW}`);
    assert.ok(
      overflow2.scrollW <= overflow2.innerW,
      `Horizontal overflow on ${vp.name}px final screen: ${overflow2.scrollW} > ${overflow2.innerW}`,
    );

    await ctx.close();
  }
} finally {
  await browser.close();
  srv.close();
  await scanner.close();
  store.close();
}

assert.equal(errors.length, 0, `Unexpected browser runtime errors: ${errors.join('; ')}`);
console.log(`[test:ui] Responsive UI verification PASSED across 390px, 768px, and 1440px -> ${outDir}`);
