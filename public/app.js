import { redactIntoVault, rehydrateWithVault } from '/vendor/pii-vault.js';
import { I18N } from '/i18n.js';
import { initFx, moveIndicator, renderHeroDoc, scrambleTo, splitWords, tickTo } from '/fx.js';

const state = {
  lang: 'en',
  activeTab: 'desk',
  bootstrap: null,
  selectedPresetId: null,
  vaultEntries: [],
  /** orderId -> vault and replacement voucher frozen when the order was placed, so a letter never picks up later edits. */
  cases: new Map(),
  running: false,
  redactedText: '',
  showVaultTable: false,
  payMode: 'zec',
  activeOrder: null,
  activeReport: null,
  viewHydratedDoc: true,
  aidCandidates: [],
  activeAidOrder: null,
  pollTimer: null,
  aidPollTimer: null,
};

const $ = (id) => document.getElementById(id);

function t(key) {
  return I18N[state.lang]?.[key] ?? I18N.en[key] ?? key;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function sha256HexBrowser(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Generates a 130-bit (26 * 5 bits) cryptographically random base-32 bearer code via Web Crypto (`>= 128-bit` security).
 * `byte & 31` maps uniformly over the 32-character Crockford-style alphabet with zero modulo bias.
 */
function generateBearerCode(prefix = 'OVR') {
  const rand = new Uint8Array(26);
  crypto.getRandomValues(rand);
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let chars = '';
  for (const byte of rand) {
    chars += alphabet[byte & 31];
  }
  return `${prefix}-${chars.slice(0, 5)}-${chars.slice(5, 10)}-${chars.slice(10, 15)}-${chars.slice(15, 20)}-${chars.slice(20, 26)}`;
}

function getPresetCustomTerms(preset, lang) {
  if (!preset || !preset.customTerms) return [];
  if (Array.isArray(preset.customTerms)) return preset.customTerms;
  return preset.customTerms[lang] || preset.customTerms.en || [];
}

function applyTranslations() {
  document.documentElement.lang = state.lang === 'kz' ? 'kk' : state.lang;
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    if (key) el.textContent = t(key);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const key = el.getAttribute('data-i18n-placeholder');
    if (key) el.setAttribute('placeholder', t(key));
  });
  document.querySelectorAll('.lang-btn').forEach((btn) => {
    const active = btn.getAttribute('data-lang') === state.lang;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });
  document.querySelectorAll('[data-split]').forEach(splitWords);
  document.querySelectorAll('.tabs, .lang-switch').forEach(moveIndicator);
  renderHeroDoc(t('heroDoc'));
  renderPresets();
  updatePrivacyXray();
  updateBreakEvenSimulator();
  if (state.activeOrder) {
    renderOutcomeResult();
  }
}

function switchTab(tabName) {
  state.activeTab = tabName;
  for (const name of ['desk', 'aid', 'econ']) {
    $(`tab-${name}`).classList.toggle('hidden', name !== tabName);
  }
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const active = btn.getAttribute('data-tab') === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  moveIndicator(document.querySelector('.tabs'));
  $(`tab-${tabName}`).classList.add('rise');
  if (tabName === 'econ') {
    void refreshEconomics();
  }
}

function renderTopStatus() {
  const b = state.bootstrap;
  if (!b) return;

  const zecBadge = $('badge-zcash-mode');
  if (b.zcashLive) {
    zecBadge.textContent = `Zcash Watch-Only LIVE (Tip #${b.chainTipHeight.toLocaleString()})`;
    zecBadge.className = 'pill live';
  } else {
    zecBadge.textContent = 'Zcash Watch-Only (ZIP-316 Offline Derivation)';
    zecBadge.className = 'pill gold';
  }

  const ovpBadge = $('badge-overpay-mode');
  if (b.overpayLive) {
    ovpBadge.textContent = 'Overpay Inference API: LIVE';
    ovpBadge.className = 'pill live';
  } else {
    ovpBadge.textContent = 'Overpay Inference: SIMULATED (No Key)';
    ovpBadge.className = 'pill simulated';
  }

  $('top-rate-summary').textContent =
    `1 ZEC ≈ $${b.rates.zecUsd} / ${b.rates.zecKzt.toLocaleString()} ₸ (${b.rates.source}) · Single Case: ${b.catalog.single_case.testnetZec} TAZ (${b.catalog.single_case.listKzt} ₸ list)`;

  $('single-price-badge').textContent =
    `${b.catalog.single_case.testnetZec} TAZ · List ${b.catalog.single_case.listUsd} (~${b.catalog.single_case.listKzt} ₸)`;

  $('judge-callout').classList.toggle('hidden', !b.judgeMode && b.overpayLive);

  // Render clickable real testnet txids beside simulated notice
  const strip = $('verified-tx-strip');
  strip.innerHTML = '';
  for (const proof of b.verifiedTestnetProofs) {
    const a = document.createElement('a');
    a.className = 'tx-chip';
    a.href = proof.explorerUrl;
    a.target = '_blank';
    a.rel = 'noopener';
    a.title = `${proof.note} (Block ${proof.blockHeight})`;
    a.textContent = `Real Testnet Tx ${proof.txid.slice(0, 10)}… ↗`;
    strip.appendChild(a);
  }

  // Populate Overpay model dropdown in Economics simulator
  const modelSelect = $('sim-model-select');
  modelSelect.innerHTML = '';
  for (const m of b.overpayRateCard.models) {
    const opt = document.createElement('option');
    opt.value = m.key;
    opt.textContent = `${m.title} (${m.inputCentsPerMtok}¢ / ${m.outputCentsPerMtok}¢ per MTok)`;
    modelSelect.appendChild(opt);
  }
  $('sim-ratecard-source').textContent =
    b.overpayRateCard.source === 'overpay_live' ? 'Overpay Live Rate Card' : 'Overpay Snapshot Rate Card';

  // Populate Verified Testnet Proofs Table
  const ptbody = $('testnet-proofs-tbody');
  ptbody.innerHTML = '';
  for (const p of b.verifiedTestnetProofs) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td style="font-family: var(--font-mono);"><a href="${escapeHtml(p.explorerUrl)}" target="_blank" rel="noopener">${escapeHtml(p.txid.slice(0, 18))}… ↗</a></td>
      <td style="font-family: var(--font-mono);">${p.blockHeight.toLocaleString()}</td>
      <td><span class="pill live">${escapeHtml(p.pool)}</span></td>
      <td style="font-family: var(--font-mono);">${escapeHtml(p.amountTaz)} TAZ</td>
      <td>${escapeHtml(p.note)}</td>
    `;
    ptbody.appendChild(tr);
  }
}

function renderPresets() {
  const grid = $('presets-grid');
  if (!grid || !state.bootstrap) return;
  grid.innerHTML = '';

  for (const preset of state.bootstrap.presets) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className =
      'preset-card' +
      (preset.expectsRefundDemo ? ' refund-demo' : '') +
      (state.selectedPresetId === preset.id ? ' active' : '');

    const title = preset.title[state.lang] || preset.title.en;
    const badge = preset.badge[state.lang] || preset.badge.en;

    btn.innerHTML = `
      <div class="preset-title">${escapeHtml(title)}</div>
      <div class="preset-badge">${escapeHtml(badge)}</div>
    `;
    btn.addEventListener('click', () => loadPreset(preset));
    grid.appendChild(btn);
  }
}

function loadPreset(preset) {
  state.selectedPresetId = preset.id;
  $('case-category').value = preset.category;
  $('raw-doc-input').value = preset.rawText[state.lang] || preset.rawText.en;
  $('custom-mask-input').value = getPresetCustomTerms(preset, state.lang).join(', ');
  renderPresets();
  updatePrivacyXray();
}

function updatePrivacyXray() {
  const raw = $('raw-doc-input').value;
  const customRaw = $('custom-mask-input').value;
  const customTerms = customRaw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length >= 2);

  const xrayBox = $('xray-output');
  if (!raw.trim()) {
    state.redactedText = '';
    state.vaultEntries = [];
    xrayBox.innerHTML = `<div class="xray-empty">${escapeHtml(t('xrayEmptyHint'))}</div>`;
    $('xray-count-num').textContent = '0';
    $('xray-category-pills').innerHTML = '';
    $('vault-tbody').innerHTML = '';
    $('vault-drawer').classList.add('hidden');
    $('btn-toggle-vault').disabled = true;
    return;
  }
  $('btn-toggle-vault').disabled = false;
  $('vault-drawer').classList.toggle('hidden', !state.showVaultTable);

  const res = redactIntoVault(raw, customTerms);
  state.redactedText = res.redactedText;
  state.vaultEntries = res.entries;

  const highlighted = escapeHtml(res.redactedText).replace(
    /\{\{([A-Z]+_\d+)\}\}/g,
    '<span class="pii-token">{{$1}}</span>',
  );
  xrayBox.innerHTML = highlighted;
  $('xray-count-num').textContent = String(res.totalRedacted);

  const catSummary = Object.entries(res.countsByCategory)
    .filter(([, cnt]) => cnt > 0)
    .map(([cat, cnt]) => `<span class="pill gold" style="padding: 1px 7px;">${escapeHtml(cat)}: ${cnt}</span>`)
    .join(' ');
  $('xray-category-pills').innerHTML = catSummary;

  const tbody = $('vault-tbody');
  tbody.innerHTML = res.entries
    .map(
      (e) => `
      <tr>
        <td><span class="pii-token">${escapeHtml(e.token)}</span></td>
        <td>${escapeHtml(e.category)}</td>
        <td>${escapeHtml(e.original)}</td>
      </tr>
    `,
    )
    .join('');
}

function setPayMode(mode) {
  state.payMode = mode;
  $('mode-btn-zec').classList.toggle('active', mode === 'zec');
  $('mode-btn-voucher').classList.toggle('active', mode === 'voucher');
  $('form-pay-zec').classList.toggle('hidden', mode !== 'zec');
  $('form-pay-voucher').classList.toggle('hidden', mode !== 'voucher');
  $('order-form-error').classList.add('hidden');
}

/** Swaps the label for "Copied!"; a second click while it shows must not capture that text as the label. */
function flashCopied(btn) {
  clearTimeout(Number(btn.dataset.copiedTimer));
  btn.textContent = t('copiedMsg');
  btn.dataset.copiedTimer = String(
    setTimeout(() => {
      btn.textContent = t(btn.dataset.i18n);
    }, 1400),
  );
}

function showOrderError(msg) {
  const box = $('order-form-error');
  box.textContent = msg;
  box.classList.remove('hidden');
}

async function createSingleCaseZcashInvoice() {
  $('order-form-error').classList.add('hidden');
  updatePrivacyXray();
  if (state.redactedText.trim().length < 20) {
    showOrderError(t('errShortDoc'));
    return;
  }

  // Generate a blind 130-bit replacement voucher secret in browser RAM in case Outcome Guarantee triggers a voucher refund
  const replacementSecret = generateBearerCode('OVR');
  const replacementHash = await sha256HexBrowser(replacementSecret);

  const btn = $('btn-create-invoice');
  const placedCase = { vault: state.vaultEntries, replacementSecret };
  btn.disabled = true;
  $('btn-simulate-pay').disabled = true;
  try {
    const res = await fetch('/api/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'single_case',
        category: $('case-category').value,
        language: state.lang,
        redactedText: state.redactedText,
        piiRedactedCount: state.vaultEntries.length,
        refundShieldedAddress: $('refund-zec-addr').value.trim() || null,
        refundVoucherHash: replacementHash,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      showOrderError(data.message || 'Could not create order');
      return;
    }
    state.activeOrder = data.order;
    state.cases.set(data.order.orderId, placedCase);
    state.activeReport = null;
    hideResult();
    renderActiveCheckout();
    $('active-checkout-card').scrollIntoView({ block: 'start' });
    startOrderPolling();
  } catch (err) {
    showOrderError(err instanceof Error ? err.message : 'Network error');
  } finally {
    btn.disabled = state.running;
    $('btn-simulate-pay').disabled = false;
  }
}

async function redeemAidVoucherAndRun() {
  $('order-form-error').classList.add('hidden');
  updatePrivacyXray();
  if (state.redactedText.trim().length < 20) {
    showOrderError(t('errShortDoc'));
    return;
  }
  const code = $('voucher-code-input').value.trim();
  if (code.length < 8) {
    showOrderError(t('errBadVoucher'));
    return;
  }

  const replacementSecret = generateBearerCode('OVR');
  const replacementHash = await sha256HexBrowser(replacementSecret);

  const btn = $('btn-redeem-voucher');
  const placedCase = { vault: state.vaultEntries, replacementSecret };
  btn.disabled = true;
  try {
    const res = await fetch('/api/orders/redeem-voucher', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        voucherCode: code,
        category: $('case-category').value,
        language: state.lang,
        redactedText: state.redactedText,
        piiRedactedCount: state.vaultEntries.length,
        refundVoucherHash: replacementHash,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      showOrderError(data.message || 'Voucher redemption failed');
      return;
    }
    state.activeOrder = data.order;
    state.cases.set(data.order.orderId, placedCase);
    state.activeReport = null;
    $('active-checkout-card').classList.add('hidden');
    await executeOrderAnalysis(data.order.orderId);
  } catch (err) {
    showOrderError(err instanceof Error ? err.message : 'Network error');
  } finally {
    btn.disabled = false;
  }
}

function renderActiveCheckout() {
  const ord = state.activeOrder;
  const card = $('active-checkout-card');
  if (!ord) {
    card.classList.add('hidden');
    return;
  }
  card.classList.remove('hidden');
  card.classList.toggle('beam', ord.status === 'awaiting_payment' || ord.status === 'partially_paid');

  if (ord.qrSvg) {
    $('checkout-qr-box').innerHTML = ord.qrSvg;
  }

  const dueDisplay = ord.status === 'partially_paid' ? `${ord.dueZec} TAZ remaining` : `${ord.priceZec} TAZ`;
  $('checkout-due-zec').textContent = dueDisplay;
  $('checkout-fiat-eq').textContent =
    `(List ${ord.priceUsdFormatted} / ~${ord.priceKzt} ₸ · 10% testnet scale)`;

  $('checkout-address').textContent = ord.shieldedAddress;
  $('checkout-uri').textContent = ord.zip321Uri;
  $('btn-open-wallet').href = ord.zip321Uri || '#';

  const pills = $('checkout-status-pills');
  pills.innerHTML = '';
  const statusPill = document.createElement('span');
  statusPill.className =
    'pill ' +
    (ord.status === 'paid' || ord.status === 'completed'
      ? 'live'
      : ord.status === 'partially_paid' || ord.status === 'seen_unconfirmed'
        ? 'simulated'
        : 'gold');
  statusPill.textContent = `Status: ${ord.status.toUpperCase()}`;
  pills.appendChild(statusPill);

  if (ord.isSimulatedPayment) {
    const sim = document.createElement('span');
    sim.className = 'pill simulated';
    sim.textContent = 'SIMULATED PAYMENT (JUDGE MODE)';
    pills.appendChild(sim);
  } else if (ord.primaryTxid) {
    const txLink = document.createElement('a');
    txLink.className = 'tx-chip';
    txLink.href = ord.explorerUrl || '#';
    txLink.target = '_blank';
    txLink.textContent = `Tx ${ord.primaryTxid.slice(0, 12)}… (${ord.confirmations} conf) ↗`;
    pills.appendChild(txLink);
  }

  const partialBox = $('checkout-partial-alert');
  if (ord.status === 'partially_paid') {
    partialBox.textContent = `Partial payment received (${ord.receivedZec} TAZ of ${ord.priceZec} TAZ). The QR code above has updated automatically to request ONLY the remaining ${ord.dueZec} TAZ.`;
    partialBox.classList.remove('hidden');
  } else if (ord.status === 'seen_unconfirmed') {
    partialBox.textContent = `Shielded transaction detected on Zcash Testnet! Waiting for required block confirmations...`;
    partialBox.classList.remove('hidden');
  } else {
    partialBox.classList.add('hidden');
  }

  $('btn-simulate-pay').classList.toggle(
    'hidden',
    !state.bootstrap?.judgeMode || (ord.status !== 'awaiting_payment' && ord.status !== 'partially_paid'),
  );
  $('execute-row').classList.toggle('hidden', ord.status !== 'paid');

  // Collapse QR & payment request controls immediately once paid/processing/completed/refunded to prevent double payment!
  const hideQrControls =
    ord.status === 'paid' ||
    ord.status === 'processing' ||
    ord.status === 'completed' ||
    ord.status === 'refunded_no_finding';
  $('checkout-body-grid').classList.toggle('hidden', hideQrControls);
}

function startOrderPolling() {
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = setInterval(() => {
    void pollOrderOnce(false);
  }, 6000);
}

async function pollOrderOnce(force = false) {
  if (!state.activeOrder) return;
  const st = state.activeOrder.status;
  if (st !== 'awaiting_payment' && st !== 'seen_unconfirmed' && st !== 'partially_paid') {
    if (state.pollTimer) clearInterval(state.pollTimer);
    return;
  }
  try {
    const res = await fetch(`/api/orders/${encodeURIComponent(state.activeOrder.orderId)}${force ? '?force=1' : ''}`);
    if (!res.ok) return;
    const data = await res.json();
    if (state.running || state.activeOrder?.orderId !== data.order.orderId) return;
    state.activeOrder = data.order;
    renderActiveCheckout();
    if (data.order.status === 'paid') {
      if (state.pollTimer) clearInterval(state.pollTimer);
      await executeOrderAnalysis(data.order.orderId);
    }
  } catch {
    // Keep polling quietly
  }
}

async function simulateJudgePaymentForActiveOrder() {
  if (!state.activeOrder) return;
  const btn = $('btn-simulate-pay');
  btn.disabled = true;
  try {
    const res = await fetch(`/api/orders/${encodeURIComponent(state.activeOrder.orderId)}/simulate-pay`, {
      method: 'POST',
    });
    const data = await res.json();
    if (!res.ok) {
      showOrderError(data.message || 'Simulation failed');
      return;
    }
    if (state.activeOrder?.orderId !== data.order.orderId) return;
    state.activeOrder = data.order;
    renderActiveCheckout();
    await executeOrderAnalysis(data.order.orderId);
  } finally {
    btn.disabled = false;
  }
}

function hideResult() {
  $('result-section').classList.add('hidden');
  $('step-3').classList.add('hidden');
}

function setLoaderPass(pass) {
  $('pass-1').className = pass === 1 ? 'active' : 'done';
  $('pass-2').className = pass === 2 ? 'active' : '';
}

/** While a paid case runs, nothing may replace or clear it. */
function setRunning(running) {
  state.running = running;
  for (const id of ['btn-create-invoice', 'btn-redeem-voucher', 'btn-clear-doc', 'btn-execute-ai']) {
    $(id).disabled = running;
  }
}

async function executeOrderAnalysis(orderId) {
  if (state.running) return;
  setRunning(true);
  const loadingCard = $('analysis-loading-card');
  hideResult();
  $('order-form-error').classList.add('hidden');
  $('execute-row').classList.add('hidden');
  setLoaderPass(1);
  loadingCard.classList.remove('hidden');
  loadingCard.scrollIntoView({ block: 'center' });
  // Keep both passes readable even when the simulated inference answers instantly
  const minimumDisplay = new Promise((resolve) => setTimeout(resolve, 2200));
  const stepTimer = setTimeout(() => setLoaderPass(2), 1100);

  let failure = '';
  try {
    const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/execute`, { method: 'POST' });
    // A proxy error page is not JSON
    const data = await res.json().catch(() => null);
    await minimumDisplay;
    if (data?.order) {
      state.activeOrder = data.order;
      state.activeReport = data.report || null;
    }
    if (!data?.order) failure = data?.message || t('errRunRetry');
    else if (data.order.status === 'completed' && !data.report) failure = t('errReportLost');
    else if (!['completed', 'refunded_no_finding'].includes(data.order.status)) failure = data.message || t('errRunRetry');
  } catch {
    failure = t('errRunRetry');
  }
  clearTimeout(stepTimer);
  loadingCard.classList.add('hidden');
  setRunning(false);
  // Brings the "run" button back for an order that is still paid
  renderActiveCheckout();

  if (failure) {
    showOrderError(failure);
    $('order-form-error').scrollIntoView({ block: 'center' });
    return;
  }
  state.viewHydratedDoc = true;
  renderOutcomeResult();
  $('step-3').scrollIntoView({ block: 'start' });
}

function activeCase() {
  return state.cases.get(state.activeOrder?.orderId) ?? { vault: [], replacementSecret: null };
}

function renderOutcomeResult() {
  const ord = state.activeOrder;
  const rep = state.activeReport;
  if (!ord || (ord.status !== 'completed' && ord.status !== 'refunded_no_finding')) return;
  if (ord.status === 'completed' && !rep) return;

  const sec = $('result-section');
  sec.classList.remove('hidden');
  $('step-3').classList.remove('hidden');

  const isRefunded = ord.status === 'refunded_no_finding' || rep?.outcomeVerdict === 'NO_ACTIONABLE_CLAIM';
  const verdictBadge = $('result-verdict-badge');
  verdictBadge.textContent = isRefunded ? t('reportRefundedBadge') : t('reportActionableBadge');
  verdictBadge.className = 'pill ' + (isRefunded ? 'danger' : 'live');

  $('result-sim-inference-badge').classList.toggle('hidden', !ord.isSimulatedInference);
  $('result-sim-payment-badge').classList.toggle('hidden', !ord.isSimulatedPayment);

  $('result-cost-receipt').textContent =
    `Overpay Hold: $${(ord.authorizedCents / 100).toFixed(2)} → Captured: $${(ord.capturedCents / 100).toFixed(4)} → Released: $${(ord.releasedCents / 100).toFixed(4)}`;

  $('result-summary').textContent = rep?.caseSummary ?? 'Order processed.';
  const auditBox = $('result-auditor-note');
  auditBox.textContent = rep?.auditorNote ?? 'Outcome Guarantee processed.';
  auditBox.className = 'alert-banner ' + (isRefunded ? 'warn' : 'ok');

  $('branch-actionable').classList.toggle('hidden', isRefunded);
  $('branch-refunded').classList.toggle('hidden', !isRefunded);

  if (!isRefunded && rep) {
    const flist = $('findings-list');
    flist.innerHTML = rep.findings
      .map(
        (f, i) => `
        <div class="finding-item rise" style="--i: ${i}">
          <div style="display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px;">
            <strong>${escapeHtml(f.title)}</strong>
            <span class="pill gold">${escapeHtml(f.contestedAmountDisplay)}</span>
          </div>
          <div class="finding-quote">"${escapeHtml(f.exactExcerpt)}"</div>
          <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; font-size: 0.8rem;">
            <span style="color: var(--text-muted);">${escapeHtml(f.violationBasis)}</span>
            <span class="pill live">${escapeHtml(t('verifiedQuoteBadge'))}</span>
          </div>
        </div>
      `,
      )
      .join('');

    $('steps-list').innerHTML = (rep.actionSteps || []).map((s) => `<li style="margin-bottom: 6px;">${escapeHtml(s)}</li>`).join('');
    renderDocumentPreview();
  } else {
    const hasReplacement = Boolean(ord.refundTicket?.replacementVoucherActivated);
    const hasZecPayout = ord.refundTicket && BigInt(ord.refundTicket.refundZatoshis || '0') > 0n;

    if (hasReplacement && activeCase().replacementSecret) {
      $('refund-replacement-voucher').textContent = activeCase().replacementSecret;
      $('btn-use-replacement').classList.remove('hidden');
    } else if (hasZecPayout) {
      $('refund-replacement-voucher').textContent = t('refundZecOnlyNotice');
      $('btn-use-replacement').classList.add('hidden');
    } else {
      $('refund-replacement-voucher').textContent = t('refundHopCapNotice');
      $('btn-use-replacement').classList.add('hidden');
    }

    $('refund-ticket-box').textContent = ord.refundTicket
      ? JSON.stringify(ord.refundTicket, null, 2)
      : 'Voucher-only refund completed.';
  }
}

/** Plain text of the document as currently shown; copy and download use it, never the animated DOM. */
function currentDocumentText() {
  const template = state.activeReport?.remedyDocumentTemplate || '';
  return state.viewHydratedDoc ? rehydrateWithVault(template, activeCase().vault) : template;
}

function renderDocumentPreview() {
  const rep = state.activeReport;
  if (!rep) return;
  const box = $('remedy-doc-box');
  if (state.viewHydratedDoc) {
    const originals = new Map(activeCase().vault.map((e) => [e.token, e.original]));
    box.replaceChildren();
    let order = 0;
    for (const part of (rep.remedyDocumentTemplate || '').split(/(\{\{[A-Z]+_\d+\}\})/)) {
      const original = originals.get(part);
      if (original === undefined) {
        box.append(part);
        continue;
      }
      const span = document.createElement('span');
      span.className = 'hydrated';
      span.textContent = part;
      box.append(span);
      scrambleTo(span, original, { delay: 350 + order * 160 });
      order += 1;
    }
  } else {
    box.textContent = rep.remedyDocumentTemplate || '';
  }
  $('btn-view-hydrated').className = 'btn btn-sm ' + (state.viewHydratedDoc ? 'btn-primary' : 'btn-secondary');
  $('btn-view-raw-ai').className = 'btn btn-sm ' + (!state.viewHydratedDoc ? 'btn-primary' : 'btn-secondary');
}

/* ==================== TAB 2: GROUP AID VOUCHERS ==================== */
function isAidOrderPendingPayment() {
  const ord = state.activeAidOrder;
  return Boolean(
    ord &&
      (ord.status === 'awaiting_payment' ||
        ord.status === 'seen_unconfirmed' ||
        ord.status === 'partially_paid'),
  );
}

async function regenerateAidCandidates() {
  // Guard against wiping bearer secrets while a live Zcash Aid Pack payment is in flight!
  if (isAidOrderPendingPayment()) return;

  if (state.aidPollTimer) {
    clearInterval(state.aidPollTimer);
    state.aidPollTimer = null;
  }
  state.activeAidOrder = null;
  $('aid-checkout-box').classList.add('hidden');

  const items = [];
  for (let i = 0; i < 3; i += 1) {
    const code = generateBearerCode('OVR');
    const hash = await sha256HexBrowser(code);
    items.push({ code, hash });
  }
  state.aidCandidates = items;

  $('aid-secrets-list').innerHTML = items
    .map(
      (it, idx) =>
        `<div class="mono-box" style="color: var(--zec-gold-text); font-weight: 700;">#${idx + 1}: ${escapeHtml(it.code)}</div>`,
    )
    .join('');

  $('aid-hashes-list').innerHTML = items
    .map((it, idx) => `<div class="mono-box">#${idx + 1} SHA-256: ${escapeHtml(it.hash)}</div>`)
    .join('');

  $('btn-aid-regen').disabled = false;
  $('btn-aid-mint').disabled = false;
}

async function mintAidPackOrder() {
  if (state.aidCandidates.length !== 3) {
    await regenerateAidCandidates();
  }
  const btn = $('btn-aid-mint');
  btn.disabled = true;
  try {
    const res = await fetch('/api/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'aid_pack_3',
        category: 'aid_pool',
        language: state.lang,
        piiRedactedCount: 0,
        aidPackTokenHashes: state.aidCandidates.map((c) => c.hash),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      btn.disabled = false;
      return;
    }
    state.activeAidOrder = data.order;
    renderAidPackCheckout();
    startAidOrderPolling();
  } catch {
    btn.disabled = false;
  }
}

function renderAidPackCheckout() {
  const ord = state.activeAidOrder;
  if (!ord) return;
  $('aid-checkout-box').classList.remove('hidden');
  if (ord.qrSvg) $('aid-qr-box').innerHTML = ord.qrSvg;
  const dueText = ord.status === 'partially_paid' ? `${ord.dueZec} TAZ remaining` : `${ord.priceZec} TAZ`;
  $('aid-price-zec').textContent = dueText;
  $('aid-price-fiat').textContent = `(List ${ord.priceUsdFormatted} / ~${ord.priceKzt} ₸ for 3 unlinkable passes)`;
  $('aid-address-box').textContent = ord.shieldedAddress;
  $('aid-uri-box').textContent = ord.zip321Uri;
  $('btn-aid-open-wallet').href = ord.zip321Uri || '#';

  const activated = ord.status === 'completed' || ord.status === 'paid';
  const pill = $('aid-order-status-pill');
  pill.textContent = activated
    ? ord.isSimulatedPayment
      ? '3 VOUCHERS ACTIVE (SIMULATED PAYMENT)'
      : '3 VOUCHERS ACTIVE ON ZCASH'
    : ord.status.toUpperCase();
  pill.className = 'pill ' + (activated ? (ord.isSimulatedPayment ? 'simulated' : 'live') : 'gold');

  // Lock regeneration while payment is pending so bearer codes cannot be accidentally lost!
  $('btn-aid-regen').disabled = isAidOrderPendingPayment();
  $('btn-aid-mint').disabled = isAidOrderPendingPayment() || activated;

  $('btn-aid-open-wallet').classList.toggle('hidden', activated);
  $('btn-aid-copy-uri').classList.toggle('hidden', activated);
  $('btn-aid-poll-now').classList.toggle('hidden', activated);
  $('btn-aid-simulate').classList.toggle('hidden', activated || !state.bootstrap?.judgeMode);
  $('btn-aid-send-desk').classList.toggle('hidden', !activated);
  $('aid-qr-box').classList.toggle('hidden', activated);
}

function startAidOrderPolling() {
  if (state.aidPollTimer) clearInterval(state.aidPollTimer);
  state.aidPollTimer = setInterval(() => {
    void pollAidOrderOnce(false);
  }, 6000);
}

async function pollAidOrderOnce(force = false) {
  if (!state.activeAidOrder) return;
  const st = state.activeAidOrder.status;
  if (st !== 'awaiting_payment' && st !== 'seen_unconfirmed' && st !== 'partially_paid') {
    if (state.aidPollTimer) clearInterval(state.aidPollTimer);
    return;
  }
  try {
    const res = await fetch(
      `/api/orders/${encodeURIComponent(state.activeAidOrder.orderId)}${force ? '?force=1' : ''}`,
    );
    if (!res.ok) return;
    const data = await res.json();
    state.activeAidOrder = data.order;
    renderAidPackCheckout();
    if (data.order.status === 'completed' || data.order.status === 'paid') {
      if (state.aidPollTimer) clearInterval(state.aidPollTimer);
    }
  } catch {
    // Keep polling quietly
  }
}

/* ==================== TAB 3: UNIT ECONOMICS & SIMULATOR ==================== */
async function refreshEconomics() {
  try {
    const res = await fetch('/api/economics');
    if (!res.ok) return;
    const data = await res.json();
    const s = data.summary;

    tickTo($('kpi-revenue'), `$${(s.keptRevenueCents / 100).toFixed(2)}`);
    $('kpi-revenue-sub').textContent =
      `Gross $${(s.grossRevenueCents / 100).toFixed(2)} − Refunded $${(s.refundedRevenueCents / 100).toFixed(2)} (${s.completedCases} won, ${s.refundedCases} refunded · ${s.liveZcashOrdersCount} live ZEC)`;

    tickTo($('kpi-aicost'), `$${(s.totalInferenceCapturedCents / 100).toFixed(4)}`);
    $('kpi-aicost-sub').textContent =
      `Avg $${(s.avgCostPerCaseCents / 100).toFixed(4)}/case · Sunk on refunds: $${(s.sunkRefundInferenceCents / 100).toFixed(4)}`;

    tickTo($('kpi-margin'), `$${(s.netMarginCents / 100).toFixed(4)} (${s.grossMarginPercent}%)`);
    $('kpi-margin-sub').textContent =
      `Active Aid Vouchers: ${s.activeAidVouchers} · Redeemed: ${s.redeemedAidVouchers}`;

    tickTo($('kpi-coverage'), s.coverageMultiple ? `${s.coverageMultiple}×` : '∞ (No spend yet)');
    $('kpi-allowance-sub').textContent = data.overpayTelemetry.configured
      ? `Overpay Balance: ${data.overpayTelemetry.formattedBalance ?? '—'} · Allowance: ${(data.overpayTelemetry.allowanceAddress ?? 'u1...').slice(0, 16)}…`
      : 'Set OVERPAY_TOKEN in .env to link live standing Zcash allowance_address';

    const tbody = $('econ-ledger-tbody');
    if (!data.recentLedger.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center; color: var(--text-muted);">No orders recorded yet — run a preset case on Tab 1 to see real-time P&L accounting.</td></tr>`;
    } else {
      tbody.innerHTML = data.recentLedger
        .map(
          (row) => `
          <tr>
            <td style="font-family: var(--font-mono);">${escapeHtml(row.orderId)}</td>
            <td>${escapeHtml(row.category)}</td>
            <td><span class="pill ${row.status === 'completed' ? 'live' : row.status === 'refunded_no_finding' ? 'danger' : 'gold'}">${escapeHtml(row.status)}</span></td>
            <td><span class="pill ${row.isSimulatedPayment ? 'simulated' : 'live'}">${escapeHtml(row.paymentMode)}</span></td>
            <td><span class="pill ${row.isSimulatedInference ? 'simulated' : 'gold'}">${escapeHtml(row.inferenceMode || '—')}</span></td>
            <td style="font-family: var(--font-mono);">$${(row.priceUsdCents / 100).toFixed(2)}</td>
            <td style="font-family: var(--font-mono);">$${(row.capturedCents / 100).toFixed(4)}</td>
            <td style="font-family: var(--font-mono); color: ${row.netMarginCents >= 0 ? 'var(--emerald-text)' : 'var(--ruby-text)'};">$${(row.netMarginCents / 100).toFixed(4)}</td>
            <td style="font-family: var(--font-mono);">${row.piiRedactedCount} masked</td>
          </tr>
        `,
        )
        .join('');
    }
  } catch {
    // Ignore transient refresh failure
  }
}

function updateBreakEvenSimulator() {
  if (!state.bootstrap) return;
  const refundPct = Number($('sim-refund-slider').value);
  const priceCents = Number($('sim-price-slider').value);
  const modelKey = $('sim-model-select').value;

  $('sim-refund-val').textContent = `${refundPct}%`;
  $('sim-price-val').textContent = `$${(priceCents / 100).toFixed(2)}`;

  const models = state.bootstrap.overpayRateCard.models;
  const drafter = models.find((x) => x.key === modelKey) || models[0];
  const auditor = models.find((x) => x.key === 'anthropic/claude-haiku-4.5') || drafter;
  if (!drafter || !auditor) return;

  // Accurate 2-model cost: Pass 1 Drafter (~1,950 in + ~1,050 out) + Pass 2 Skeptical Auditor (~1,250 in + ~400 out)
  const pass1Cents =
    (1950 / 1_000_000) * drafter.inputCentsPerMtok + (1050 / 1_000_000) * drafter.outputCentsPerMtok;
  const pass2Cents =
    (1250 / 1_000_000) * auditor.inputCentsPerMtok + (400 / 1_000_000) * auditor.outputCentsPerMtok;
  const estCostCents = pass1Cents + pass2Cents;

  const expectedKeptCents = priceCents * (1 - refundPct / 100);
  const netProfitCents = expectedKeptCents - estCostCents;
  const marginPct = expectedKeptCents > 0 ? (netProfitCents / expectedKeptCents) * 100 : -100;
  const maxRefundCeiling = Math.max(0, Math.min(99.9, (1 - estCostCents / priceCents) * 100));
  const profitable = netProfitCents > 0;

  const refundShare = Math.min(100, refundPct);
  const aiShare = Math.min(100 - refundShare, (estCostCents / priceCents) * 100);
  const profitShare = Math.max(0, 100 - refundShare - aiShare);

  $('sim-output-card').innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
      <strong>${escapeHtml(t('simForecastTitle'))}</strong>
      <span class="pill ${profitable ? 'live' : 'danger'}">${escapeHtml(profitable ? t('simProfitable') : t('simNetLoss'))}</span>
    </div>
    <div class="split-bar" aria-hidden="true">
      <span style="width: ${profitShare}%; background: var(--emerald);"></span>
      <span style="width: ${aiShare}%; min-width: 3px; background: var(--zec-gold);"></span>
      <span style="width: ${refundShare}%; background: var(--ruby);"></span>
    </div>
    <div class="split-legend">
      <span><i style="background: var(--emerald);"></i>${escapeHtml(t('simLegendProfit'))}</span>
      <span><i style="background: var(--zec-gold);"></i>${escapeHtml(t('simLegendAi'))}</span>
      <span><i style="background: var(--ruby);"></i>${escapeHtml(t('simLegendRefund'))}</span>
    </div>
    <div style="font-family: var(--font-mono); font-size: 0.82rem; display: grid; gap: 7px;">
      <div>${escapeHtml(t('simKeptRevRow'))} : <strong>$${(expectedKeptCents / 100).toFixed(4)}</strong></div>
      <div>${escapeHtml(t('simTokenCostRow'))} : <strong>$${(estCostCents / 100).toFixed(5)}</strong> (${estCostCents.toFixed(3)}¢)</div>
      <div>${escapeHtml(t('simNetProfitRow'))} : <strong style="color: ${profitable ? 'var(--emerald-text)' : 'var(--ruby-text)'};">$${(netProfitCents / 100).toFixed(4)} (${marginPct.toFixed(1)}%)</strong></div>
      <div>${escapeHtml(t('simMaxRefundRow'))} : <strong>${maxRefundCeiling.toFixed(1)}%</strong></div>
    </div>
  `;
}

/* ==================== BOOTSTRAP & EVENT WIRING ==================== */
/** The hosted demo API sleeps when idle, so explain the wait and retry instead of failing at once. */
async function fetchBootstrap() {
  const noteTimer = setTimeout(() => {
    const note = document.createElement('p');
    note.className = 'wake-note';
    note.setAttribute('role', 'status');
    note.dataset.i18n = 'wakeNote';
    note.textContent = t('wakeNote');
    $('presets-grid').append(note);
  }, 2500);
  try {
    // The free host needs up to a minute to wake and may refuse connections meanwhile
    const giveUpAt = Date.now() + 75_000;
    for (;;) {
      try {
        const res = await fetch('/api/bootstrap');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
      } catch (err) {
        if (Date.now() > giveUpAt) throw err;
        await new Promise((resolve) => setTimeout(resolve, 3000));
      }
    }
  } finally {
    clearTimeout(noteTimer);
  }
}

async function init() {
  applyTranslations();
  initFx();
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab') || 'desk'));
  });
  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.lang = btn.getAttribute('data-lang') || 'en';
      if (state.selectedPresetId && state.bootstrap) {
        const preset = state.bootstrap.presets.find((p) => p.id === state.selectedPresetId);
        if (preset) {
          $('raw-doc-input').value = preset.rawText[state.lang] || preset.rawText.en;
          $('custom-mask-input').value = getPresetCustomTerms(preset, state.lang).join(', ');
        }
      }
      applyTranslations();
    });
  });

  $('raw-doc-input').addEventListener('input', () => {
    state.selectedPresetId = null;
    renderPresets();
    updatePrivacyXray();
  });
  $('custom-mask-input').addEventListener('input', updatePrivacyXray);

  $('btn-clear-doc').addEventListener('click', () => {
    state.selectedPresetId = null;
    state.activeOrder = null;
    state.cases.clear();
    state.activeReport = null;
    if (state.pollTimer) clearInterval(state.pollTimer);
    $('raw-doc-input').value = '';
    $('custom-mask-input').value = '';
    $('order-form-error').classList.add('hidden');
    $('active-checkout-card').classList.add('hidden');
    hideResult();
    renderPresets();
    updatePrivacyXray();
  });

  $('btn-toggle-vault').addEventListener('click', () => {
    state.showVaultTable = !state.showVaultTable;
    $('vault-drawer').classList.toggle('hidden', !state.showVaultTable);
    $('btn-toggle-vault').setAttribute('aria-expanded', String(state.showVaultTable));
  });

  $('mode-btn-zec').addEventListener('click', () => setPayMode('zec'));
  $('mode-btn-voucher').addEventListener('click', () => setPayMode('voucher'));

  $('btn-create-invoice').addEventListener('click', () => void createSingleCaseZcashInvoice());
  $('btn-redeem-voucher').addEventListener('click', () => void redeemAidVoucherAndRun());
  $('btn-poll-now').addEventListener('click', () => void pollOrderOnce(true));
  $('btn-simulate-pay').addEventListener('click', () => void simulateJudgePaymentForActiveOrder());
  $('btn-execute-ai').addEventListener('click', () => {
    if (state.activeOrder) void executeOrderAnalysis(state.activeOrder.orderId);
  });

  $('btn-copy-uri').addEventListener('click', async () => {
    if (!state.activeOrder) return;
    await navigator.clipboard.writeText(state.activeOrder.zip321Uri).catch(() => null);
    flashCopied($('btn-copy-uri'));
  });

  $('btn-view-hydrated').addEventListener('click', () => {
    state.viewHydratedDoc = true;
    renderDocumentPreview();
  });
  $('btn-view-raw-ai').addEventListener('click', () => {
    state.viewHydratedDoc = false;
    renderDocumentPreview();
  });

  $('btn-copy-doc').addEventListener('click', async () => {
    await navigator.clipboard.writeText(currentDocumentText()).catch(() => null);
    flashCopied($('btn-copy-doc'));
  });

  $('btn-download-doc').addEventListener('click', () => {
    const content = currentDocumentText();
    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `overrule-remedy-${state.activeOrder?.orderId || 'draft'}.md`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  $('btn-use-replacement').addEventListener('click', () => {
    if (activeCase().replacementSecret) {
      setPayMode('voucher');
      $('voucher-code-input').value = activeCase().replacementSecret;
      $('form-pay-voucher').scrollIntoView({ block: 'center' });
    }
  });

  $('btn-aid-regen').addEventListener('click', () => void regenerateAidCandidates());
  $('btn-aid-mint').addEventListener('click', () => void mintAidPackOrder());
  $('btn-aid-poll-now').addEventListener('click', () => void pollAidOrderOnce(true));
  $('btn-aid-copy-uri').addEventListener('click', async () => {
    if (!state.activeAidOrder) return;
    await navigator.clipboard.writeText(state.activeAidOrder.zip321Uri).catch(() => null);
    flashCopied($('btn-aid-copy-uri'));
  });
  $('btn-aid-simulate').addEventListener('click', async () => {
    if (!state.activeAidOrder) return;
    const res = await fetch(`/api/orders/${encodeURIComponent(state.activeAidOrder.orderId)}/simulate-pay`, {
      method: 'POST',
    });
    if (res.ok) {
      const data = await res.json();
      state.activeAidOrder = data.order;
      renderAidPackCheckout();
    }
  });
  $('btn-aid-send-desk').addEventListener('click', () => {
    if (state.aidCandidates[0]) {
      switchTab('desk');
      setPayMode('voucher');
      $('voucher-code-input').value = state.aidCandidates[0].code;
      $('form-pay-voucher').scrollIntoView({ block: 'center' });
    }
  });

  $('sim-refund-slider').addEventListener('input', updateBreakEvenSimulator);
  $('sim-price-slider').addEventListener('input', updateBreakEvenSimulator);
  $('sim-model-select').addEventListener('change', updateBreakEvenSimulator);

  try {
    state.bootstrap = await fetchBootstrap();
    renderTopStatus();
    await regenerateAidCandidates();
    renderPresets();
    // Do not overwrite text the visitor pasted while the server was waking up
    const untouched = !$('raw-doc-input').value.trim() && !$('custom-mask-input').value.trim();
    if (state.bootstrap.presets?.[0] && untouched) {
      loadPreset(state.bootstrap.presets[0]);
    }
    updateBreakEvenSimulator();
  } catch (err) {
    console.warn('Bootstrap failed', err);
    const box = document.createElement('div');
    box.className = 'alert-banner warn wake-note';
    box.setAttribute('role', 'alert');
    box.dataset.i18n = 'errServerDown';
    box.textContent = t('errServerDown');
    $('presets-grid').replaceChildren(box);
  }
}

void init();
