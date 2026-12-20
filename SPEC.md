# Overrule — Technical Specification & Threat Model

## 1. Goal
**Overrule** is a privacy-first, outcome-backed AI dispute and remedy desk for sensitive personal financial & legal crises (predatory microfinance/debt penalties, inflated clinic/medical bills, unlawful wage/deposit deductions, and monitored household financial exit planning). Customers pay in **shielded Zcash (`ZIP-321`)** or redeem **blind-hashed group aid vouchers** funded in ZEC, while a **Client-Side Reversible PII Vault** strips personal identifiers in the browser before inference on **Overpay's Metered AI Inference API**, and an independent **Grounded Outcome Verifier** automatically triggers a 100% refund or single-hop replacement voucher if zero source-grounded claims are established.

- **Primary Category:** Category I — Payments, Finance & Commerce
- **Sponsor Challenge:** Overpay Challenge — Open for Business
- **Network:** Zcash Testnet (`TAZ`, NU8 Ironwood shielded pool via `ZIP-316` Orchard receiver encoding)

## 2. Acceptance Criteria
1. **Real Zcash Testnet Watch-Only Detection:**
   - Server holds **only** a Unified Full Viewing Key (`UFVK`, `uviewtest1...`) — zero spending keys in the web server process.
   - Issues a fresh diversified shielded-only Unified Address (`utest1...`, `ironwood: 'require'`, `transparent: 'omit'`, `sapling: 'omit'`) per order (`address-per-customer/order`), surviving wallets that strip `ZIP-321` memos (`unstoppable-wallet-android#10080`).
   - Cryptographically validates every user-supplied refund address via `@zcashlabs/zcash.js` (`addresses.decode` Bech32m + F4Jumble checksum & receiver inspection), rejecting transparent, TEX, and Bonsai-only transparent Unified Addresses.
   - Generates strict single-recipient `ZIP-321` URIs + SVG QR codes with integer `zatoshi` (`bigint`) math and sets `amount=0` once paid to prevent accidental duplicate scans.
   - Detects real Zcash testnet payments via `@zcashlabs/zcash.js` against `https://testnet.zec.rocks:443` (including background 15s live chain reconciliation), handling `awaiting_payment -> seen_unconfirmed / partially_paid -> paid`.
2. **Client-Side Reversible PII Vault (Zero-Leak Privacy):**
   - Browser redacts Names (`RU / KZ / EN`, including honorifics, initials, and apostrophes), 12-digit Kazakh `IIN/BIN`s (compact, hyphenated, or spaced), `KZ` and ISO-7064 Mod-97 `IBAN`s, Luhn payment cards, international E.164 & local phone numbers, emails, and custom sensitive terms into `{{TYPE_N}}` tokens **before** any HTTP request.
   - Live Split-Screen X-Ray displays the exact redacted payload sent to the server and Overpay.
   - Browser locally re-hydrates placeholders into the final formal dispute/remedy document for print/download.
   - Server defense-in-depth sanitizer scrubs accidental unredacted PII, Zcash viewing/spending keys (`uview`, `uivk`, `usecret`, `secret-extended-key`), API tokens, and 12/24-word BIP-39 mnemonics, and purges redacted documents from bounded RAM immediately upon `/execute` (zero prompt, report, or arbitrary user memo text persisted to SQLite).
3. **2-Pass Overpay Metered Inference + Outcome Refund Guarantee:**
   - Integrates Overpay `/api/v1/listings/7d695e95-6c9c-5a26-a685-57fec7f8bfad`, `/api/v1/spend_authorizations`, and `/api/v1/orders` with `Idempotency-Key`, `client_session_id`, and automatic fallback model on `upstream_unavailable`, `upstream_timeout`, or malformed Pass-1 JSON.
   - Pass 1 drafts structured findings with verbatim `exactExcerpt` quotes + formal remedy letter + action checklist.
   - Pass 2 verifies every quote deterministically against normalized source text (forwarding full excerpt context windows across 24k-char documents) and runs a skeptical auditor evaluation.
   - If `grounded_findings == 0` or upstream fails, order transitions to `refunded_no_finding` with **strict 100% compensation** (mutually exclusive: an HMAC-SHA256 signed `ZIP-321` on-chain ZEC refund ticket when a shielded refund address was supplied on a live ZEC order, OR an instant 1-hop replacement bearer voucher when blank — preventing 200% double-dip and infinite credit-drain loops), while booking sunk Overpay inference costs (including partial Pass-1 spend) accurately in the P&L ledger.
4. **Group Aid Vouchers ("One Pays in ZEC, Group Uses Anonymously"):**
   - Sponsor's browser generates 3 × 130-bit (`>= 128-bit`) cryptographically random bearer tokens locally via Web Crypto and sends **only** their `SHA-256` hashes to the server when creating a batch ZEC invoice.
   - Once the batch ZEC invoice confirms on testnet, all 3 hashes activate; any beneficiary can redeem one token anonymously without a wallet (invalid voucher guesses create zero zombie orders and are rate-limited at 10 failures/min/IP).
5. **Real-Time Unit Economics & Judge Mode:**
   - Full-table SQL P&L ledger tracking ZEC revenue, USD/KZT equivalent, exact Overpay `authorized_cents` / `captured_cents` / `released_cents`, refund rate, sunk costs, net margin, break-even ZEC price, interactive 2-model stress calculator, and Overpay `allowance_address` reload policy — strictly isolating live Zcash revenue (`liveKeptZatoshis`) from simulated Judge Mode orders.
   - Judge Mode runs out of the box in 1–2 commands with no wallet/coins/keys required, deriving real `ZIP-316` Bech32m/F4Jumble QR addresses and prominently labeling every simulated payment or simulated inference as **`SIMULATED`** right next to verified real Zcash Testnet `txid`s.
6. **Multilingual & Responsive UX + Adversarial Test Suite:**
   - Full UI localization in **Russian (`RU`), Kazakh (`KZ`), and English (`EN`)**, verified with Playwright screenshots (`npm run test:ui`) at `390px`, `768px`, and `1440px` across multiple refinement passes.
   - **23 automated tests across 6 suites** (`npm test`) covering `ZIP-321` & `ZIP-316` cryptographic validation, RU/KZ/EN PII & BIP-39 scrubbing, replay (`duplicate txid:outputIndex`), amount tampering, underpayment + memo-stripped matching, multi-tx overpayment, height & equal-height block-hash reorg rollback, expired quotes + late-payment refund, zero-PII SQLite binary audit, anti-double-dip / 1-hop Outcome Refund Guarantee, blind voucher anti-DoS, and live-vs-simulated treasury isolation.

## 3. Architecture
```text
Browser (RU / KZ / EN)
 ├─ Local PII Vault (JS memory only: redact -> {{TOKEN}} -> local re-hydration)
 ├─ Blind Aid Voucher Minter (130-bit tokens in RAM -> SHA-256 hashes to API)
 └─ Checkout, Privacy X-Ray, Outcome Verifier & Live Unit Economics UI
        │ HTTPS / JSON (redacted text + SHA-256 commitments only; strict CSP)
        ▼
Overrule Server (Node.js 22 + TypeScript, Watch-Only)
 ├─ Zcash Watch-Only Engine (@zcashlabs/zcash.js 2.0.1, UFVK only, no spending key)
 │    └─ Diversified NU8 Ironwood UA per order + ZIP-321 URI/QR + reorg-aware scanner
 ├─ Overpay Metered Engine (SpendAuthorization + 2-Pass Drafter/Auditor + fallback model)
 ├─ Deterministic Quote Grounding Verifier & Outcome Refund Controller (100% XOR cap)
 └─ SQLite Ledger (node:sqlite — atomic locks, zero prompt/report/memo PII stored)
        │
        ▼ (Isolated CLI process only — never imported by web server)
Offline Treasury & Refund Signer CLI (`npm run settle`)
 └─ Verifies HMAC-SHA256 refund tickets & computes live-only Overpay allowance_address reloads
```

## 4. Threat Model & Trust Boundaries

| Guarantee / Threat | Who Enforces It | Scope & Remaining Risk |
|---|---|---|
| On-chain confidentiality of sender, receiver, amount, and memo | **Zcash Protocol** (Shielded NU8 Ironwood pool) | Public observers see a shielded transaction occurred, not addresses, amounts, or memos. |
| Server compromise cannot steal merchant ZEC revenue | **Zcash Cryptography** (`UFVK` watch-only key has no spend authority) | An attacker who compromises the web server can view incoming order amounts/memos for that `UFVK`, not spend funds. Because the web server holds `REFUND_SIGNING_SECRET` (`.data/refund-hmac.key`) to sign queued refund tickets, `npm run settle` runs dry-run operator review with hard daily ZEC payout caps before any cold spend. |
| Customer PII (Names, IIN, IBAN, Cards, Phones) hidden from Overpay & server | **Browser Client-Side PII Vault** + **Server Defense-in-Depth Scrubber** | Relies on deterministic regex/checksum & user-highlighted tokens before upload; unique narrative facts in free text can still imply identity if not added to the custom mask list. |
| Server DB leak cannot steal unredeemed Group Aid Vouchers or raw disputes | **SHA-256 Preimage Resistance** + **Zero-Text SQLite Schema** | SQLite stores only `SHA-256(voucher)`, protocol memo tags (`OVERRULE:ord_...`), and billing/cost metadata; redacted texts live in bounded RAM (`<= 256` active quotes) and are deleted immediately on `/execute`. |
| Replay, underpayment, double-pay, memo stripping, and block reorgs | **Overrule Application Logic** (`UNIQUE(txid, output_index)`, per-order diversified receiver, height & block-hash reorg check) | Zcash consensus has no smart-contract escrow; refund execution and service delivery depend on the operator running honest software. |
| Light-client network metadata | **Third-Party Infrastructure** (`testnet.zec.rocks:443`, Overpay API, CoinGecko rates) | `lightwalletd` observes compact-block sync IP/timing; Overpay processes the **redacted** placeholder text for live inference. |
