# Overrule

**Private, outcome-backed AI dispute & remedy desk paid in shielded Zcash (`ZIP-321`) or anonymous group aid vouchers, powered by Overpay's Metered AI Inference API.**

- **Primary Category:** Category I — Payments, Finance & Commerce
- **Sponsor Challenge:** Overpay Challenge — Open for Business
- **Network:** Zcash **Testnet** (`TAZ`, NU8 Ironwood shielded pool via `ZIP-316` Orchard receiver encoding — no real funds used)
- **Languages:** English (`EN`, default), Russian (`RU`), Kazakh (`KZ`)
- **License:** [MIT](LICENSE)

---

## 1. Team
- **Name:** Nurali Kuzhagaliev (`@NuraliKuzhagaliev`)
- **Role:** Lead builder. Product definition, threat model & architecture, Zcash Testnet watch-only integration, Overpay metered inference & unit-economics verification, automated adversarial testing, and demo *(built during Zcash Build Weekend with AI coding assistance; see Section 3 disclosure below)*.

- **Name:** Abylai Tabayev
- **Role:** Tester. Testing of the site and user scenarios.

---

## 2. Project Description

### What problem does your project solve?
When everyday people face a **sensitive personal financial or legal dispute** — a predatory microfinance penalty with a bailiff bank-account freeze (МФО / ЧСИ), an inflated private clinic bill, unlawful final-salary withholding, or monitored household financial control — two things break simultaneously:
1. **They cannot safely pay with a bank card or transparent crypto:** Their bank cards may be frozen by a bailiff, monitored via shared family/employer SMS statements, or linked permanently on public blockchains (e.g., KYC exchange → USDT on Tron/Ethereum).
2. **They should not upload raw personal identifiers to cloud AI:** Pasting a real demand notice containing a full name, 12-digit Kazakhstan **IIN** (encoding birth date and gender), phone number, and `KZ` IBAN into a standard AI chat permanently links personal identity to sensitive legal/medical trouble — and standard paid AI charges the user even when it hallucinates fake clauses or finds nothing actionable.

### Who is it for?
- **Individuals & borrowers** contesting unfair bills, predatory microfinance/collection penalties, clinic overcharges, or unlawful wage/deposit deductions who need privacy and outcome protection.
- **Legal-aid NGOs, student unions, trade unions, and crisis shelters** that want to fund **anonymous Group Aid Vouchers** in one shielded Zcash transaction (*"One sponsor pays in ZEC — vulnerable beneficiaries get wallet-free help without revealing who asked what"*).

### How does it work?
1. **Browser-Local Reversible PII Vault (`0` PII bytes leave the device):** Before any network call, the browser replaces Full Names (`RU / KZ / EN`, including honorifics, middle initials, and apostrophes), 12-digit Kazakh `IIN/BIN`s, `KZ` and ISO-7064 Mod-97 `IBAN`s, Luhn-valid payment cards, international E.164 & local phone numbers, emails, and user-added terms (employer, clinic, street address) with typed tokens (`{{PERSON_1}}`, `{{IIN_1}}`, `{{IBAN_1}}`). A live **Split-Screen Privacy X-Ray** proves byte-for-byte what the server and Overpay receive. The secret mapping table lives **only in browser RAM**.
2. **Anonymous Settlement (Shielded Zcash `ZIP-321` OR Blind-Hashed Group Aid Voucher):**
   - **Direct Zcash:** Issues a unique diversified shielded-only Unified Address (`utest1...`, NU8 Ironwood pool) per order from a **watch-only `UFVK`**, with a strict single-recipient `ZIP-321` QR code and encrypted `ZIP-302` memo.
   - **Group Aid Pool:** A sponsor's browser generates 3 random **130-bit (`>= 128-bit`)** bearer codes via Web Crypto and sends **only their `SHA-256` digests** to the server when paying one ZEC invoice. Beneficiaries redeem a bearer code with zero wallet, zero email, and zero bank trail.
3. **2-Pass Overpay Metered AI Inference + Deterministic Quote Grounding:**
   - Inside a capped Overpay **`SpendAuthorization` session** (`/api/v1/spend_authorizations` + `/api/v1/orders` on listing `7d695e95-6c9c-5a26-a685-57fec7f8bfad`), **Pass 1** drafts structured violations requiring verbatim `exactExcerpt` quotes plus a formal pre-action dispute letter retaining `{{PERSON_1}}`, `{{IIN_1}}`, etc.
   - Our **Deterministic Quote Verifier** checks every quote character-for-character against the redacted source text (stripping hallucinations), and **Pass 2** runs an independent skeptical auditor turn across full excerpt context windows.
   - The user's browser **locally re-hydrates** their real Name, IIN, and IBAN back into the finished `.md` formal dispute document while the server immediately purges its ephemeral RAM buffer.
4. **Automatic 100% Outcome Guarantee Refund:** If **0 source-grounded violations** survive verification (testable in 1 click via Preset #4 *"Clean Fair Receipt"*!) or upstream inference fails, the customer does **not** pay for an empty result: the order transitions to `refunded_no_finding`, delivering **strictly 100% compensation** — either an **HMAC-SHA256 signed `ZIP-321` on-chain ZEC refund ticket** (when a shielded refund address was supplied on a live ZEC order) **or** an **instant single-hop replacement bearer voucher** (when no refund address was supplied), while honestly deducting any sunk Overpay token cost in the live P&L ledger.

### Unit Economics: Does Zcash Revenue Cover Overpay AI Costs?
Yes — tracked live to `$0.0001` precision from Overpay's `captured_cents` receipts (with Judge Mode simulated orders strictly separated from live ZEC treasury sweeps):

| Metric | Value (Verified against Overpay Live Rate Card) |
|---|---|
| **Single Case List Price** | **`$0.40`** (`~185 ₸` · scaled down to `0.0001 TAZ` on testnet at about `$670 / ZEC`, so a small faucet drip funds many runs) |
| **2-Pass Overpay Token Cost** (`gpt-5-mini` Drafter + `claude-haiku-4.5` Auditor, ~3.2k in + ~1.45k out tokens incl. Overpay 20% markup) | **`$0.0037 – $0.0068`** (`0.37¢ – 0.68¢`) |
| **Net Revenue after 20% Auto-Refund Reserve** | `$0.40 × 80% = $0.3200` kept revenue vs `~$0.0064` total AI cost (including sunk AI cost on refunded cases!) |
| **Net Profit & Gross Margin** | **`+$0.3136 / case` (~98.0% gross margin · ~50× AI cost coverage)** |
| **Max Refund Ceiling Before Loss** | Remains net-profitable up to a **98.3% refund rate**, or at any ZEC price above **`$0.68 / ZEC`** |

---

## 3. Zcash Integration

### How does your project use or contribute to Zcash?
- **Watch-Only Server Architecture (`UFVK` only, zero hot spending key):** The HTTP server imports only a **Unified Full Viewing Key (`uviewtest1...`)**. An attacker who compromises the web server cannot spend merchant revenue.
- **Unique Diversified Shielded Address per Order (`address-per-customer`):** Derives and records a distinct NU8 Ironwood-only Unified Address (`transparent: 'omit'`, `sapling: 'omit'`, `ironwood: 'require'`) per order (`addresses.find` over disjoint diversifier ranges). Payments match deterministically **even when mobile wallets strip `ZIP-321` memos** (directly addressing [`unstoppable-wallet-android#10080`](https://github.com/horizontalsystems/unstoppable-wallet-android/pull/10080)), while cryptographic `addresses.decode` checks reject transparent, TEX, and Bonsai-only transparent Unified Addresses to prevent accidental de-shielding.
- **Strict Single-Recipient `ZIP-321` Payment Requests + `ZIP-302` Encrypted Memos:** Pure `bigint` zatoshi math (zero IEEE-754 float drift), unpadded RFC 4648 `base64url` memos (`<= 512` UTF-8 bytes), case-insensitive `zcash:` & strict `qchar` ABNF compliance, single-recipient enforcement (avoiding multi-recipient truncation bugs such as [`zingo-mobile#2028`](https://github.com/zingolabs/zingo-mobile/pull/2028)), dynamic **remaining-balance QR re-quoting** on partial payments, and `amount=0` zero-due protection once paid.
- **Isolated Cold/Operator Settlement CLI (`npm run settle`):** Verifies HMAC-SHA256 signatures (fail-closed) on queued on-chain ZEC refund/overpayment/late-payment tickets and computes standing Overpay `allowance_address` (`GET /api/v1/merchant_credits/allowance_address`) reloads strictly from live ZEC profit (`liveNetMarginCents`, capped at `0.05 ZEC/day`).

### Which Zcash tools, libraries or protocols does it use?
- [`@zcashlabs/zcash.js`](https://www.npmjs.com/package/@zcashlabs/zcash.js) `2.0.1` (WASM Rust wallet engine + gRPC lightwallet client against `https://testnet.zec.rocks:443` with `lightwalletd v0.7.0` `GetLightdInfo` protocol compatibility transport and NU8 checkpoint verification at block `4,726,000`).
- **Protocols & ZIPs:** `ZIP-316` (Unified Addresses & Unified Full Viewing Keys with Bech32m + F4Jumble verification), `ZIP-321` (Payment Request URIs), `ZIP-302` (Encrypted Memo Format), `ZIP-32` (HD shielded derivation), NU8 `Ironwood` shielded pool.
- **Overpay Marketplace API v1:** `GET /api/v1/listings/7d695e95-6c9c-5a26-a685-57fec7f8bfad`, `POST /api/v1/spend_authorizations`, `POST /api/v1/orders` (`Idempotency-Key` + automatic fallback model), `GET /api/v1/merchant_credits`, `GET /api/v1/merchant_credits/allowance_address`.

### What information remains private, and who can access it?

| Party / Observer | Can Access | Cannot Access |
|---|---|---|
| **Public blockchain observers** | That a shielded transaction occurred on Zcash | Sender address, recipient order address, amount, `ZIP-302` memo, or any dispute data |
| **Overrule Web Server (`UFVK`)** | Incoming shielded payment amounts/memos to its own `UFVK`, `SHA-256` voucher hashes, and **transiently in bounded RAM** the **already-redacted** placeholder text (`{{PERSON_1}}`, `{{IIN_1}}`) until `/execute` completes | Merchant spending keys, customer wallet identity/balance, raw PII (locked in browser RAM), or unredeemed plaintext Aid Voucher codes |
| **Overpay API & Upstream LLM Provider** | The **redacted** document containing placeholders (`{{PERSON_1}}`, `{{IIN_1}}`, `{{IBAN_1}}`) during live inference | Customer's real Name, IIN, IBAN, phone, card, email, Zcash payment `txid`, or group sponsor identity |
| **Group Aid Sponsor** | The ZEC invoice they paid and the bearer codes they initially generated to distribute | Which beneficiary redeemed which code (once distributed to a group) or what document any beneficiary analyzed |
| **`lightwalletd` (`testnet.zec.rocks`)** | Server IP and compact-block sync timing (standard light-client metadata) | Decrypted notes, memos, amounts, or application orders |

### Guarantees vs. Trust Assumptions
- **Guaranteed by Zcash consensus & cryptography:** Shielded transaction confidentiality, settlement finality once mined, and the mathematical inability of a `UFVK` watch-only server to spend funds.
- **Enforced by Overrule software (not by Zcash consensus, which has no smart contracts):** Browser-local PII redaction & re-hydration, per-order payment matching, underpayment re-quoting, `UNIQUE(txid, output_index)` replay prevention, height & block-hash reorg detection, deterministic quote-grounding checks, and refund ticket issuance. Because the web server holds `REFUND_SIGNING_SECRET` (`.data/refund-hmac.key`) to sign refund tickets, `npm run settle` enforces dry-run operator review and hard daily ZEC payout caps before any cold spend.
- **Simulated when unconfigured (`Judge Mode`):** When `JUDGE_MODE=true` or `OVERPAY_TOKEN` is unset, simulated payments and simulated inference are prominently labeled **`SIMULATED`** in the UI and API responses alongside verified real Zcash Testnet `txid`s, while every displayed QR code remains a 100% cryptographically valid `ZIP-316` shielded Unified Address.

### What Was Built During the Weekend vs. Prior Work & AI Disclosure
- **Built before the event:** Nothing (`0` lines of prior project code). Everything in this repository was designed, implemented, and tested from scratch during **Zcash Build Weekend (December 19–20, 2026)**.
- **Reused open-source packages:** `@zcashlabs/zcash.js@2.0.1` (MIT), `@scure/bip39` (MIT), `qrcode` (MIT), the Geologica and JetBrains Mono fonts (OFL 1.1, licenses in `public/fonts/`), plus Node.js 22 built-ins (`node:http`, `node:sqlite`, `node:crypto`, `node:test`, `node:module`). For zero-coin judge verification, `npm run test:live` scans a public read-only Zcash Testnet audit `UFVK` fixture published under the MIT License by `gennadiy0041/zcash-build-weekend-kz` (attributed in `src/cli/verify-testnet.ts`), proving live compact-block scanning and NU8 Ironwood trial decryption against `https://testnet.zec.rocks:443`. The `lightwalletd v0.7.0 -> v0.6.0` `GetLightdInfo` handshake compatibility approach for `zcash.js@2.0.1` was also informed by that MIT-licensed ecosystem reference and implemented in `src/zcash/transport.ts`.
- **AI Assistance Disclosure:** Substantial code, tests, localization (`RU / KZ / EN`), and documentation were drafted with AI coding assistance (Google Antigravity and Claude Code; the latter also for the UI redesign, hosting setup and demo video) under the participant's architecture, security constraints, and verification. Every component is understood, tested, and verified locally.

---

## 4. Installation

- **Prerequisites:**
  - **Node.js `22.13.0` or newer** (tested on `v22.23.5` — uses built-in `node:sqlite` and native TypeScript execution).
  - **npm** and **Git**.
  - Works natively on **Windows (PowerShell), macOS, and Linux** — **no Rust compiler, no Docker, and no local full node required**.
- **Dependencies:** `@zcashlabs/zcash.js` (`2.0.1`), `@scure/bip39`, `qrcode` (runtime); `typescript`, `@types/node`, `@types/qrcode`, `playwright` (dev/testing).
- **Installation steps:**

  **Windows (PowerShell):**
  ```powershell
  git clone https://github.com/NuraliKuzhagaliev/zcash2.git overrule
  cd overrule
  npm.cmd install
  Copy-Item .env.example .env
  ```

  **macOS / Linux:**
  ```bash
  git clone https://github.com/NuraliKuzhagaliev/zcash2.git overrule
  cd overrule
  npm install
  cp .env.example .env
  ```

---

## 5. Running the Project

- **Configuration requirements:**
  - **Zero-Config Judge Mode (works immediately out of the box):** No wallet, no testnet coins, and no API key required. All simulated steps carry explicit **`SIMULATED`** badges next to verified real Zcash Testnet transactions.
  - **Live Zcash Testnet Watch-Only Wallet (optional, 1 command):** Run `npm run setup` to generate gitignored testnet wallets in `.wallets/` (seeds are never printed) and write only the watch-only `MERCHANT_UFVK` into `.env`.
  - **Live Overpay AI Inference (optional):** Create a Developer Key with a spending limit (e.g., `$1.00`) at [https://overpay.com/account/api_keys](https://overpay.com/account/api_keys) and set `OVERPAY_TOKEN=...` in `.env` (never commit `.env`).
- **Commands to run the project:**

  ```bash
  # Start the Overrule web server (http://127.0.0.1:3400)
  npm start
  ```

  Open **http://127.0.0.1:3400** in any browser.

  Additional CLI commands:
  ```bash
  npm run setup                 # Generate testnet watch-only UFVK (.env) & test customer wallet (.wallets/)
  npm run wallet -- status      # Sync & inspect the test customer testnet wallet balance
  npm run wallet -- pay "<uri>" # Pay a real shielded ZIP-321 URI on Zcash Testnet
  npm run settle                # Run isolated offline treasury & HMAC refund ticket audit (dry-run)
  ```

### Hosted demo (Vercel + Render)

Live Judge Mode demo: https://overrule-theta.vercel.app

- **Vercel** serves `public/` from its CDN and proxies `/api/*` to Render (`vercel.json`). Its build step (`scripts/build-static.mjs`) ships the PII vault as a static file, so masking works even while Render is asleep. Deploy with `vercel deploy --prod`.
- **Render** runs `npm start` as a single process (`overrule-api`, Node 22) and redeploys on every push to its branch. A single instance is required: orders live in SQLite and RAM. Environment: `HOST=0.0.0.0`, `JUDGE_MODE=true`, `CLIENT_IP_HEADER=x-vercel-forwarded-for`.
- Payments and inference are **simulated**. Do not set `OVERPAY_TOKEN` there while `JUDGE_MODE=true`: anyone could simulate a payment and spend your real credits.
- The free Render plan has no persistent disk and sleeps when idle: orders are lost on restart, and the first request after a pause is slow.

---

## 6. Testing

- **Steps to test the project:**
  1. **Offline Unit, Privacy & Adversarial Attack Suite (no network, no keys):**
     ```bash
     npm run typecheck
     npm test
     ```
  2. **Responsive Multi-Viewport Browser Verification (`390px`, `768px`, `1440px` via Playwright):**
     ```bash
     npm run test:ui
     ```
  3. **Live Zcash Testnet Watch-Only Block Scan & Trial Decryption (no wallet or coins needed, requires internet to `testnet.zec.rocks:443`):**
     ```bash
     npm run test:live
     ```
  4. **Interactive Browser Walkthrough (`http://127.0.0.1:3400`):**
     - **Tab 1 → Preset #1 (Predatory Microloan Notice):** Observe 7–8 personal identifiers (`PERSON`, `IIN`, `IBAN`, `PHONE`, `EMAIL`, `CUSTOM`) locked in Browser RAM inside the **Privacy X-Ray** → click **Create Shielded Zcash Invoice** → click **SIMULATE PAYMENT** → toggle between **Locally Re-Hydrated Document** and **Raw Overpay AI Output (`{{PERSON_1}}`)**.
     - **Tab 1 → Preset #4 (Clean Fair Receipt — Auto-Refund Test):** Run checkout on Preset #4 → verify Pass 1 + Pass 2 detect **0 violations** and trigger **`100% AUTO-REFUND ISSUED`**, unlocking a single-hop replacement voucher and signed refund ticket.
     - **Tab 2 (Group Aid Vouchers):** Mint 3 browser-generated 130-bit `SHA-256` vouchers → fund → click **Send Voucher #1 to Dispute Desk** and redeem wallet-free.
     - **Tab 3 (Overpay Unit Economics):** Verify real-time P&L accounting (including sunk AI cost deducted on refunded orders and live-vs-simulated separation) and drag the **Break-Even Stress Simulator** sliders.

- **Expected results:**
  - `npm run typecheck` exits `0` with no errors.
  - `npm test` runs **6 suites / 23 tests (`pass 23, fail 0`)** verifying: `ZIP-321` bigint precision & 512-byte/`qchar` bounds, cryptographic `ZIP-316` Bech32m/F4Jumble validation, multi-recipient/transparent-memo rejection, RU/KZ/EN PII Vault redaction (including E.164 phones, Mod-97 IBANs, hyphenated IINs) & local re-hydration, server key + 2048-word BIP-39 mnemonic scrubbing, **replay attack rejection**, **amount tampering defense**, **underpayment partial QR re-quoting + memo-stripped matching + zero-due paid URI**, **multi-tx overpayment ticket refresh & concurrency locks**, **0-conf `seen_unconfirmed` + equal-height block-hash reorg rollback & Aid Voucher revocation**, **expired quote + 100% late-payment refund**, **Zero-PII SQLite binary file audit**, **Overpay automatic model fallback**, **anti-double-dip / 1-hop Outcome Refund Guarantee**, **zero zombie orders + HTTP 429 voucher rate limiting**, **live-vs-simulated treasury P&L isolation**, and the **CoinGecko → Kraken → configured ZEC price fallback**.
  - `npm run test:ui` verifies zero horizontal overflow (`scrollWidth <= innerWidth`) and zero runtime errors across `390×844`, `768×1024`, and `1440×920`, then runs 6 browser regression cases (identity stays bound to its order, per-order vouchers, locked controls while a case runs, retry after a failed run).
  - `npm run test:live` connects to `https://testnet.zec.rocks:443`, verifies the NU8 checkpoint, validates derived `ZIP-316` addresses, trial-decrypts **6 real mined Ironwood shielded outputs** (including `b6c7cab77db31bfaf4dde3c1c39fbcfb10613394388d54dc16bdcc51c3f33c88` at block `4,762,673`), and prints `LIVE ZCASH TESTNET VERIFICATION PASSED` (`Order Status: PAID`).

---

## 7. Project Limitations

- **Incomplete features:**
  - **The hosted demo and the demo video simulate payment and AI inference:** both are labeled `SIMULATED` on screen. Live payments need your own `MERCHANT_UFVK`, live inference needs your own `OVERPAY_TOKEN`. Without `MERCHANT_UFVK`, QR addresses are derived from the public third-party testnet audit key described in Section 3, so do not send funds to them.
  - **Testnet only (`TAZ`):** Built on experimental `@zcashlabs/zcash.js@2.0.1` against Zcash NU8 Testnet. Because Overpay Core credit reloads require **mainnet** ZEC (`u1...` `allowance_address`), `npm run settle` computes and audits the live-only treasury reload slice rather than broadcasting mainnet ZEC from a testnet demo.
  - **Offline refund settlement execution:** By design, the HTTP server holds only a watch-only `UFVK` and cannot auto-broadcast Zcash refunds itself; instant refunds on orders without a refund address are delivered via single-hop blind replacement vouchers, while on-chain ZEC refunds are queued as HMAC-signed `ZIP-321` tickets for the isolated operator signer (`npm run settle`).
  - **Text input only:** Users paste text notices/bills directly (OCR for photographed paper receipts is not included in this weekend MVP).
- **Known issues:**
  - **In-memory Zcash wallet rescan on restart:** Persistent filesystem storage in `@zcashlabs/zcash.js@2.0.1` currently requires Linux `flock`; for cross-platform Windows/macOS/Linux support, the watch-only wallet runs in memory from `MERCHANT_BIRTHDAY_HEIGHT` (scanning recent blocks in a few seconds on startup) while order records persist in SQLite.
  - **Ephemeral RAM document TTL:** Because Overrule intentionally never writes document text or generated reports to SQLite or disk, refreshing the page after completion clears the finished report from memory (download `.md` before closing), and if the server restarts while an invoice is unpaid, a late payment triggers an automatic Outcome Guarantee refund rather than failing silently.
  - **PII Vault heuristic boundaries:** Deterministic regex/checksum rules and user-supplied custom terms mask structured identifiers (`IIN`, `IBAN`, cards, phones, emails, names), but unique narrative facts in free text can still imply identity if not added to the custom mask list. Generated documents are informational drafts, not licensed legal representation.
