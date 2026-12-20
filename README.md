# Overrule

**Private, outcome-backed AI dispute & remedy desk paid in shielded Zcash (`ZIP-321`) or anonymous group aid vouchers, powered by Overpay's Metered AI Inference API.**

- **Primary Category:** Category I — Payments, Finance & Commerce
- **Sponsor Challenge:** Overpay Challenge — Open for Business
- **Network:** Zcash **Testnet** (`TAZ`, NU8 Ironwood / Orchard shielded pools — no real funds used)
- **Languages:** Russian (`RU`), Kazakh (`KZ`), English (`EN`)
- **License:** [MIT](LICENSE)

---

## 1. Team
- **Name:** *(Replace with your Luma-registered full name before pushing)*
- **Role:** Solo Builder — Product definition, system architecture, Zcash testnet & Overpay API verification, testing, and demo *(built during Zcash Build Weekend with AI coding assistance; see Section 4 & Disclosure below)*.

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
1. **Browser-Local Reversible PII Vault (`0` PII bytes leave the device):** Before any network call, the browser replaces Full Names (`RU / KZ / EN`), 12-digit Kazakh `IIN/BIN`s, `IBAN`s, Luhn-valid payment cards, phone numbers, emails, and user-added terms (employer, clinic, street address) with typed tokens (`{{PERSON_1}}`, `{{IIN_1}}`, `{{IBAN_1}}`). A live **Split-Screen Privacy X-Ray** proves byte-for-byte what the server and Overpay receive. The secret mapping table lives **only in browser RAM**.
2. **Anonymous Settlement (Shielded Zcash `ZIP-321` OR Blind-Hashed Group Aid Voucher):**
   - **Direct Zcash:** Issues a unique diversified shielded Unified Address (`utest1...`, Ironwood/Orchard-only) per order from a **watch-only `UFVK`**, with a strict single-recipient `ZIP-321` QR code and encrypted `ZIP-302` memo.
   - **Group Aid Pool:** A sponsor's browser generates 3 random 128-bit bearer codes via Web Crypto and sends **only their `SHA-256` digests** to the server when paying one ZEC invoice. Beneficiaries redeem a bearer code with zero wallet, zero email, and zero bank trail.
3. **2-Pass Overpay Metered AI Inference + Deterministic Quote Grounding:**
   - Inside a capped Overpay **`SpendAuthorization` session** (`/api/v1/spend_authorizations` + `/api/v1/orders` on listing `7d695e95-6c9c-5a26-a685-57fec7f8bfad`), **Pass 1** drafts structured violations requiring verbatim `exactExcerpt` quotes plus a formal pre-action dispute letter retaining `{{PERSON_1}}`, `{{IIN_1}}`, etc.
   - Our **Deterministic Quote Verifier** checks every quote character-for-character against the redacted source text (stripping hallucinations), and **Pass 2** runs an independent skeptical auditor turn.
   - The user's browser **locally re-hydrates** their real Name, IIN, and IBAN back into the finished `.md` formal dispute document.
4. **Automatic Outcome Guarantee Refund:** If **0 source-grounded violations** survive verification (testable in 1 click via Preset #4 *"Clean Fair Receipt"*!) or upstream inference fails, the customer does **not** pay for an empty result: the order transitions to `refunded_no_finding`, **instantly activates a blind-committed replacement bearer voucher**, issues an **HMAC-SHA256 signed `ZIP-321` refund ticket** for the isolated offline settlement CLI (`npm run settle`), and honestly deducts the sunk Overpay token cost in the live P&L ledger.

### Unit Economics: Does Zcash Revenue Cover Overpay AI Costs?
Yes — tracked live to `$0.0001` precision from Overpay's `captured_cents` receipts:

| Metric | Value (Verified against Overpay Live Rate Card) |
|---|---|
| **Single Case List Price** | **`$0.40`** (`~210 ₸` · scaled to `0.001 TAZ` on testnet so a `0.125 TAZ` faucet drip funds 125 runs) |
| **2-Pass Overpay Token Cost** (`gpt-5-mini` + `claude-haiku-4.5` / `deepseek-chat`, ~3.2k in + ~1.45k out tokens incl. Overpay 20% markup) | **`$0.0037 – $0.0068`** (`0.37¢ – 0.68¢`) |
| **Net Revenue after 20% Auto-Refund Reserve** | `$0.40 × 80% = $0.3200` kept revenue vs `~$0.0064` total AI cost (including sunk AI cost on refunded cases!) |
| **Net Profit & Gross Margin** | **`+$0.3136 / case` (~98.0% gross margin · ~50× AI cost coverage)** |
| **Max Refund Ceiling Before Loss** | Remains net-profitable up to a **98.3% refund rate**, or at any ZEC price above **`$0.68 / ZEC`** |

---

## 3. Zcash Integration

### How does your project use or contribute to Zcash?
- **Watch-Only Server Architecture (`UFVK` only, zero hot spending key):** The HTTP server imports only a **Unified Full Viewing Key (`uviewtest1...`)**. An attacker who compromises the web server cannot spend merchant revenue.
- **Unique Diversified Shielded Address per Order (`address-per-customer`):** Derives a distinct Ironwood/Orchard-only Unified Address (`transparent: 'omit'`) per order (`addresses.find` over disjoint diversifier ranges). Payments match deterministically **even when mobile wallets strip `ZIP-321` memos** (directly addressing [`unstoppable-wallet-android#10080`](https://github.com/horizontalsystems/unstoppable-wallet-android/pull/10080)), while also preventing accidental transparent de-shielding.
- **Strict Single-Recipient `ZIP-321` Payment Requests + `ZIP-302` Encrypted Memos:** Pure `bigint` zatoshi math (zero IEEE-754 float drift), unpadded RFC 4648 `base64url` memos (`<= 512` UTF-8 bytes), case-insensitive `zcash:` ABNF compliance, single-recipient enforcement (avoiding multi-recipient truncation bugs such as [`zingo-mobile#2028`](https://github.com/zingolabs/zingo-mobile/pull/2028)), and dynamic **remaining-balance QR re-quoting** on partial payments.
- **Isolated Cold/Operator Settlement CLI (`npm run settle`):** Processes HMAC-SHA256 signed refund/overpayment tickets and computes standing Overpay `allowance_address` (`GET /api/v1/merchant_credits/allowance_address`) reloads in a separate offline-capable process.

### Which Zcash tools, libraries or protocols does it use?
- [`@zcashlabs/zcash.js`](https://www.npmjs.com/package/@zcashlabs/zcash.js) `2.0.1` (WASM Rust wallet engine + gRPC lightwallet client against `https://testnet.zec.rocks:443` with `lightwalletd v0.7.0` `GetLightdInfo` protocol compatibility transport and NU8 checkpoint verification at block `4,726,000`).
- **Protocols & ZIPs:** `ZIP-316` (Unified Addresses & Unified Full Viewing Keys), `ZIP-321` (Payment Request URIs), `ZIP-302` (Encrypted Memo Format), `ZIP-32` (HD shielded derivation), NU8 `Ironwood` shielded pool.
- **Overpay Marketplace API v1:** `GET /api/v1/listings/7d695e95-6c9c-5a26-a685-57fec7f8bfad`, `POST /api/v1/spend_authorizations`, `POST /api/v1/orders` (`Idempotency-Key` + automatic fallback model), `GET /api/v1/merchant_credits`, `GET /api/v1/merchant_credits/allowance_address`.

### What information remains private, and who can access it?

| Party / Observer | Can Access | Cannot Access |
|---|---|---|
| **Public blockchain observers** | That a shielded transaction occurred on Zcash | Sender address, recipient order address, amount, `ZIP-302` memo, or any dispute data |
| **Overrule Web Server (`UFVK`)** | Incoming shielded payment amounts/memos to its own `UFVK`, `SHA-256` voucher hashes, and **transiently in RAM** the **already-redacted** placeholder text (`{{PERSON_1}}`, `{{IIN_1}}`) | Merchant spending keys, customer wallet identity/balance, raw PII (locked in browser RAM), or unredeemed plaintext Aid Voucher codes |
| **Overpay API & Upstream LLM Provider** | The **redacted** document containing placeholders (`{{PERSON_1}}`, `{{IIN_1}}`, `{{IBAN_1}}`) during live inference | Customer's real Name, IIN, IBAN, phone, card, email, Zcash payment `txid`, or group sponsor identity |
| **Group Aid Sponsor** | The ZEC invoice they paid and the bearer codes they initially generated to distribute | Which beneficiary redeemed which code (once distributed to a group) or what document any beneficiary analyzed |
| **`lightwalletd` (`testnet.zec.rocks`)** | Server IP and compact-block sync timing (standard light-client metadata) | Decrypted notes, memos, amounts, or application orders |

### Guarantees vs. Trust Assumptions
- **Guaranteed by Zcash consensus & cryptography:** Shielded transaction confidentiality, settlement finality once mined, and the mathematical inability of a `UFVK` watch-only server to spend funds.
- **Enforced by Overrule software (not by Zcash consensus, which has no smart contracts):** Browser-local PII redaction & re-hydration, per-order payment matching, underpayment re-quoting, `UNIQUE(txid, output_index)` replay prevention, reorg detection, deterministic quote-grounding checks, and refund ticket issuance.
- **Simulated when unconfigured (`Judge Mode`):** When `JUDGE_MODE=true` or `OVERPAY_TOKEN` is unset, simulated payments and simulated inference are prominently labeled **`SIMULATED`** in the UI and API responses alongside verified real Zcash Testnet `txid`s.

### What Was Built During the Weekend vs. Prior Work & AI Disclosure
- **Built before the event:** Nothing (`0` lines of prior project code). Everything in this repository was designed, implemented, and tested from scratch during **Zcash Build Weekend (December 19–20, 2026)**.
- **Reused open-source packages:** `@zcashlabs/zcash.js@2.0.1` (MIT), `@scure/bip39` (MIT), `qrcode` (MIT), plus Node.js 22 built-ins (`node:http`, `node:sqlite`, `node:crypto`, `node:test`, `node:module`). For zero-coin judge verification, `npm run test:live` scans a public read-only Zcash Testnet audit `UFVK` fixture published under the MIT License by `gennadiy0041/zcash-build-weekend-kz` (attributed in `src/cli/verify-testnet.ts`), proving live compact-block scanning and NU8 Ironwood trial decryption against `https://testnet.zec.rocks:443`. The `lightwalletd v0.7.0 -> v0.6.0` `GetLightdInfo` handshake compatibility approach for `zcash.js@2.0.1` was also informed by that MIT-licensed ecosystem reference and implemented cleanly in `src/zcash/transport.ts`.
- **AI Assistance Disclosure:** Substantial code, tests, localization (`RU / KZ / EN`), and documentation were drafted with AI coding assistance (Google Antigravity) under the participant's architecture, security constraints, and verification. Every component is understood, tested, and verified locally.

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
  git clone <YOUR_GITHUB_REPO_URL> overrule
  cd overrule
  npm.cmd install
  Copy-Item .env.example .env
  ```

  **macOS / Linux:**
  ```bash
  git clone <YOUR_GITHUB_REPO_URL> overrule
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

---

## 6. Testing

- **Steps to test the project:**
  1. **Offline Unit, Privacy & Adversarial Attack Suite (no network, no keys):**
     ```bash
     npm run typecheck
     npm test
     ```
  2. **Live Zcash Testnet Watch-Only Block Scan & Trial Decryption (no wallet or coins needed, requires internet to `testnet.zec.rocks:443`):**
     ```bash
     npm run test:live
     ```
  3. **Interactive Browser Walkthrough (`http://127.0.0.1:3400`):**
     - **Tab 1 → Preset #1 (Predatory Microloan Notice):** Observe 9 personal identifiers (`PERSON`, `IIN`, `IBAN`, `PHONE`, `EMAIL`, `CUSTOM`) locked in Browser RAM inside the **Privacy X-Ray** → click **Create Shielded Zcash Invoice** → click **SIMULATE PAYMENT** → toggle between **Locally Re-Hydrated Document** and **Raw Overpay AI Output (`{{PERSON_1}}`)**.
     - **Tab 1 → Preset #4 (Clean Fair Receipt — Auto-Refund Test):** Run checkout on Preset #4 → verify Pass 1 + Pass 2 detect **0 violations** and trigger **`100% AUTO-REFUND ISSUED`**, unlocking a free replacement voucher and signed refund ticket.
     - **Tab 2 (Group Aid Vouchers):** Mint 3 browser-generated `SHA-256` vouchers → fund → click **Send Voucher #1 to Dispute Desk** and redeem wallet-free.
     - **Tab 3 (Overpay Unit Economics):** Verify real-time P&L accounting (including sunk AI cost deducted on refunded orders) and drag the **Break-Even Stress Simulator** sliders.

- **Expected results:**
  - `npm run typecheck` exits `0` with no errors.
  - `npm test` runs **12 suites/tests (`pass 12, fail 0`)** verifying: `ZIP-321` bigint precision & 512-byte bounds, multi-recipient/transparent-memo rejection, RU/KZ/EN PII Vault redaction & local re-hydration, server key scrubbing, **replay attack rejection**, **amount tampering defense**, **underpayment partial QR re-quoting + memo-stripped matching**, **double-payment excess refund tickets & concurrency locks**, **chain reorg rollback & Aid Voucher revocation**, **Zero-PII SQLite binary file audit**, and **Overpay automatic model fallback**.
  - `npm run test:live` connects to `https://testnet.zec.rocks:443`, verifies the NU8 checkpoint, trial-decrypts **6 real mined Ironwood shielded outputs** (including `b6c7cab77db31bfaf4dde3c1c39fbcfb10613394388d54dc16bdcc51c3f33c88` at block `4,762,673`), and prints `LIVE ZCASH TESTNET VERIFICATION PASSED` (`Order Status: PAID`).

---

## 7. Project Limitations

- **Incomplete features:**
  - **Testnet only (`TAZ`):** Built on experimental `@zcashlabs/zcash.js@2.0.1` against Zcash NU8 Testnet. Because Overpay Core credit reloads require **mainnet** ZEC (`u1...` `allowance_address`), `npm run settle` computes and audits the treasury reload slice rather than broadcasting mainnet ZEC from a testnet demo.
  - **Offline refund settlement execution:** By design, the HTTP server holds only a watch-only `UFVK` and cannot auto-broadcast Zcash refunds itself; instant refunds are delivered immediately via blind replacement vouchers while on-chain ZEC refunds are queued as HMAC-signed `ZIP-321` tickets for the isolated operator signer (`npm run settle`).
  - **Text input only:** Users paste text notices/bills directly (OCR for photographed paper receipts is not included in this weekend MVP).
- **Known issues:**
  - **In-memory Zcash wallet rescan on restart:** Persistent filesystem storage in `@zcashlabs/zcash.js@2.0.1` currently requires Linux `flock`; for cross-platform Windows/macOS/Linux support, the watch-only wallet runs in memory from `MERCHANT_BIRTHDAY_HEIGHT` (scanning recent blocks in a few seconds on startup) while order records persist in SQLite.
  - **Ephemeral RAM document TTL:** Because Overrule intentionally never writes document text to SQLite or disk, if the server process restarts while an invoice is unpaid, the RAM buffer clears and a paid late order automatically triggers an Outcome Guarantee refund/replacement voucher rather than failing silently.
  - **PII Vault heuristic boundaries:** Deterministic regex/checksum rules and user-supplied custom terms mask structured identifiers (`IIN`, `IBAN`, cards, phones, emails, names), but unique narrative facts in free text can still imply identity if not added to the custom mask list. Generated documents are informational drafts, not licensed legal representation.
