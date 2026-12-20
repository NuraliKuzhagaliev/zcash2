# Overrule — Technical Specification & Threat Model

## 1. Goal
**Overrule** is a privacy-first, outcome-backed AI dispute and remedy desk for sensitive personal financial & legal crises (predatory microfinance/debt penalties, inflated clinic/medical bills, unlawful wage/deposit deductions, and monitored household financial exit planning). Customers pay in **shielded Zcash (`ZIP-321`)** or redeem **blind-hashed group aid vouchers** funded in ZEC, while a **Client-Side Reversible PII Vault** strips personal identifiers in the browser before inference on **Overpay's Metered AI Inference API**, and an independent **Grounded Outcome Verifier** automatically triggers a refund/replacement voucher if zero source-grounded claims are established.

- **Primary Category:** Category I — Payments, Finance & Commerce
- **Sponsor Challenge:** Overpay Challenge — Open for Business
- **Network:** Zcash Testnet (`TAZ`, NU8 / Ironwood & Orchard shielded pools)

## 2. Acceptance Criteria
1. **Real Zcash Testnet Watch-Only Detection:**
   - Server holds **only** a Unified Full Viewing Key (`UFVK`, `uviewtest1...`) — zero spending keys in the web server process.
   - Issues a fresh diversified shielded Unified Address (`utest1...`, Ironwood/Orchard-only, no transparent receiver) per order (`address-per-customer/order`), surviving wallets that strip `ZIP-321` memos (`unstoppable-wallet-android#10080`).
   - Generates strict single-recipient `ZIP-321` URIs + SVG QR codes with integer `zatoshi` (`bigint`) math.
   - Detects real Zcash testnet payments via `@zcashlabs/zcash.js` against `https://testnet.zec.rocks:443`, handling `waiting -> seen/partial -> confirmed (paid)`.
2. **Client-Side Reversible PII Vault (Zero-Leak Privacy):**
   - Browser redacts Names (RU/KZ/EN), 12-digit Kazakh IIN/BINs, IBANs, Luhn payment cards, phone numbers, emails, and custom sensitive terms into `{{TYPE_N}}` tokens **before** any HTTP request.
   - Live Split-Screen X-Ray displays exact redacted payload sent to the server/Overpay.
   - Browser locally re-hydrates placeholders into the final formal dispute/remedy document for print/download.
   - Server defense-in-depth sanitizer rejects or scrubs accidental unredacted secrets and never persists raw document text to SQLite.
3. **2-Pass Overpay Metered Inference + Outcome Refund Guarantee:**
   - Integrates Overpay `/api/v1/listings/7d695e95-6c9c-5a26-a685-57fec7f8bfad`, `/api/v1/spend_authorizations`, and `/api/v1/orders` with `Idempotency-Key`, `client_session_id`, and automatic fallback model.
   - Pass 1 drafts structured findings with verbatim `exact_excerpt` quotes + remedy letter + action checklist.
   - Pass 2 verifies every quote deterministically against normalized source text and runs an auditor evaluation.
   - If `grounded_findings == 0` or upstream fails, order transitions to `refunded_no_finding`, automatically unlocking the client-committed replacement voucher (`SHA-256` commitment) and issuing an HMAC-authenticated `ZIP-321` refund ticket for the isolated offline settlement CLI (`npm run settle`), while booking sunk Overpay inference cost honestly in the P&L ledger.
4. **Group Aid Vouchers ("One Pays in ZEC, Group Uses Anonymously"):**
   - Sponsor's browser generates $N$ 128-bit random bearer tokens locally and sends **only** their `SHA-256` hashes to the server when creating a batch ZEC invoice.
   - Once the batch ZEC invoice confirms on testnet, all $N$ hashes activate; any beneficiary can redeem one token anonymously without a wallet.
5. **Real-Time Unit Economics & Judge Mode:**
   - Live P&L ledger tracking ZEC revenue, USD/KZT equivalent, exact Overpay `authorized_cents` / `captured_cents` / `released_cents`, refund rate, sunk costs, net margin, break-even ZEC price, interactive stress calculator, and Overpay `allowance_address` reload policy.
   - Judge Mode runs out of the box in 1-2 commands with no wallet/coins/keys required, prominently labeling every simulated payment or simulated inference as **`SIMULATED`** right next to verified real Zcash Testnet `txid`s.
6. **Multilingual & Responsive UX + Adversarial Test Suite:**
   - Full UI localization in **English (`EN`), Russian (`RU`), and Kazakh (`KZ`)**, verified with screenshots at `390px`, `768px`, and `1440px` across at least 2 refinement passes.
   - Automated tests covering replay (`duplicate txid:outputIndex`), amount tampering, underpayment (partial payment + remaining due QR), overpayment, double payment, block reorg/rollback, expired quotes, PII non-persistence, and blind voucher unlinkability.

## 3. Architecture
```text
Browser (EN / RU / KZ)
 ├─ Local PII Vault (JS memory only: redact -> {{TOKEN}} -> local re-hydration)
 ├─ Blind Aid Voucher Minter (128-bit tokens in RAM -> SHA-256 hashes to API)
 └─ Checkout, Privacy X-Ray, Outcome Verifier & Live Unit Economics UI
        │ HTTPS / JSON (redacted text + SHA-256 commitments only)
        ▼
Overrule Server (Node.js 22 + TypeScript, Watch-Only)
 ├─ Zcash Watch-Only Engine (@zcashlabs/zcash.js 2.0.1, UFVK only, no spending key)
 │    └─ Diversified Ironwood/Orchard UA per order + ZIP-321 URI/QR + reorg-aware scanner
 ├─ Overpay Metered Engine (SpendAuthorization + 2-Pass Drafter/Auditor + fallback model)
 ├─ Deterministic Quote Grounding Verifier & Outcome Refund Controller
 └─ SQLite Ledger (node:sqlite — atomic locks, zero prompt/document text stored)
        │
        ▼ (Isolated CLI process only — never imported by web server)
Offline Treasury & Refund Signer CLI (`npm run settle`)
 └─ Processes signed refund tickets & Overpay allowance_address reloads under daily ZEC caps
```

## 4. Threat Model & Trust Boundaries

| Guarantee / Threat | Who Enforces It | Scope & Remaining Risk |
|---|---|---|
| On-chain confidentiality of sender, receiver, amount, and memo | **Zcash Protocol** (Shielded Ironwood/Orchard pools) | Public observers see a shielded transaction occurred, not addresses, amounts, or memos. |
| Server compromise cannot steal merchant ZEC revenue | **Zcash Cryptography** (`UFVK` watch-only key has no spend authority) | An attacker who compromises the server can view incoming order amounts/memos for that `UFVK`, not spend funds. |
| Customer PII (Names, IIN, IBAN, Cards, Phones) hidden from Overpay & server | **Browser Client-Side PII Vault** + **Server Defense-in-Depth Scrubber** | Relies on deterministic regex/checksum & user-highlighted tokens before upload; free-form narrative context (e.g. unique job title) could still imply identity if not masked by user. |
| Server DB leak cannot steal unredeemed Group Aid Vouchers or raw disputes | **SHA-256 Preimage Resistance** + **Zero-Text SQLite Schema** | SQLite stores only `SHA-256(voucher)` and billing/cost metadata; raw and redacted texts exist only transiently in RAM during active inference. |
| Replay, underpayment, double-pay, memo stripping, and 1-block reorg | **Overrule Application Logic** (`UNIQUE(txid, output_index)`, per-order diversified receiver, height/hash reorg check) | Zcash consensus has no smart-contract escrow; refund execution and service delivery depend on the operator running honest software. |
| Light-client network metadata | **Third-Party Infrastructure** (`testnet.zec.rocks:443`, Overpay API, CoinGecko rates) | `lightwalletd` observes compact-block sync IP/timing; Overpay processes the **redacted** text for live inference. |
