# M018 — Known Limitations

Date: 2026-12-19
Scope: Institutional Crypto Finance UI redesign. These are product, data and environment boundaries — not missing polish.

## 1. Read-only financial boundaries

- No payment creation, approval, signing, execution, broadcast, reconciliation or retry actions exist. Send/Receive quick actions are deliberately **disabled** and explain that this interface is read-only; `Portfolio` also marks Send payment / Receive as disabled.
- No trading, swapping, staking, deposits, withdrawal or bridge functionality exists. Assets page states these capabilities as `Not available`; no fake buttons or flows are offered.
- No policy editing, key management/recovery, TrustGate controls or invoice upload exist in the interface; pages state this and expose no such controls.
- Deterministic CIPHERUS services remain authoritative. Every UI page, drawer, notice and Copilot answer is read-only/advisory.

## 2. Wallet and asset reality

- **No wallet connected in the local demo:** `/v1/ui/wallet` reports the wallet backend as not configured and `/v1/ui/overview` does not expose a balance. The redesign shows a deliberate disconnected state (`Wallet not connected`, `Not available`) and never substitutes a fabricated `0.00000000 ZEC`.
- **Connectivity is never conflated:** backend API status, wallet connectivity, Zcash RPC connectivity and network identity are shown as separate signals. A connected backend API does not imply a connected wallet.
- **When a wallet backend is available** (for example the M015 simulated visibility fixture), the read-only `spendable_zats` balance is displayed. No fiat value, 24h change or market chart is shown because no price feed/exchange data exists.
- **Only ZEC is supported:** the Assets view lists exactly one asset (Zcash on `zcash-testnet`). No fake BTC/ETH/USDT/SOL rows are populated to imitate an exchange.
- **Portfolio/Assets/Activity are derived views:** they use existing read-only endpoints (`overview`, `wallet`, `treasury`, `payments`) and do not add new backend capabilities. `Activity` is PaymentStore activity, not a full wallet blockchain indexer; network details live inside payment Technical details.
- Send/Receive receive-address functionality is not implemented: no receive address or deposit flow is exposed in the API.

## 3. Payments, Treasury, Approvals, Invoices, Risk

- **Payments:** progress stages display only what stored fields support; absent timestamps/fields are shown as not recorded. TxID, fee, network, raw lifecycle state and reconciliation evidence are in collapsed Technical details. Network fee remains `Not available — not recorded in PaymentStore` when absent. Ambiguous broadcast records show a reconciliation warning and never offer automatic rebroadcast.
- **Treasury:** rules and limits are derived from the active policy object; the console cannot modify them. Budget utilization comes from the latest recorded policy decision spending snapshot and is explicitly labelled an evaluation-time snapshot, not a live forecast; without a snapshot it shows an unavailable state rather than estimated percentages. Approval tiers in raw zats are also rendered in compact ZEC where applicable.
- **Approvals:** the backend exposes aggregate approval counts, recorded roles and required/allowed roles, not a per-role completion matrix. The queue reports recorded counts/roles and progress honestly and does not invent per-role "Completed/Pending" entries. Recipient addresses are enriched by fetching the existing read-only payment detail endpoint; if the payment record is absent the table says `Not in payment summary`. Policy binding (policy id/version) is visible; full hashes/decision IDs stay in Technical details.
- **Invoices:** invoice upload is not available; amounts are shown as recorded in minor units without currency conversion; verification checks do not prove supplier trustworthiness; `NOT_SUPPORTED` signature status is explained as unsupported format rather than valid/invalid.
- **Risk:** the fraud model is trained/evaluated on synthetic data; scores are warning scores out of 100, never probabilities of fraud or guarantees. Deterministic rules, AI assessment and combined risk are displayed separately; raw feature contributions/model metadata are behind Technical details. No model registry metadata exists in some environments and shows an honest empty state.

## 4. AI Copilot limitations

- **No real AI provider configured:** provider status accurately shows `REAL INFERENCE BLOCKED` / `MOCK AVAILABLE`; the local deterministic mock generates advisory replies. No real-model quality is claimed.
- **Advisory only:** Copilot cannot approve, sign, execute, broadcast, reconcile, modify policy/keys or recover. Drafts are visibly non-executable (`executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `NON-EXECUTABLE DRAFT`).
- **Suggested prompts map to real supported actions:** recent payments → existing treasury/payment summary; what requires attention → operations summary chat action; current treasury policy → explain-policy for the latest recorded policy decision (honest deterministic notice if no decisions exist); why blocked → explain-policy for a recorded BLOCK decision, otherwise a non-AI CIPHERUS-data notice stating no blocked payments are recorded and listing real outcomes; risk findings → explain-risk for the latest recorded assessment (honest notice if none).
- **Provider text:** AI interpretation text is displayed as returned by the provider. The local mock may use somewhat technical phrasing (e.g. status dictionaries); it is clearly labelled AI interpretation · advisory, with verified facts, deterministic decision, next steps and collapsed technical payloads alongside.
- **History:** conversations are isolated per session; recorded history is not rendered as full chat bubbles after reload, and prior-message replay depends on backend history availability.

## 5. Audit, trust, developer views

- Audit & Trust shows the latest 12 matching events as a human timeline for readability; the full matching raw event table, session/request IDs, raw store reports and verification scope are available in Technical details.
- Local verification proves local record integrity only. External anchor is `NOT_DEPLOYED`, independent external verification is `NOT_PERFORMED`, M011 external tasks remain blocked; TrustGate/recovery may be not exposed, and local/development checkpoints are never independent external trust.
- **Operations / Infrastructure / Trust & Checkpoints** intentionally retain developer terminology (backend API, wallet/RPC visibility, component diagnostics, TrustGate, recovery, checkpoints, raw lifecycle states). They are separated from primary navigation (`Advanced tools`) but remain available for technical troubleshooting.
- Operations readiness may report `Operational with warnings` / `operational_but_degraded` because optional modules (wallet, alerting, scheduler, supervisor, KMS, external anchor) are not configured; `production_ready=false` is always shown where applicable. No production/HSM claim is made.
- Demo/local environment: no mainnet, no live wallet/RPC, no external services, no production IdP; local-development auth adapter only (login sessions stored in `sessionStorage`).

## 6. Design/implementation constraints

- Zero-dependency static ES-module SPA with hand-authored CSS; no React/Vite/npm/Node toolchain (Node unavailable in this environment). No bundling, HMR or TypeScript.
- Fonts are local Inter + IBM Plex Mono WOFF2 subsets (OFL). IBM Plex Mono subsets are Latin/Latin-ext only; Cyrillic text uses Inter or system fallback. No external font/CDN requests are made.
- Primary UI copy is English; Quick Help is bilingual English/Russian. Full localization is not implemented.
- Tooltips are CSS/native-title based and keyboard-focusable; tap behavior on mobile follows native title conventions, not a custom popover library.
- Validation covers headless Chrome at 1920/1440/1280/390, console errors, zero horizontal page overflow, interactive flows, security/static checks and the full regression suite; no formal WCAG audit, screen-reader session or Firefox/Safari cross-browser test was performed.
- The "understand assets/funds, payments, attention, rules and authorization immediately" goal was validated via composition review and scripted assertions on first-screen content, not a moderated human study.

## 7. Test/evidence maintenance

- M001–M017 reports and evidence were not edited. Presentation-only assertions in `tests/frontend/test_m016_frontend.py`, `test_m017_frontend.py`, `test_frontend_ui.py` and `tests/integration/m015/test_frontend_api.py` were updated for M018 IA/labels/balance-panel/risk wording; all security/no-execution/no-secret assertions remain intact.
- New tests: `tests/frontend/test_m018_frontend.py`. Evidence: `scripts/m018_generate_evidence.py` → `evidence/m018-frontend-evidence.json` + `evidence/screenshots/m018-*.png`.
- Demo server/state used for review is outside the tracked repository (`D:\temp\...`); loopback only.
