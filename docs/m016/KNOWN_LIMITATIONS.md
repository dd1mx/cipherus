# M016 — Known Limitations & Scope Boundaries

Date: 2026-12-18
Milestone: M016 — Frontend Redesign & UX Integration

## 1. Architecture and toolchain limitations

- **No Node.js/npm/Vite/React/TypeScript stack** is available in the environment. The console remains a zero-dependency static ES-module SPA with hand-authored CSS and the Python static validator/copier (`cipherus/copilot/ui_build.py`). No transpilation, bundling, component framework or hot reload is claimed.
- **No new backend endpoints or schema changes** were made. The redesign consumes the existing M013/M014 read-only UI views, Copilot endpoints and auth endpoints.
- **`frontend_version` / `backend_ui_version` from the backend remain `m013-ui-v1`** because existing CLI compatibility tests assert that value. The M016 UI revision is surfaced in the shell footer (`M016 UI`) and Settings application info, not by changing the API contract.

## 2. Read-only capability boundaries (unchanged)

- No payment creation/approval/signing/execution/broadcast/reconciliation controls exist. Payments, Approvals and Operations pages are strictly read-only; `broadcast_unknown` is displayed as reconciliation-required and never offers a rebroadcast/retry button.
- No policy editor; active policy/version/hash/limits/decisions are read-only. Decision pillars and utilization bars are derived from stored API data only.
- No invoice upload; invoice page reports existing records and upload unavailability.
- No approval/signing controls or browser key handling; signature verification status describes deterministic backend verification, not browser verification.
- No direct wallet/RPC access; wallet visibility is read-only and only appears when a genuine configured/injected backend is exposed. In default/synthetic fixtures without a backend it explicitly reports `Not available` with `no_authorized_wallet_balance_endpoint` (or `wallet_backend_not_configured` in operational visibility contexts).
- No key management, recovery, TrustGate reset/override, supervisor/scheduler start, or infrastructure control actions.
- No production identity provider; auth remains the opt-in M014 local-development adapter (OIDC/SAML/mTLS/MFA unavailable). Legacy loopback/static-token mode remains non-production.

## 3. Data and truthfulness limitations

- Screenshots and automated UI tests use **temporary synthetic local state** and mock Copilot provider only; they are not live wallet/RPC, production data, external trust evidence or real LLM validation.
- M015 live testnet lifecycle remains **BLOCKED** (no live transaction in M015/M016); real/local LLM inference remains BLOCKED (M012.1); external anchor/alerting/persistent supervisor/real external rollback drill remain M011 BLOCKED/`NOT_DEPLOYED`; hardware-backed KMS remains unsupported.
- Treasury `Budget utilization` shows the latest recorded PolicyEngine spending snapshot at evaluation time, not a live/current-period forecast; if no decision spending snapshot exists it renders `Not available`/empty state rather than inventing a percentage.
- Payments lifecycle legend includes `Draft` and `Pending approval` as pre-payment concepts. `Draft` denotes a Copilot non-executable draft and is not a `PaymentStore` record; `Pending approval` is a policy/approval requirement before an approved payment record. Backend PaymentStore statuses remain the authoritative source for rows.
- Payment fee is not stored by `PaymentStore`; it remains `Not available`/explained in the UI.
- Montserrat variable subsets (latin, latin-ext, cyrillic) are bundled locally under `assets/fonts/` (OFL); no external runtime font request exists. Apple-style fallbacks (SF Pro/Helvetica Neue) apply when Montserrat is unavailable or for missing glyphs.

## 4. Interaction limitations

- Filters/search use existing API query parameters and page-local SPA state; they are not fully synchronized to URL query strings across every list page (existing routes/query handling preserved).
- Tables are not virtualized; row counts are bounded by API limits (typically <= 200 per view). Very large datasets require future server-side pagination.
- No export/download/print report functionality was added; not present in backend contracts.
- Copilot suggestions map to supported existing actions/commands (operations summary, treasury summary, audit summary, payment draft example). Arbitrary unsupported natural-language prompts return the existing truthful `UNSUPPORTED_OPERATION`/clarification responses; no autonomous tool execution exists.
- The Copilot pending/loading message may be very brief with the deterministic mock provider; it appears while a real request promise is in flight.
- Drawer focus moves to the panel and returns on close; a complete focus-trap cycling implementation is not added beyond native dialog labeling/Escape/overlay close.
- Mobile layout is verified at 390×844; extremely narrow (<320px) or unusual browser zoom levels are not separately certified.
- Browser support assumes modern ES modules, `CSS` custom properties, `:focus-visible`, native `<progress>` and `sessionStorage`; legacy browsers/IE are unsupported.
- No offline service worker/PWA caching; the console is loopback same-origin only.

## 5. Security constraints deliberately preserved

- Strict CSP (`script-src 'self'`, `style-src 'self'`, no unsafe-inline/eval, same-origin `connect-src`), no external resources, no inline script/style/handlers in HTML.
- Safe DOM only (`textContent`/`h()`); no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `new Function`, `document.write`.
- Only `api.js` calls `fetch`; POST is never auto-retried; token stored only in `sessionStorage`; `localStorage` only sidebar preference in `app.js`; no secret literals/provider/wallet key inputs added to the UI.
- Existing M013/M014/M015 frontend tests continue to pass; no test was weakened or skipped to achieve the redesign.
