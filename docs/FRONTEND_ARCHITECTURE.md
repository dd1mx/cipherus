# CIPHERUS Frontend Architecture (Milestone 013)

> **Current UI note (2026-12-20):** The light top-navigation redesign merged via PR #1 (`df6043e`) supersedes the dark sidebar-by-default interface described in the historical sections below. It keeps the same zero-dependency ES-module architecture, loopback API contracts, CSP/safe-DOM rules and read-only boundaries; it adds a top pill navigation (`Home`, `Payments`, `Payment path`, `Invoices`, `Approvals`, `Rules`, `Copilot`, `More`), local Onest + IBM Plex Mono fonts, the `scripts/demo_seed.py` demo flow and ZIP 321 payment-request QR codes. It also fixes route-navigation races so a slower page render can no longer overwrite a newer route. See `JUDGE_GUIDE.md` (install, run, transaction testing), `tests/frontend/test_light_ui_frontend.py` (current browser suite) and `scripts/demo_seed.py`. Historical dark-UI browser tests (M016–M018 and selected M013/M014/M015 assertions) are explicitly skipped with reasons.

## 1. Purpose and status

M013 adds a dark-first, professional operator console over the existing CIPHERUS loopback HTTP API. It is a **frontend milestone**: deterministic financial services, policy, approvals, KMS, payment orchestration, invoice/fraud intelligence and trust infrastructure are not rewritten. The Copilot remains advisory and the UI exposes **no** signing, approval, execution, broadcast, policy-edit, key-management, recovery, TrustGate or wallet-RPC action.

Status: **PARTIALLY_COMPLETE**. The console is implemented, built/validated and tested, but the preferred React/TypeScript/Vite/Tailwind/Lucide toolchain is not installed in this environment (no Node.js/npm), and several backend write/read capabilities are intentionally unavailable and shown as such.

## 2. Stack decision

- Inspected repository had **no frontend stack**, no `package.json`, no Node.js/npm/npx/pnpm/yarn/bun on PATH or common install paths. Chrome 159 and Edge are available; Python 3.10 is available.
- Chosen implementation: **zero-dependency static ES-module SPA** (HTML + modern CSS + modular JavaScript with JSDoc type annotations), served same-origin by the existing loopback Python HTTP server.
- Lucide icons are replaced by a small custom inline-SVG stroke icon set (`assets/js/icons.js`) because no package/CDN was available. There are no external fonts, CDNs, analytics or third-party resources.
- “Build” in this no-build architecture = deterministic static validation + import-graph closure + security scan + copy to `dist/m013-ui/` with SHA-256 manifest (`cipherus/copilot/ui_build.py`, runnable as `python -m cipherus.copilot.ui_build`). Runtime JS syntax/DOM behavior is verified separately in headless Chrome.

If a Node toolchain becomes available later, the static console can be migrated to React+TypeScript+Vite while keeping the same read-only `/v1/ui/*` API contract and security invariants.

## 3. Directory structure

```text
cipherus/copilot/
  ui_views.py                 # read-only UI view service over existing deterministic stores
  ui_build.py                 # static validation, import closure, security checks, dist manifest
  ui/
    index.html                # app shell boot; external same-origin scripts only (CSP-safe)
    assets/
      styles.css              # dark-first design system, responsive desktop/mobile rules
      favicon.svg
      js/
        app.js                # shell, sidebar, connection state, hash router wiring
        api.js                # typed/JSDoc API client, timeout/error normalization, no POST retries
        router.js             # hash parser + parameterized route matching
        icons.js              # custom inline SVG icon set
        ui.js                 # reusable DOM primitives, badges, tables, states, drawer, formatters
        pages/
          overview.js         # dashboard + capabilities/trust posture
          payments.js         # payment history/detail + broadcast_unknown reconciliation warning
          invoices.js         # invoice list/detail (verification, duplicates, match, risk)
          risk.js             # risk list/detail (deterministic vs AI model output, limitations)
          treasury.js         # policy, limits, versions, decisions, reservations, allowlists
          approvals.js        # read-only approval requirements/counts/status
          copilot.js          # advisory Copilot workspace + structured response renderer
          audit.js            # local audit chain, store integrity, explicit external/trust unavailable state
          settings.js         # connection, token, provider metadata, display prefs, app info
scripts/m013_generate_evidence.py   # build + API probe + security probe + screenshots + frontend tests evidence
docs/examples/copilot-m013.example.json # mock-only non-secret local config for UI/API demo
```

## 4. Runtime architecture

```text
Browser (same-origin, loopback only)
  ├── static assets: /, /assets/*, /ui-config.js  (served without API auth; CSP + security headers)
  └── typed API client (fetch, AbortController timeout, no logs/secrets)
        ├── existing Copilot API: /v1/copilot/status|providers/health|metadata|tools|sessions|requests|parse-intent|explain/*|treasury-summary
        └── M013 read-only UI views (GET only): /v1/ui/overview|payments|invoices|risk|treasury|approvals|audit|settings
              │
              v
        UiViewService -> FinancialContextEngine / CopilotAuditStore / deterministic stores
              (PaymentStore, PolicyStore, InvoiceStore, FraudStore; missing stores -> available:false)
```

- The server binds only loopback (`127.0.0.1`, `localhost`, `::1`). Same-origin serving avoids CORS relaxation.
- Optional bearer token protects `/v1/*` (including `/v1/ui/*`), not the static shell. The browser keeps the token only in `sessionStorage` (never `localStorage`, bundle, URL or logs).
- `CIPHERUS_UI_API_BASE` may define an explicit loopback API base (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>` or https equivalent). Non-loopback values are ignored and same-origin is used; CSP `connect-src` only allows self plus a validated loopback base. No cross-origin CORS was added.
- `CIPHERUS_UI_ENV_LABEL` may set a non-sensitive environment label (default `LOCAL DEVELOPMENT`), exposed via server-generated `/ui-config.js`.
- Static serving uses a fixed root (`cipherus/copilot/ui/`), resolves confined paths, rejects traversal/non-whitelisted MIME suffixes, and does not expose Python/backend files.

### Security headers

- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' [validated loopback]; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` — no `unsafe-inline`, no `unsafe-eval`.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, `Cache-Control: no-store`.
- All DOM text is inserted via `textContent`/DOM nodes; no `innerHTML`, `eval`, `new Function` or `document.write` in frontend code.

## 5. Navigation and pages

Sidebar: Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust, Settings. Supports desktop collapse and mobile off-canvas drawer. Persistent shell shows brand, network (`zcash-testnet`), environment (`LOCAL DEVELOPMENT`), backend connection state, local-operator account label (no fake auth identity).

Routes are hash-based (`#/overview`, `#/payments/:intentId`, `#/invoices/:recordId`, `#/risk/:assessmentId`, etc.), with a not-found fallback.

| Page | Real backend data | Explicitly unavailable / read-only |
| --- | --- | --- |
| Overview | Network label, API health, payment count/recent, pending approvals derived from approval view, policy summary/decisions, risk/invoice counts, audit chain/events, Copilot provider state | Wallet balance/RPC status unavailable; payment execution unavailable; external anchor/TrustGate/recovery unavailable; all synthetic/mock provider results labelled |
| Payments | Payment history, status, txid, confirmations, exact ZEC/zats amount, policy/approval references, store integrity, detail drawer | Fee not stored (`Not available`); create/approve/sign/execute/broadcast endpoints absent; `broadcast_unknown` requires reconciliation, never auto-rebroadcast |
| Invoices | Invoice list/detail, normalized fields, verification findings, duplicates, match, deterministic risk, linked intents, integrity | Upload/ingestion endpoint absent; raw source text not exposed; no browser-side parsing |
| Risk Intelligence | Fraud assessments, deterministic vs AI/model risk, combined fusion, contributions, model metadata, provenance/limitations | Scores labelled not probabilities; synthetic-data limitations explicit; AI advisory interpretation only through Copilot |
| Treasury & Policies | Active policy, version/hash, limits, roles, approval tiers, trusted recipient entries, decisions (ALLOW/REQUIRE_APPROVAL/BLOCK), reservations, store integrity | No policy modification/editor; decisions read-only |
| Approvals | Derived approval requirements/status/counts/roles, expiration, decision/intent references | No approve/sign endpoint; no browser signing/key storage; approval actions unavailable |
| AI Copilot | Sessions, chat/explanations/summaries/draft endpoints, provider state/model metadata, structured response rendering, backend history summary | Advisory only; no autonomous execution; drafts visibly `executable=false`, `approved=false`, `signed=false`, `broadcast=false`; provider unavailable/invalid output rendered truthfully |
| Audit & Trust | Copilot audit events, local hash-chain verification, store integrity, retention, security outcomes | Local verification only; external anchor `NOT_DEPLOYED` (M011 blocked); TrustGate/checkpoint/recovery not exposed |
| Settings | Backend connection/token test, network/environment, provider metadata/status, capability matrix, display preference | No provider API keys/wallet seeds/private/viewing/spending keys/RPC passwords/KMS material inputs; no admin operations |

## 6. API client and data handling

`assets/js/api.js`:

- Central configuration + validated loopback base; typed-by-JSDoc methods for every supported endpoint.
- `AbortController` timeout (default 15s; 10s for health/status).
- Structured `ApiError` (`code`, `message`, `status`, `kind`, `retryable`); JSON parse/network/timeout/auth errors normalized.
- POST requests are never automatically retried; UI only offers manual Retry buttons after errors.
- No console logging of responses/errors/tokens; no sensitive data in URL query strings except non-sensitive search/limit filters.
- Session IDs stay in memory for the tab; backend session history remains isolated per session ID. Optional local API bearer token is stored only in `sessionStorage`.
- Every page handles loading, empty, unavailable-capability, auth/connection error and retry states. No fake success or fallback synthetic data.

## 7. Read-only UI view contract (`/v1/ui/*`)

Every response is a capability envelope:

```json
{
  "ok": true,
  "ui_view_schema": "cipherus-ui-view-v1",
  "capability": "payments",
  "available": true,
  "reason": null,
  "generated_at": 1800000000,
  "read_only": true,
  "execution_authority": "none",
  "secrets_included": false,
  "data": {}
}
```

- Missing stores return `available: false` with a safe `*_not_configured` reason, never fabricated data.
- Stores configured but empty return `available: true` with empty lists; pages render meaningful empty states.
- View service reuses `FinancialContextEngine` minimized summaries and store verification; it never returns raw prompts, invoice source text, full fraud feature vectors, wallet seeds/keys, RPC passwords, KMS material or arbitrary SQL/files.
- `GET` only: `POST/PUT/DELETE /v1/ui/*` return 405 `method_not_allowed`; `/v1/copilot/*` execution/admin paths remain 403 `endpoint_not_available`.

## 8. Testing and evidence

- Python pytest: `tests/frontend/` covers static serving/CSP/path confinement/auth, all UI views with full and empty states, read-only enforcement, broadcast_unknown flags, API client behavior in browser, router, all major pages, Copilot draft/structured/security responses, error/empty/invalid-route states, responsive sidebar/mobile behavior, CSP runtime blocking, token storage boundaries, bundle secret/endpoint scans, and build manifest.
- Browser tests use a minimal stdlib Chrome DevTools Protocol client (`tests/frontend/cdp.py`) against installed headless Chrome; no Playwright/Selenium package is required.
- Evidence: `evidence/frontend-build-m013.json`, `frontend-tests-m013.json`, `frontend-api-integration-m013.json`, `frontend-security-m013.json`; screenshots in `evidence/screenshots/` (desktop pages + mobile overview).
- Screenshots use a temporary synthetic local backend state served by the real loopback API; they are synthetic/demo fixtures, not production data or live Zcash wallet data.

## 9. Backend gaps identified (not invented in the frontend)

1. No HTTP endpoints for payment creation, approval, signing, execution, broadcast or reconciliation actions.
2. No authorized read endpoint for wallet balance, network fee, live RPC status or transaction history beyond `PaymentStore`.
3. No secure HTTP invoice ingestion/upload endpoint.
4. No authorized audited policy modification workflow.
5. No approval/signature action API (and browser signing is prohibited).
6. No TrustGate/trust checkpoint/recovery/external anchor status endpoints wired into the loopback API; external anchor/alerting/supervisor/real rollback drill remain M011 BLOCKED.
7. No Node.js/npm toolchain for React/TypeScript/Vite/Tailwind/Lucide build; frontend is a documented static ES-module implementation.
8. No CORS layer; cross-origin deployment would require a separate security review and explicit allowlist (not added).

## 10. Running locally

```powershell
# mock-only safe config
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# or use existing API server command (static UI is served on the same loopback origin)
.\.venv\Scripts\python.exe -m cipherus copilot api --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# then open http://127.0.0.1:8787/
```

For a populated UI, configure existing read-only store paths (`policy_db`, `payments_db`, `invoice_db`, `fraud_db`) in the Copilot config; wallets/RPC credentials are never configured in the browser.

## M018 Institutional Crypto Finance UI Addendum (2026-12-19)

M018 keeps the static ES-module/API architecture and redesigns layout, hierarchy and navigation: topbar network/connection/Help/account-menu, sidebar groups Overview / Wallet (Portfolio, Assets, Activity) / Finance / Security / Intelligence / System plus collapsed Advanced tools; portfolio-oriented Overview built around a balance panel (separate wallet/RPC/backend/network signals, disabled unsupported Send/Receive) with a financial summary, activity table, genuine single-asset portfolio row, plain-language Treasury summary, compact attention center and Copilot callout; new read-only `portfolio.js`, `assets.js`, `activity.js` pages and shared `wallet_state.js` derivation (no fabricated balances/assets/market data); Payments detail Overview/Progress/Technical; Treasury policy bands + recipient restrictions/approval requirements; Approvals visible policy binding; Risk What was detected / Deterministic rules / AI assessment / Recommended action; Audit activity timeline; Operations connectivity/readiness matrix; Copilot welcome hero + composer + structured advisory cards. `styles.css` now uses M018 tokens (`--bg #0b0e11`, `--sidebar #101419`, `--surface #151b21`, `--surface-2 #1b232b`, `--border #28313a`, `--accent #10b981`, etc.) and local Inter/IBM Plex Mono fonts only. No backend endpoints, auth/RBAC/session behavior, CSP policy or read-only boundaries changed. Evidence lives in `evidence/m018-frontend-evidence.json`, 35 screenshots `evidence/screenshots/m018-*.png`, docs `docs/m018/`, generator `scripts/m018_generate_evidence.py`, tests `tests/frontend/test_m018_frontend.py`.

## M017 User-Centered UI/UX Addendum (2026-12-19)

M017 keeps the same static ES-module/API architecture and adds a usability layer on top of M016: task-based navigation (Home, Finance, Security, Intelligence, System + collapsed Advanced tools for Infrastructure/Trust & Checkpoints), plain-language status mappings in `ui.js`, progressive-disclosure `detailsPanel` blocks, Overview rewritten around wallet/pending/awaiting/system KPIs, recorded-data "Attention required" items and clean activity table, Payments/Treasury/Approvals/Invoices/Risk/Audit restructured with technical details collapsed, Operations as an advanced hub with system summary and links, and a conversational Copilot workspace with five natural suggested questions, structured advisory answer cards and honest deterministic notices when a suggested question has no matching recorded data. Typography is now locally bundled Inter + IBM Plex Mono (OFL, served same-origin under `font-src 'self'`; no external runtime requests). No backend endpoint, auth/RBAC/session behavior, CSP policy or read-only boundary changed. Validation evidence is in `evidence/m017-frontend-evidence.json`, 28 screenshots `evidence/screenshots/m017-*.png`, tests `tests/frontend/test_m017_frontend.py`, docs `docs/m017/` and `scripts/m017_generate_evidence.py`.

## M016 Frontend Redesign Addendum (2026-12-18)

M016 evolves the same zero-dependency static ES-module architecture into the M016 design system (`docs/m016/DESIGN_SYSTEM.md`): flat charcoal surfaces with restrained emerald accent, compact radii, grouped sidebar navigation, breadcrumb topbar, contextual page kickers, shared `metricCard`/`progressBar` primitives, lifecycle legends/timelines, Treasury utilization/decision pillars, Approvals progress/binding, and Copilot suggested questions/pending state/functional quick actions. Routes, API client contracts, auth/session handling, CSP/safe-DOM/no-fetch-outside-api.js rules and read-only boundaries are unchanged. UI revision is displayed as `M016 UI`/M016 in shell/settings while backend `frontend_version` stays `m013-ui-v1` for CLI compatibility. Validation evidence lives in `evidence/m016-frontend-evidence.json`, 22 screenshots `evidence/screenshots/m016-*.png`, and `docs/m016/IMPLEMENTATION_REPORT.md`; limitations are listed in `docs/m016/KNOWN_LIMITATIONS.md`.
