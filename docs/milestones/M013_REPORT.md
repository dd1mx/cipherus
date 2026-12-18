# CIPHERUS Milestone 013 Report — Frontend & User Experience

Date: 2026-12-17
Milestone status: **PARTIALLY_COMPLETE**
Production-ready: **No**
Preferred stack (React/TypeScript/Vite/Tailwind/Lucide): **not available in environment (Node.js/npm absent); static ES-module SPA implemented instead**
Screenshots: `evidence/screenshots/m013-*.png` (10 images: 9 desktop pages + mobile overview)
Frontend tests: **16 passed** (`tests/frontend/`)
Full backend+frontend regression: `**1159 passed, 2 skipped in 333.80s (0:05:33)**`
Real inference: still **BLOCKED** (`BLOCKED_NO_REAL_PROVIDER_CONFIGURED`); UI shows actual mock/blocked provider state
M011 external tasks: remain **BLOCKED**; external anchor shown `NOT_DEPLOYED`; hardware KMS out of scope/`false`

## 1. Mandatory initial audit

Read-only audit completed before any M013 code change: `docs/milestones/M013_INITIAL_AUDIT.md`.

- Inspected repository structure, README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH, milestone reports M010–M012.1, complete `cipherus/copilot/` package, CLI/API, tests, docs and evidence.
- Existing backend API: loopback-only `CopilotHttpServer` with optional bearer auth, JSON error envelope, Copilot status/metadata/provider-health/tools/sessions/chat/parse-intent/explain/summary/history endpoints; forbidden execution/admin paths return 403.
- No existing frontend stack or `package.json`; Node/npm/npx/pnpm/yarn/bun absent from PATH and common install paths. Chrome 159 and Edge installed; no Playwright/Selenium/websocket packages.
- Available safe frontend data: existing Copilot endpoints + deterministic stores through `FinancialContextEngine` (payments, policies/decisions/reservations, invoices, fraud assessments/models, audit chain). No wallet balance/RPC/trust-state/write endpoints existed.
- Created minimal read-only `/v1/ui/*` views and served static UI same-origin from the loopback Python server, avoiding CORS relaxation.

## 2. Architecture summary

```text
Browser (dark-first static SPA, same-origin, loopback via CSP connect-src 'self')
  ├── typed API client (fetch, AbortController timeout, no POST auto-retry, no logs/secrets)
  ├── existing /v1/copilot/* API
  └── read-only GET /v1/ui/* (capability envelopes) -> UiViewService -> FinancialContextEngine/stores/audit
```

- Frontend source: `cipherus/copilot/ui/` (17 static files, ~211 KB): `index.html`, `assets/styles.css`, `assets/favicon.svg`, `assets/js/{app,api,router,icons,ui}.js`, `assets/js/pages/{overview,payments,invoices,risk,treasury,approvals,copilot,audit,settings}.js`.
- Backend additions: `cipherus/copilot/ui_views.py` (read-only view service), `cipherus/copilot/ui_build.py` (static validation + manifest copy), static/GET `/v1/ui/*` routing in `cipherus/copilot/api.py`, CLI `cipherus copilot ui`.
- Optional env config: `CIPHERUS_UI_API_BASE` (only loopback origins accepted; non-loopback ignored, default same-origin), `CIPHERUS_UI_ENV_LABEL`.
- Preferred React/TS/Vite/Tailwind/Lucide stack was not installed; a zero-dependency ES-module SPA with JSDoc types and a custom inline SVG icon set was chosen instead of adding unbuildable/untested tooling. This is documented as a gap/migration path.

## 3. Pages implemented

| Page | Capabilities | Unavailable/read-only behavior |
| --- | --- | --- |
| Overview | Network `zcash-testnet`, API health, payment count/recent, pending approvals, policy summary/decisions, risk/invoice counts, audit chain/events, Copilot provider state | Wallet balance/live RPC `Not available`; unavailable stores show `unavailable`; payment execution unavailable |
| Payments | History/table, exact ZEC/zats amount, network/asset, status, confirmations, policy/approval references, search/status filters, detail drawer | Fee `Not available`; no create/approve/sign/execute/broadcast; `broadcast_unknown` shows reconciliation-required warning and never auto-rebroadcasts |
| Invoices | List/search, detail, verification findings, duplicates, match, deterministic risk, linked intents, integrity | Upload unavailable (no secure ingestion endpoint); raw source text not exposed |
| Risk Intelligence | Assessment list/detail, deterministic vs AI model output, combined risk, contributions, model metadata, provenance, limitations | Scores explicitly not probabilities; AI Copilot interpretation is advisory only; no real-world fraud accuracy claim |
| Treasury & Policies | Active policy/version/hash, limits, approval tiers/roles, trusted recipient entries, decisions (`ALLOW`/`REQUIRE_APPROVAL`/`BLOCK`), reservations, integrity | Policy modification unavailable; no frontend policy editor |
| Approvals | Read-only required approvals/roles, recorded counts/roles, approval status, expiration, decision/intent references | No approve/sign endpoint; no browser signing/key storage; actions marked unavailable |
| AI Copilot | Sessions, history summary, chat/draft/parse/explain/summary actions, structured rendering (verified facts, deterministic decision, AI interpretation, recommendations, uncertainties, evidence, grounding/provider metadata) | Advisory only; draft visibly `executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `execution_authority=none`; provider state shows REAL INFERENCE BLOCKED + mock available; no execution controls |
| Audit & Trust | Audit events/table/filter/detail, local hash-chain Verified/Failed, retention, store integrity | Local verification only; external anchor `NOT_DEPLOYED` (M011 blocked); TrustGate/checkpoint/recovery not available |
| Settings | Backend connection/test, optional local bearer token, network/environment, provider metadata/status, capability matrix, display preference, app info | No provider API keys/wallet seeds/private/viewing/spending keys/RPC passwords/KMS material inputs; no admin operations |

Sidebar shell: Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust, Settings; desktop collapse and mobile off-canvas drawer; brand, network/environment pill, backend connection status, local-operator label (explicitly local development, no fake auth).

## 4. API integration and backend gaps

New read-only endpoints (GET only, loopback, optional same bearer auth, `read_only:true`, `execution_authority:none`, `secrets_included:false`):

- `/v1/ui/overview`
- `/v1/ui/payments`, `/v1/ui/payments/{intent_id}`
- `/v1/ui/invoices`, `/v1/ui/invoices/{record_id}`
- `/v1/ui/risk`, `/v1/ui/risk/{assessment_id}`
- `/v1/ui/treasury`, `/v1/ui/approvals`, `/v1/ui/audit`, `/v1/ui/settings`

Existing Copilot endpoints reused unchanged for status/metadata/health/sessions/chat/draft/explain/summary/history. Missing stores return `available:false` with safe `*_not_configured` reason; configured empty stores return empty lists. POST/PUT/DELETE on `/v1/ui/*` return 405; existing forbidden `/v1/copilot/*` execution/admin paths remain 403.

**Backend gaps (not invented; explicitly shown unavailable):**

1. No HTTP endpoints for payment creation, approval, signing, execution, broadcast or reconciliation actions.
2. No authorized wallet balance, fee estimation or live RPC status endpoint.
3. No secure HTTP invoice ingestion/upload endpoint.
4. No authorized/audited policy modification HTTP workflow.
5. No approval/signature action API (browser signing prohibited).
6. No TrustGate/checkpoint/recovery/external-anchor status endpoints wired into loopback API; external anchor remains NOT_DEPLOYED.
7. No CORS layer (same-origin serving used; cross-origin requires separate review).
8. No Node.js/npm toolchain for preferred React/TypeScript/Vite/Tailwind/Lucide stack.

Evidence integration probe: `evidence/frontend-api-integration-m013.json` — all 11 checked endpoints HTTP 200; payments/policy/risk/invoices/audit available on synthetic full-state fixture, wallet balance unavailable, real inference blocked, external anchor not deployed.

## 5. Demo/screenshot data distinction

Default application mode connects to the real local backend. No demo-mode data is mixed into the live dashboard. Screenshots were captured against a **temporary synthetic local backend** (tests' temporary SQLite stores served through the real loopback API) to demonstrate populated states; they are clearly synthetic fixtures, not live wallet/mainnet data. The Overview screenshot and tests keep `Not available` for wallet balance/RPC and identify mock provider/real inference blocked.

Screenshots (`evidence/screenshots/`):

- `m013-overview-desktop.png`
- `m013-payments-desktop.png`
- `m013-invoices-desktop.png`
- `m013-risk-desktop.png`
- `m013-treasury-desktop.png`
- `m013-approvals-desktop.png`
- `m013-copilot-desktop.png` (draft response rendered)
- `m013-audit-desktop.png`
- `m013-settings-desktop.png`
- `m013-overview-mobile.png` (390×844 viewport)

## 6. Build result

- `python -m cipherus.copilot.ui_build` / `scripts/m013_generate_evidence.py` build step: **PASS**.
- 17 static files, 210,632 bytes, 13 static checks, 0 findings.
- Output copied to `dist/m013-ui/` (gitignored) with `manifest.json`; manifest SHA-256 `6b6ece82850695f1893afe9f5efe95ef84208a54d0df66ac436a870d88d9dd49`.
- Build is a deterministic validation + copy/manifest step, **not** transpilation/bundling (no Node toolchain). JS syntax/DOM runtime is independently verified in headless Chrome.

Evidence: `evidence/frontend-build-m013.json`.

## 7. Frontend test results

`evidence/frontend-tests-m013.json`: command `python -m pytest tests/frontend -q`, exit code 0, **16 passed, 0 failed, 0 errors, 0 skipped in 20.056s**.

Test modules/coverage:

- `tests/frontend/test_frontend_api.py` (6): static serving/CSP/path confinement/env config; read-only views with full synthetic state and minimized/invariant assertions; empty-core unavailable states; GET-only/execution-endpoint preservation; bearer auth protecting API but not static shell; `broadcast_unknown`/fee behavior.
- `tests/frontend/test_frontend_ui.py` (6, headless Chrome via minimal CDP client): all 9 major pages render real backend data without JS/CSP errors; browser API client timeout/auth/POST-no-retry/error normalization + router parse/match; Copilot draft flags, no forbidden action buttons, treasury summary structured sections, prompt-injection rejection rendering; empty/unavailable states; auth error + invalid-route fallback; desktop sidebar collapse + mobile 390px drawer/navigation/no horizontal overflow.
- `tests/frontend/test_frontend_security.py` (3): static validation + build manifest hash verification; bundle scan for forbidden execution endpoints/browser-signing identifiers/eval/innerHTML/external URLs/hardcoded secret literals/token storage; browser CSP blocking dynamic inline script/handler, settings only optional local token input, sessionStorage-only token, clear token.
- `tests/frontend/test_frontend_cli.py` (1): `cipherus copilot ui --once` loopback bind, mock config, no execution endpoints/secrets.

## 8. Security verification

Evidence: `evidence/frontend-security-m013.json`; tests above.

- Static validation: 13 checks, 0 findings. No forbidden execution/payment/policy/key/recovery endpoints in bundle; no browser signing/broadcast identifiers; no SQL/SQLite access; no `eval`/`new Function`/`document.write`/`innerHTML`/`insertAdjacentHTML`; no hardcoded private key/API key/bearer literals; no external URLs/CDNs/fonts; JS import graph closed; index has no inline scripts/styles/handlers.
- Response headers: CSP `default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'` (plus validated explicit loopback API base if configured); `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, `Cache-Control: no-store`.
- Runtime headless Chrome check: dynamically inserted inline script and inline handler blocked by CSP (`inline_script_and_handler_blocked_by_csp=true`); path traversal returns 404; forbidden `/v1/copilot/execute` POST 403; `/v1/ui/payments` POST 405.
- Token handling: only optional local API bearer token password input in Settings; stored only in `sessionStorage`, never `localStorage`/DOM/bundle; no provider API key, wallet seed, private/viewing/spending key, RPC password or KMS material fields.
- Invariants: no browser-side signing, no direct wallet RPC, no private keys in browser, no API keys in frontend, no execution endpoints added, no policy editor, no demo data mixed with live. `broadcast_unknown` flagged with reconciliation-required warning and no auto-rebroadcast control. Copilot draft UI renders all four false flags and `execution_authority: none`; no approve/sign/broadcast/execute buttons.

## 9. Regression, demos, compile and integrity

```text
# Frontend tests
.\.venv\Scripts\python.exe -m pytest tests\frontend -q
16 passed in 20.056s (evidence/frontend-tests-m013.json)

# Existing backend + new frontend full regression (TEMP/TMP on D: for workspace headroom)
.\.venv\Scripts\python.exe -m pytest
1159 passed, 2 skipped in 333.80s (0:05:33), exit code 0
# 2 skips unchanged: POSIX-only file-permission test on Windows; credential-gated live-testnet read-only probe
# tests/frontend 16 passed (headless Chrome included); tests/copilot 44 passed (32 M012 + 12 M012.1)

# Compile
.\.venv\Scripts\python.exe -m compileall -q cipherus tests scripts
exit code 0
```

Demos and CLI smoke: `all seven demos exited 0: `demo` ok=true, `policy-demo` ok=true, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo` ok=true 11/11 PASS failed=0, `infrastructure-demo` ok=true 14/14 PASS failed=0; `cipherus copilot ui --config docs/examples/copilot-m013.example.json --port 0 --once --now 1800000000` exit 0; `pytest tests/copilot -q` 44 passed.`

Integrity/cleanup:

- Treasury Policy v1 hash unchanged: `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`.
- Historical M001–M012.1 evidence/reports preserved untouched; M013 evidence additive; M013 section appended to `evidence/test-results.txt` only.
- `.state` cleanup / artifacts: ``.state` contains only preserved `evidence/`, `intents.sqlite3`, `payments.sqlite3`; removed stray `copilot_audit.sqlite3`; no root sqlite/log artifacts, no `C:/cipherus`; OS temp pytest/Chrome-profile directories removed; `dist/m013-ui/manifest.json` retained as ignored build artifact.`
- Secret scan of M013 evidence/docs/screenshots: `clean ? M013 evidence/docs/assets contain no RPC passwords, test tokens or canary secrets; synthetic fixture tokens appear only in test source.`
- No mainnet, real transactions, paid resources, Node downloads/installs, wallet/RPC/KMS secret use, or backend financial rewrites.

## 10. Remaining blockers

1. Preferred React/TypeScript/Vite/Tailwind/Lucide toolchain unavailable (no Node.js/npm); current static ES-module SPA is functional/polished but is a documented architectural deviation.
2. Backend lacks authorized write/execution APIs (payment create/approve/sign/execute/broadcast, policy modification, invoice upload) and safe read APIs (wallet balance, live RPC, trust/TrustGate/recovery/external anchor status); UI correctly presents these as unavailable/read-only.
3. M011 external anchor/alerting/persistent supervisor/real external rollback drill remain BLOCKED.
4. No production auth/multi-tenant/OAuth/TLS reverse-proxy/CORS deployment; loopback local development interface only.
5. No real/local LLM inference (M012.1 blocker remains); Copilot workspace shows actual provider state.

## 11. Exact next steps

1. For the preferred stack: install/authorize Node.js + npm (not present here), initialize Vite+React+TS+Tailwind+Lucide in `frontend/` consuming the same `/v1/copilot/*` and `/v1/ui/*` contracts, then run component/e2e tests and regenerate evidence; current static UI remains a working fallback.
2. Add backend write/approval endpoints only through existing deterministic orchestrator/policy/KMS/approval workflows with strong auth, audit, CSRF/origin checks and explicit user confirmation; never implement signing/broadcast in browser JS.
3. Add read-only safe endpoints for wallet balance/live RPC (or keep unavailable if not authorized), trust checkpoint/TrustGate/recovery status and external anchor deployment status; wire trust state only when explicitly configured.
4. If deploying UI separately from API, add a reviewed CORS allowlist and HTTPS/reverse-proxy/auth design; keep CSP strict and no secrets in bundles.
5. Re-run frontend + full backend regression, update screenshots/evidence and milestone status truthfully.

## 12. Completion status

M013 is **PARTIALLY_COMPLETE**. Frontend builds/validates successfully, all major pages are implemented, existing API integrations work, unavailable backend capabilities are clearly represented, Copilot workspace works with actual available capabilities, financial security invariants remain intact, responsive layouts are verified, and frontend/backend tests pass. The milestone is not marked COMPLETE because the preferred Node-based frontend stack is unavailable and several intended backend integrations (payment execution/approval/signing, policy edit, invoice upload, wallet/RPC, trust/external anchor status) do not exist and are explicitly out of scope for a frontend-only milestone.
