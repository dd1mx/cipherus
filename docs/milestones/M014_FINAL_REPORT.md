# CIPHERUS M014 — Final Report (Operational Integration)

Date: 2026-12-17
Milestone status: **PARTIALLY_COMPLETE**
Production-ready: **No**
Local-development auth adapter: **implemented/tested (opt-in; not production IdP)**
Real identity provider (OIDC/SAML/mTLS): **NOT CONFIGURED / BLOCKED**
Live Zcash wallet/RPC visibility: **UNAVAILABLE by default (no authorized live wallet/RPC configured; test double only)**
Controlled HTTP financial workflow (create intent/approve/sign/execute/broadcast/reconcile/policy edit): **NOT IMPLEMENTED / UNAVAILABLE (not fabricated)**
External anchor/alerting/persistent supervisor/real external rollback drill: **BLOCKED (M011; external anchor NOT_DEPLOYED)**
Real/local LLM inference: **BLOCKED (M012.1; deterministic mock only)**
Hardware-backed KMS: **false / out of scope**

## 1. What was actually implemented

### 1.1 Phase 0 — repository audit
- `docs/milestones/M014_INITIAL_AUDIT.md`: verified current repository (not just prior reports), inspected M001–M013 docs/code, all M013 pages/screenshots, HTTP routes, stores/services, trust/runtime/alert/scheduler/supervisor/KMS/wallet adapters, tests/evidence and environment availability (no Node, no running zecd/zingo, no loopback wallet ports; `.env` names only, values not read).

### 1.2 Phase 1 — Operational visibility API
`cipherus/copilot/operational_visibility.py` + `UiViewService`/`CopilotAPI`/HTTP routes:

- `GET /v1/ui/wallet` — testnet network, backend/RPC connectivity, advertised capabilities, balance only if a genuine read-only backend supports/succeeds, last sync/freshness, safe error codes. No RPC URL/user/password/wallet/keys returned. Missing backend → `available:false` / `wallet_backend_not_configured` / balance null. Wrong network fails closed.
- `GET /v1/ui/trust` — local integrity verification (audit chain + configured store integrity), local/development checkpoint, external provider-reported checkpoint, independent external verification evidence, external anchor deployment, TrustGate execution allowance/freshness, recovery status, operational warnings. Local/fake provider is never presented as independent external trust; default external anchor `NOT_DEPLOYED`.
- `GET /v1/ui/infrastructure` — network config (`zcash-testnet`, `mainnet_allowed:false`), Zcash backend, RPC health, external anchor provider, alerting, scheduler, supervisor, KMS (`hardware_backed:false`, `external_kms:false`), Copilot provider availability, component availability/provenance/checked_at, config errors safely bounded.
- `GET /v1/ui/health` — API ok, `operational_readiness` (`operational_but_degraded` unless all/external available), component summary, local integrity, warnings, `production_ready:false`.
- `GET /v1/ui/capabilities` — M013 matrix plus dynamic M014 capability states (operational visibility, derived lifecycle, local-dev auth, production IdP false, controlled workflow false with reason, external anchor false, wallet dynamic, trust gate dynamic).
- `GET /v1/ui/operations` and `GET /v1/ui/operations/{operation_id}` — derived read-only lifecycle list/detail with filters.

Optional `operations` config builder (`build_operational_visibility`) and injection support for real components (`ZcashBackend`, `SecurityRuntime`, anchor provider, alert manager, scheduler, supervisor status, KMS config/registry, external verification/deployment evidence). Default configuration reports components unavailable honestly.

### 1.3 Phase 2 — Authentication and authorization (local-development adapter)
`cipherus/copilot/auth.py`, API integration, CLI, frontend:

- Explicit opt-in `auth` config section (`enabled`, `mode=local_dev_sessions`, `db_path`, TTL, attempt/lockout limits, PBKDF2 iterations). Legacy M001–M013 loopback/static-token behavior preserved and labeled local-development/non-production.
- Authentication: operator identities in SQLite; PBKDF2-HMAC-SHA256 + per-operator 16-byte random salt; opaque 256-bit session token returned once, stored only as SHA-256 hash; TTL/expiry, manual logout/revocation, inactive operator rejection fail closed as generic 401; generic invalid-credential errors; persistent failed-login counter/lockout per operator+source returns 429 + `Retry-After`; append-only auth events with no passwords/tokens.
- Authorization separate from authentication: server-side role→permission matrix (`viewer`, `operator`, `approver`, `admin`) enforced before route dispatch. Viewer gets `system.read`/`operations.read`/session only, no `copilot.use`; operator/approver/admin can use Copilot; reserved workflow/auth-admin permissions are not granted to any HTTP route. Forged headers/body role fields are ignored.
- Endpoints: `POST /v1/auth/login`, `GET /v1/auth/session`, `POST /v1/auth/logout`. All API endpoints (including `/v1/ui/*` and `/v1/copilot/*`) require valid session in local_dev mode; static UI/config remain same-origin public.
- Request hardening: `Content-Type: application/json` required for JSON requests with body (415 otherwise); existing 65,536-byte body limit (413), JSON/object/extra-field validation, loopback-only bind, no CORS relaxation, no token logging.
- CLI: `copilot auth-create-operator` (password only via `--password-file` or `--password-env`; never CLI value; never printed), `copilot auth-list-operators` (metadata only). `copilot ui`/`copilot api` use auth service from config automatically.
- Frontend: login screen, sessionStorage-only token, sidebar operator identity/role, Settings session/permissions/expiry/logout, session loss returns to login, viewer Copilot access shows truthful 403 error state.
- **Production auth BLOCKED:** no OIDC/SAML/mTLS/MFA identity provider; adapter clearly labeled local-development; migration path documented in `M014_ARCHITECTURE.md`/`M014_SECURITY_REVIEW.md`.

### 1.4 Phase 3 — Controlled financial workflows
- No HTTP write workflow was fabricated. Existing backend capabilities require issuer signing key, wallet/RPC, KMS, TrustGate/hardened runtime and authorized orchestration not wired into the web API.
- `/v1/ui/*` remains GET-only; existing forbidden `/v1/copilot/*` execution/admin paths remain 403; capability matrix explicitly reports `controlled_payment_workflow.available=false` reason `no_authorized_http_write_workflow_wired_wallet_kms_issuer_unavailable`.
- Safe target architecture (backend-owned issuer/policy/approval/orchestrator/TrustGate workflow with idempotency, RBAC, revalidation, no browser signing, no auto-rebroadcast) is documented in `M014_ARCHITECTURE.md` §6. It is **BLOCKED** pending authorized wallet/KMS/issuer/TrustGate dependencies and security review.

### 1.5 Phase 4 — Operation lifecycle and reconciliation
- Derived read-only lifecycle from authoritative PaymentStore, PolicyStore decisions, `FinancialContextEngine.get_approval_status` and optional read-only TrustGate execution check.
- No second financial state machine: output explicitly marked `derived_view_only:true`, `new_financial_state_machine:false`, `execution_authority:"none"`; backend states/timestamps/txid/errors preserved.
- Stages: intent recorded, policy evaluation, approval collection, execution eligibility, broadcast, confirmation, reconciliation; deterministic derived explanations for blocked/pending/failed/uncertain operations.
- `broadcast_unknown`/`broadcasting`: lifecycle `BROADCAST_UNKNOWN`/`BROADCASTING_IN_FLIGHT`, execution eligibility `BLOCKED` reason `broadcast_unknown_reconciliation_required`, manual review/reconciliation required, `automatic_rebroadcast:false`, warning in API/UI, no retry/broadcast buttons; tests verify rendering/visibility caused no second wallet send.

### 1.6 Phase 5 — Copilot operational integration
- `CopilotCore.operations_service` attaches `copilot_context(now)` to `TREASURY_SUMMARY` grounded facts (`treasury_summary`, `explain_payment`, new `operational_summary`); chat commands `operations summary`, `infrastructure summary`, `trust summary`, `explain operations|infrastructure|trust|wallet`.
- Reuses existing `TREASURY_SUMMARY` task and existing 8-tool allowlist (no new tools, no model tool-calling).
- Operational context is classified `CONFIDENTIAL`; cloud provider remains excluded by default/explicit PUBLIC+INTERNAL allowlists; `SECRET` never sent; read-only deterministic facts separated from AI interpretation/recommendations/uncertainties/evidence; provider outage leaves facts intact with `ai_interpretation:null`; prompt injection/forbidden authority still rejected before provider.

### 1.7 Phase 6 — Frontend integration
Extended M013 static SPA without replacing architecture:

- New `/operations` (+ `/operations/:operationId` detail drawer), `/infrastructure`, `/trust` pages and sidebar nav items.
- Login screen for `local_dev_sessions`, session info/logout in Settings/sidebar, viewer Copilot error handling.
- API client methods for auth + wallet/trust/infrastructure/health/capabilities/operations.
- Strict CSP, safe DOM rendering, no eval/innerHTML, no external resources, sessionStorage-only token preserved; legacy authMode retains M013 token UI.
- Infrastructure/Trust/Operations pages display real injected/configured values when present and explicit unavailable/NOT_DEPLOYED/no-fake states otherwise; responsive mobile layout verified.

## 2. Files created / modified

**Created**
- `cipherus/copilot/auth.py`
- `cipherus/copilot/operational_visibility.py`
- `tests/copilot/test_m014_auth.py`
- `tests/copilot/test_m014_operations.py`
- `tests/frontend/test_m014_frontend.py`
- `scripts/m014_generate_evidence.py`
- `docs/examples/copilot-m014.example.json`
- `cipherus/copilot/ui/assets/js/pages/operations.js`, `infrastructure.js`, `trust.js`
- `docs/milestones/M014_INITIAL_AUDIT.md`, `M014_ARCHITECTURE.md`, `M014_SECURITY_REVIEW.md`, `M014_TEST_REPORT.md`, `M014_FINAL_REPORT.md`
- `evidence/m014-auth-rbac.json`, `m014-operational-visibility.json`, `m014-frontend-integration.json`, `m014-tests.json`
- `evidence/screenshots/m014-login.png`, `m014-operations-desktop.png`, `m014-infrastructure-desktop.png`, `m014-trust-desktop.png`, `m014-infrastructure-mobile.png`

**Modified incrementally**
- `cipherus/copilot/api.py` (auth middleware, auth/visibility routes, content-type enforcement, auth mode in config)
- `cipherus/copilot/core.py` (`auth`/`operations` config, operational context in treasury/payment explanations, `operational_summary`, chat commands)
- `cipherus/copilot/ui_views.py` (operational service wiring/wrappers, deterministic clock)
- `cipherus/copilot/cli.py` (auth-create/list commands, UI help text)
- `cipherus/copilot/ui/assets/js/app.js`, `api.js`, `pages/settings.js`, `pages/copilot.js`, `assets/styles.css` (auth flow, new pages/nav, API client, styling)
- `ui_build` rebuilt `dist/m013-ui/manifest.json`; README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH additively updated; `evidence/test-results.txt` appended M014 section.

**Preserved unchanged**: deterministic payment/policy/approval/KMS/trust/invoice/fraud services; `docs/milestones/M012_REPORT.md`, M012.1/M013 reports/evidence (additive M014 docs only); M011 external evidence.

## 3. What was tested vs verified vs simulated/blocked

| Category | Status |
| --- | --- |
| Auth service/API/RBAC/session expiry/revocation/rate limit/content-type/size/CLI | **Implemented and tested** (synthetic temp SQLite) |
| Operational visibility with default components | **Implemented and tested** (explicit unavailable/NOT_DEPLOYED, local integrity verified on synthetic stores) |
| Operational visibility with injected components | **Implemented and tested** with real `SecurityRuntime`/`TrustGate`/`AlertManager` + fake anchor provider + read-only fake `ZcashBackend` double + supervisor status; not live wallet/RPC |
| Lifecycle + `broadcast_unknown`/reconciliation | **Implemented and tested** with real deterministic PaymentOrchestrator/FaultyWallet timeout path in temp stores; no real payment/transaction |
| Copilot operational context/advisory/classification/outage/injection | **Implemented and tested** with deterministic mock provider + fake cloud routing test; no real LLM inference |
| Frontend login/operations/infrastructure/trust/responsive/CSP | **Implemented and tested** in headless Chrome against synthetic temporary backend + injected visibility double |
| Real identity provider / production auth | **BLOCKED** — no OIDC/SAML/mTLS/MFA configured |
| Live Zcash wallet/RPC balance/connectivity | **UNAVAILABLE/BLOCKED** in current environment (no zecd/zingo running or loopback ports; wallet visibility unavailable unless configured/injected) |
| Hardened external anchor / external alerting / persistent supervisor / real external rollback drill | **BLOCKED** (M011; external anchor shown NOT_DEPLOYED) |
| Hardware-backed KMS/HSM | **Not implemented / false** |
| Real/local LLM inference | **BLOCKED** (M012.1) |
| Authorized HTTP financial workflow | **NOT IMPLEMENTED / UNAVAILABLE** (no fake execution/approval endpoints or buttons) |

## 4. Security findings summary

See `docs/milestones/M014_SECURITY_REVIEW.md`. No unresolved high/critical code-level vulnerability found in M014 scope after implementation/testing. Key verified behaviors: no auth bypass via role headers/body; viewer Copilot denied server-side; locked/expired/revoked sessions rejected; token/password never leaked in responses/events/browser storage except sessionStorage opaque token; wallet errors/RPC secrets not returned; wrong network fails closed; local/fake provider never claims external trust; `broadcast_unknown` cannot trigger auto-rebroadcast through visibility/UI; no financial write/execution endpoints added; operational context classified CONFIDENTIAL and excluded from cloud by default; prompt injection/forbidden authority rejected; CSP/no inline/eval/innerHTML/external resources; no secrets in frontend bundle/evidence.

## 5. Regression, build, evidence

- Full regression: **1171 passed, 2 skipped in 451.55s (0:07:31)** — baseline before M014 was 1159 passed, 2 skipped; M014 adds 12 tests. 2 skips unchanged: POSIX-only file-permission test on Windows and credential-gated live-testnet read-only probe (TEMP/TMP on D: due C: disk headroom; exact command/output in `M014_TEST_REPORT.md` and `evidence/test-results.txt`).
- M014 focused tests: **12 passed, 0 failed, 0 errors, 0 skipped in 23.436s** (`evidence/m014-tests.json`): `test_m014_auth.py` 4, `test_m014_operations.py` 4, `test_m014_frontend.py` 4.
- Frontend build/validation: **PASS** — 20 static files, 260,081 bytes, validation findings `[]`, manifest SHA-256 `2e3fdda3d1171cd377bff4bf4fb90f7a37f3582be8a01979c952934143aa1971` (`dist/m013-ui/manifest.json`, ignored build artifact; validation + copy/manifest only, no Node transpilation claimed).
- Compile: exit code 0 (`python -m compileall -q cipherus tests scripts`).
- Demos: all seven exit 0 — `demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo` 11/11 PASS, `infrastructure-demo` 14/14 PASS; `tests/copilot` 52 passed in separate targeted run; full suite above passes all 1171.
- Evidence probes: auth/RBAC probe all verification true; operational visibility endpoints 7/7 read-only/ok; frontend evidence 5 M014 screenshots (login, operations, infrastructure desktop/mobile, trust).
- Integrity: Treasury Policy v1 hash unchanged at `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687` (recomputed from `TreasuryPolicy()`); historical M001–M013 reports/evidence preserved untouched during M014 (M013 files remain at their earlier timestamps; any timestamp display is in local time and historical content was not overwritten); M014 evidence/docs are additive; only the M014 section was appended to `evidence/test-results.txt`; `.state` contains only `evidence/`, `intents.sqlite3`, `payments.sqlite3`; no `C:/cipherus` or root stray sqlite/log/tmp files; M014 docs/evidence/frontend assets secret scan clean (broad private-key/RPC-password/API-key pattern scan 0 hits; explicit test-token/canary scan 0 hits); `fetch(` only in `api.js`; `localStorage` only for sidebar preference; no mainnet, live wallet/RPC, real transaction, paid infrastructure, Node/model downloads or KMS secret use.

## 6. Exact commands to run and reproduce

```powershell
# 1. Create a local-development operator (password only via env/file; never CLI argument)
$env:CIPHERUS_OPERATOR_PASSWORD = '<choose a local password >=12 chars>'
.\.venv\Scripts\python.exe -m cipherus copilot auth-create-operator --config docs\examples\copilot-m014.example.json --operator-id operator1 --display-name "Local Operator" --role operator --password-env CIPHERUS_OPERATOR_PASSWORD
Remove-Item Env:CIPHERUS_OPERATOR_PASSWORD

# 2. Run the console/API on loopback (sign in at http://127.0.0.1:8787/)
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m014.example.json --host 127.0.0.1 --port 8787

# 3. Focused M014 tests
.\.venv\Scripts\python.exe -m pytest tests\copilot\test_m014_auth.py tests\copilot\test_m014_operations.py tests\frontend\test_m014_frontend.py -q

# 4. Full regression (recommended TEMP/TMP on D: if C: free space is low)
.\.venv\Scripts\python.exe -m pytest

# 5. Reproduce M014 evidence and screenshots
.\.venv\Scripts\python.exe scripts\m014_generate_evidence.py
```

Legacy local tools/tests can still run without `auth` config (loopback/static-token mode) for M001–M013 backward compatibility; that mode is not production authentication.

## 7. Remaining blockers and exact next steps

1. **Production identity provider:** integrate OIDC/SAML/mTLS with MFA, server-side token introspection/JWKS, role mapping to CIPHERUS permissions, session revocation/rotation and audit export; keep RBAC middleware and frontend login contract. Replace/disable legacy loopback/static-token mode for production.
2. **Wallet/RPC:** connect an authorized local testnet zecd/zingo backend (loopback only), provide `operations.wallet.backend="zecd_env"` and configure RPC credentials only via protected env/file; verify real balance/network/capability visibility; no mainnet.
3. **External trust infrastructure (M011):** deploy independently administered external anchor/alerting/persistent supervisor only with explicit authorization/credentials, run real external rollback drill, and verify runtime/health/visibility shows actual evidence-backed statuses (never self-report).
4. **Controlled financial workflow:** implement authorized backend HTTP workflow for intent creation/policy evaluation/approval collection/execute/reconcile using existing KMS/TrustGate/key/wallet services with idempotency, revalidation, operator/approver RBAC and security review; never browser signing/broadcast; keep `broadcast_unknown` no-auto-rebroadcast.
5. **Real/local LLM:** configure an authorized provider/local runtime and run M012.1 real evaluation; UI already reports actual provider state.
6. **Production deployment:** TLS reverse proxy, external auth, CORS/origin policy (if separated), operational monitoring, backup/restore and incident procedures; keep CSP strict.

## 8. Final milestone status

**M014 — PARTIALLY_COMPLETE.** Core operational integration work implemented and tested: local-development auth/RBAC/session boundary, read-only operational visibility (wallet/trust/infrastructure/health/capabilities/operations), derived lifecycle/reconciliation view, Copilot operational context/summary, frontend login and new operational pages, tests/evidence/docs. It is **not COMPLETE** because production identity provider, live wallet/RPC, hardened external trust/alerting/supervisor infrastructure, hardware-backed KMS, real/local LLM inference and an authorized HTTP financial write workflow remain BLOCKED/unavailable. No production-readiness claim is made.
