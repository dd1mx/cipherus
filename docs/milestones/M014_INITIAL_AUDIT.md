# CIPHERUS Milestone 014 — Initial Audit (Operational Integration)

Date: 2026-12-17
Scope: read-only audit before any M014 code/evidence modification.
Baseline: M001–M013 implemented; M013 status `PARTIALLY_COMPLETE` (static SPA, no Node toolchain, read-only UI API); M012.1 real/local LLM inference BLOCKED; M011 external anchor/alerting/supervisor-install/real external rollback drill BLOCKED; hardware KMS out of scope/`false`.

## 1. Verification method

- Inspected full repository tree, README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH, milestone reports M011–M013, complete `cipherus/copilot/` implementation (including `api.py`, `core.py`, `ui_views.py`, `ui_build.py`, `context.py`, `auth`-less API), frontend `ui/` source and M013 screenshots, tests (`tests/copilot`, `tests/frontend`, `tests/infrastructure`, `tests/security`), scripts, docs/examples, and `.state`/evidence layout.
- Inspected existing deterministic services: `payment_intent.py`, `policies.py`, `policy.py`, `policy_store.py`, `payments.py`, `approvals.py`, `managed_approvals.py`, `key_management.py`, `key_store.py`, `identity.py`, `trust_anchor.py`, `trust_anchor_provider.py`, `local_anchor_provider.py`, `remote_anchor_provider.py`, `trust_checkpoint.py`, `trust_recovery.py`, `trust_config.py`, `security_runtime.py`, `checkpoint_scheduler.py`, `supervisor.py`, `scheduler_service.py`, `alerts.py`, `operational_config.py`, `deployment_profile.py`, `backup_restore.py`, `zcash_backend.py`, `zcash_zecd.py`, `zcash_testnet.py`.
- Runtime checks were availability-only; no credential values were read/printed. `.env` contains only names such as `ZECD_RPC_*`; its values were not read. Current shell has no Node.js/npm, no `zecd`/`zingo-cli`/`zcash-cli` on PATH; no loopback zecd RPC ports (18232/18233/8232/8233/18234) listening. `D:\zcash-toolchain\zecd` exists on disk but is not running/on PATH.
- M013 screenshots verified available in `evidence/screenshots/` (10 PNG files).

## 2. What is genuinely implemented (verified)

### Deterministic financial core (authoritative, unchanged since earlier milestones)
- **Payment Intent**: Ed25519 signing/verification, canonical fields, strict validation (`validate_signed_fields`), replay protection, supported network `zcash-testnet`, asset `ZEC`, integer zatoshis, max amount cap.
- **Treasury Policy Engine/Store**: pure deterministic `PolicyEngine.evaluate`, immutable versioned policies, policy hash chain, spending/budget reservations, decisions (`ALLOW`/`REQUIRE_APPROVAL`/`BLOCK`), append-only triggers, integrity journal. Policy v1 hash `07433633…cf687`.
- **Approvals/KMS**: v1/v2 signed approvals bound to intent/policy decision; managed-key approvals through `KeyManagementService`/`KeyStore`; identity/role assignments; local software encrypted KMS (`software_encrypted_local`, not HSM/hardware-backed); no private key export.
- **Payments**: `PaymentStore` states (`approved`, `broadcasting`, `broadcast`, `broadcast_unknown`, `confirmed`, `failed`, `expired`), `PaymentOrchestrator` approve/evaluate/execute/reconcile; TrustGate constructor/operation guards; ambiguous broadcast never auto-rebroadcast; reconciliation via wallet history.
- **Invoice Intelligence / Fraud Intelligence**: invoice ingestion/parse/verify/duplicates/match/risk; deterministic synthetic-trained fraud model, provenance/limitations; stores with integrity verification.
- **Trust anchor/checkpoint/recovery**: signed monotonic checkpoints, local development file provider, deterministic fake provider, HTTP remote provider client; TrustGate/recovery state manager; independent read-only verifier; deployment evidence/readiness validation (M011 external statuses remain false/BLOCKED).
- **Infrastructure/operations components**: hardened `SecurityRuntime` with fail-closed profile, scheduler (`CheckpointScheduler`) freshness/monitor/publish, alert manager (local incident store + webhook/loopback tested), process supervisor, backup/restore validation, operational config builders.
- **Copilot**: strict schemas, deterministic grounding, exact Decimal extraction, read-only context engine, 8-tool allowlist, append-only hash-chained audit, provider routing/classes, SECRET never sent, CONFIDENTIAL excluded from cloud by default, local runtime probe, 120-case synthetic eval, advisory-only explanations/drafts, no execution authority.

### M013 frontend/API
- Zero-dependency static ES-module console served same-origin by loopback `CopilotHttpServer`; 9 pages (Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust, Settings); custom SVG icons; strict CSP/security headers; typed API client (JSDoc) with timeout/no POST retry; headless Chrome tests; build manifest.
- Existing loopback API: `/v1/copilot/status|providers/health|metadata|tools|sessions*|parse-intent|explain/*|treasury-summary|history`; M013 read-only GET `/v1/ui/overview|payments|invoices|risk|treasury|approvals|audit|settings`.
- Auth currently only **optional static loopback bearer token** (`--api-token-file`) or loopback-no-token; **no operator identities, login/session lifecycle, role-based authorization, expiry/revocation, brute-force rate limiting**.

## 3. What works only through mocks, stubs, or synthetic fixtures

- Real cloud/local LLM inference: **BLOCKED/unconfigured**; Copilot uses deterministic mock provider and loopback HTTP stub tests only. Provider status truthfully reports `BLOCKED_NO_REAL_PROVIDER_CONFIGURED`/local runtime unavailable.
- Zcash testnet wallet/RPC: no zecd/zingo running in current environment; wallet balance/connectivity not currently obtainable from a live backend. `ZecdBackend`/`ZcashBackend` adapters exist and were tested earlier against fakes/loopback/testnet evidence, but no live wallet is attached to Copilot UI API.
- Trust runtime/scheduler/alerting/supervisor: real classes exist, but no hardened runtime/scheduler/supervisor/anchor provider is wired into the Copilot UI API or running in this environment; M011 external anchor/alerting/supervisor install/real external rollback drill remain BLOCKED. External anchor is `NOT_DEPLOYED`.
- M013 UI screenshots/tests used temporary synthetic SQLite backend state (no production/live wallet data).
- M013 frontend is static no-build ES modules; React/TS/Vite/Tailwind/Lucide are not installed.
- Existing KMS/provider/approval role identities are **signing approval identities**, not web operator accounts; no reuse as browser auth exists.

## 4. What is connected to actual backend services

- Copilot `core.context` attaches real `PaymentStore`, `PolicyStore`, `InvoiceStore`, `FraudStore`, `CopilotAuditStore`, and `FinancialContextEngine` read-only summaries when configured paths exist; default `.state` has only `intents.sqlite3`, `payments.sqlite3`, `evidence/` (policy/invoice/fraud stores absent unless configured).
- M013 `/v1/ui/*` views read those real stores and report missing stores as `available:false` (no fabricated data).
- `build_copilot_from_config` opens only existing context DB paths; providers are mock by default; no wallet/runtime/trust objects are wired.
- Existing `SecurityRuntime`, `CheckpointScheduler`, `AlertManager`, `ProcessSupervisor`, `ZecdBackend`, `kms_security_status` are callable Python services with tested adapters, but are **not yet exposed** through Copilot HTTP endpoints.

## 5. Existing security boundaries and invariants

- Copilot cannot approve/sign/execute/broadcast/modify policy/rotate/revoke keys/recover/bypass TrustGate/access files/shell/SQL; no model tool-calling; allowlisted tools only.
- `SECRET` never sent to any model provider; `CONFIDENTIAL` excluded from cloud by default; cloud routing requires explicit task+classification allowlists; real cloud comparison requires explicit confirmation.
- Model output untrusted: strict JSON/schema/grounding; drafts always `executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `execution_authority=none`.
- `broadcast_unknown` never auto-rebroadcast; deterministic services authoritative; provider outage does not affect deterministic decisions.
- Frontend: CSP no unsafe-inline/eval, no `innerHTML`, no external resources, optional local bearer token only in `sessionStorage`, no provider/wallet key inputs, no browser signing/RPC/SQL, execution/admin paths 403, UI views GET-only.
- M011 external readiness fail-closed; hardware KMS cannot be claimed (`hardware_backed_kms=false`); no mainnet/real transactions.

## 6. M014 integration gaps (verified)

1. **Operational visibility**: missing `/v1/ui/wallet`, `/v1/ui/infrastructure`, `/v1/ui/trust`, `/v1/ui/health`, `/v1/ui/capabilities`, `/v1/ui/operations`, `/v1/ui/operations/{id}`; overview only has partial placeholders (`wallet_balance` unavailable, external anchor NOT_DEPLOYED).
2. **Authentication/authorization**: no explicit auth architecture, operator identities/roles, login/session endpoints, expiry/revocation, server-side RBAC, brute-force/rate limiting; only optional shared static bearer token/loopback-none. Auth mode/session status not surfaced to UI; request content-type validation not enforced globally (JSON parse only).
3. **Controlled financial workflows**: no HTTP endpoints to create/validate intent, evaluate policy, request/collect approvals, execute/reconcile through orchestrator. Existing services require server-side signing keys/wallet/KMS/TrustGate; no wallet/issuer/KMS/payment orchestrator is wired into API config. UI intentionally read-only; no fake workflow actions exist.
4. **Unified operation lifecycle**: payment records exist, policy/approvals exist separately; no derived normalized lifecycle/reconciliation view/operation detail endpoint; no Copilot operational summary from wallet/trust/infrastructure health.
5. **Trust/infrastructure visibility**: `SecurityRuntime.health`, `CheckpointScheduler.monitor_health`, `AlertManager.status`, `ProcessSupervisor.status`, `kms_security_status`, anchor provider health/capabilities exist but are not exposed via read-only API/frontend; no clear field separation of local integrity/local checkpoint/independently verified external checkpoint/deployed external anchor.
6. **Frontend operational views**: no Wallet, Infrastructure, Trust/checkpoints, Operations lifecycle or auth/session UI; API client lacks new endpoints; no login/logout UI.
7. **Copilot operational context**: existing explanations cover payment/policy/invoice/fraud/treasury/audit history but not operational wallet/trust/infrastructure warnings; no operational summary command without altering tool allowlist.
8. **Tests/evidence**: missing M014 auth/RBAC/rate-limit/API security, operational visibility/lifecycle, trust separation, controlled workflow-unavailable/security, Copilot operational context and frontend auth/operations tests; missing M014 docs/evidence.

## 7. Potential regression and migration risks

- Existing M001–M013 tests rely on legacy loopback/no-auth and static bearer-token behavior; M014 auth must be **opt-in** (`auth` config section) so historical tests/API behavior are preserved while a complete local-dev auth adapter is added. Legacy mode remains clearly labeled non-production/local-development.
- Tool allowlist is fixed at 8 tools in M012 tests; operational summary should reuse existing allowed tools/explanations, not add new tools or weaken allowlist assertions.
- M013 frontend tests expect default pages/nav and CSP; new pages/nav items must not break existing routes/tests, and CSP/sessionStorage-only token policy must remain.
- `build_copilot_from_config` currently rejects unknown top-level keys; adding `auth`/`operations` must validate safely and not read secret values/log them.
- Real wallet/trust components can perform network/file operations; visibility service must be read-only, bounded, fail closed, and never leak RPC URLs/credentials/tokens; default absence must report unavailable, not fake healthy states.
- `broadcast_unknown` and trust fail-closed semantics must be preserved in derived lifecycle views; UI state cannot override backend state.

## 8. M014 implementation plan derived from audit

1. Add opt-in local-development auth adapter (`cipherus/copilot/auth.py`): operator store with PBKDF2 password hashes, hashed session tokens, TTL/expiry/revocation, login rate limiting/lockout, auth audit events, role→permission matrix (`viewer`, `operator`, `approver`, `admin`), login/logout/session endpoints, backend-side auth/RBAC middleware, content-type/size protections, CLI operator bootstrap (password only via file/env, never args). Document production IdP blocker/migration path.
2. Add read-only `OperationalVisibilityService` (`cipherus/copilot/operational_visibility.py`): wallet, infrastructure, trust, health, capabilities, operations list/detail; derive normalized lifecycle from authoritative payment/policy/approval records without a second state machine; inject optional real components (`ZcashBackend`, `SecurityRuntime`, anchor provider, scheduler, alert manager, supervisor status, KMS registry/config) with explicit availability/provenance/timestamps; default unavailable/BLOCKED honestly. Wire optional `operations` config and attach to core.
3. Expose `/v1/ui/wallet|infrastructure|trust|health|capabilities|operations|operations/{id}` GET-only with same capability envelopes, auth/RBAC, and add Copilot operational context/summary using existing task/tools (keep 8-tool allowlist; operational context CONFIDENTIAL, no SECRET).
4. Extend existing M013 frontend (no rewrite): login/session UI when `local_dev_sessions` auth enabled, session status/logout in Settings/sidebar; new Operations, Infrastructure, Trust pages; operational cards/links in Overview; API client methods; strict CSP/safe DOM/sessionStorage-only session token; no execution/approval buttons.
5. Add focused tests: auth/RBAC/rate limit/session expiry/API security, operational visibility with real deterministic components + unavailable defaults, lifecycle/broadcast_unknown/reconciliation, Copilot operational context/classification/injection/outage, frontend auth/new pages/responsive, build security scans.
6. Generate evidence and docs (`M014_INITIAL_AUDIT.md`, `M014_ARCHITECTURE.md`, `M014_SECURITY_REVIEW.md`, `M014_TEST_REPORT.md`, `M014_FINAL_REPORT.md`), screenshots, architecture/README/SECURITY/TECHNICAL_RESEARCH updates, append test results; run full regression; report `PARTIALLY_COMPLETE` with explicit blockers (no real IdP, no live wallet/RPC, no hardened external anchor/alerting/supervisor, no real LLM, no HTTP financial write workflow unless fully authorized/wired).
