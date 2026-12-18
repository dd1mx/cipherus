# CIPHERUS M014 — Operational Integration Architecture

Date: 2026-12-17
Milestone: M014 — Operational Integration
Status: **PARTIALLY_COMPLETE** (locally implemented/tested; production IdP, live wallet/RPC, hardened external anchor/alerting/supervisor and real LLM inference remain BLOCKED/unavailable)

## 1. Goals and non-negotiable invariants

M014 connects the existing deterministic financial backend, loopback API, Zcash/trust/infrastructure services, advisory Copilot and M013 frontend into one coherent operational system without rewriting financial subsystems.

Preserved invariants:

- Deterministic Payment Intent validation, Treasury Policy Engine, Approvals/KMS, PaymentOrchestrator, TrustGate, Invoice/Fraud intelligence and audit integrity remain authoritative.
- Copilot is strictly advisory: no approve/sign/execute/broadcast/policy/role/key/TrustGate/recovery/arbitrary-tool authority.
- `broadcast_unknown` is never automatically rebroadcast; lifecycle views are derived read-only and cannot override backend state machines.
- No seed/spending/viewing keys, wallet DBs, RPC credentials, KMS secrets or private key material reach the frontend or AI providers.
- `SECRET` never reaches any model provider; `CONFIDENTIAL` remains excluded from cloud by default.
- Unavailable components/measurements are explicit (`available:false` / `BLOCKED` / `NOT_DEPLOYED`); no fabricated balances, providers, confirmations or deployment status.
- No mainnet, paid infrastructure, external accounts or real payment execution in M014.

## 2. High-level component view

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ Browser: CIPHERUS Console (static ES-module SPA, same-origin, strict CSP)   │
│  Shell + pages: Overview, Operations, Infrastructure, Payments, Invoices,   │
│  Risk, Treasury, Approvals, Copilot, Trust & Checkpoints, Audit, Settings  │
│  Login/session UI when authMode=local_dev_sessions (sessionStorage token)   │
└───────────────────────────────┬─────────────────────────────────────────────┘
                                │ HTTPS/loopback same-origin fetch + Bearer session token (or legacy token/loopback)
┌───────────────────────────────▼─────────────────────────────────────────────┐
│ Loopback Python HTTP API (CopilotHttpServer, 127.0.0.1/localhost/::1 only)  │
│  Auth middleware: LocalDevAuthService sessions -> operator role -> RBAC     │
│  Legacy-compatible mode: static bearer token or loopback-none (opt-in auth) │
│  Content-type/size checks, read-only UI routes, forbidden execution paths   │
├─────────────────────────────────────────────────────────────────────────────┤
│ CopilotAPI / UiViewService / OperationalVisibilityService                   │
│  /v1/auth/login|logout|session                                              │
│  /v1/ui/* read-only capability envelopes (overview, payments, invoices,     │
│           risk, treasury, approvals, audit, settings, wallet, trust,        │
│           infrastructure, health, capabilities, operations[/id])            │
│  /v1/copilot/* existing advisory endpoints (+ operational summary context)  │
├─────────────────────────────────────────────────────────────────────────────┤
│ Existing deterministic services / stores (authoritative, unchanged)         │
│  PaymentStore, PolicyStore/Engine, InvoiceStore/Intelligence, FraudStore,   │
│  Approval/KMS services, TrustStateManager/TrustGate, SecurityRuntime,       │
│  CheckpointScheduler, AlertManager, ProcessSupervisor, ZcashBackend adapter  │
│  CopilotAuditStore (append-only local operational AI audit)                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 3. Authentication and authorization (opt-in local-development adapter)

Implemented in `cipherus/copilot/auth.py`, wired through `CopilotAPI(core)`/`CopilotHttpServer` when `auth` config is enabled. Legacy M001–M013 mode (no `auth` section) remains unchanged for backward compatibility and is clearly labeled non-production.

### 3.1 Mode and configuration

```json
"auth": {
  "enabled": true,
  "mode": "local_dev_sessions",
  "db_path": ".state/ui_auth.sqlite3",
  "session_ttl_seconds": 3600,
  "max_failed_attempts": 5,
  "attempt_window_seconds": 300,
  "lockout_seconds": 300,
  "pbkdf2_iterations": 200000
}
```

- `mode` must be `local_dev_sessions`; no fake OIDC/SAML implementation exists.
- `CIPHERUS_UI_CONFIG.authMode` is `local_dev_sessions` when enabled, otherwise `legacy_token_or_loopback`. Authentication mode is surfaced in `/ui-config.js`, `/v1/ui/overview`, `/v1/ui/settings`.

### 3.2 Identities, credentials, sessions

- Operators stored in SQLite `operators`: id, display name, role, PBKDF2-HMAC-SHA256 password hash + per-operator 16-byte random salt + iterations, active flag, timestamps. Plaintext passwords are never stored.
- CLI bootstrap: `cipherus copilot auth-create-operator --role viewer|operator|approver|admin --password-file <owner-only> | --password-env <ENV_NAME>`; password values are never accepted as CLI arguments and never printed. `auth-list-operators` returns metadata only.
- Login: `POST /v1/auth/login` `{operator_id, password}` → opaque 256-bit session token (returned once), expiry timestamp, operator identity/role/permissions. Only SHA-256 hash of token is stored in `auth_sessions`.
- Failed login uses generic `invalid_credentials`; persistent per-`operator_id|source` failed counter + lockout returns `429 rate_limited` with `Retry-After`. PBKDF2 is computed even for unknown operators to reduce timing differences.
- Session resolution fails closed for missing/unknown/expired/revoked tokens and inactive operators, all reported as `401 authentication_required`. `POST /v1/auth/logout` revokes the session; `GET /v1/auth/session` returns operator/role/permissions/expiry without echoing the token.
- Auth events are append-only (`operator_created`, `login_succeeded`, `login_failed`, `logout`) and contain no passwords or raw tokens.
- Browser stores the opaque session token only in `sessionStorage` for the tab; never in localStorage, bundle, URLs or DOM/logs.

### 3.3 Authorization (separate from authentication)

Server-side role → permission matrix (`ROLE_PERMISSIONS`), enforced in the HTTP handler before route dispatch:

| Role | Permissions |
| --- | --- |
| viewer | `system.read`, `operations.read`, `session.read`, `session.revoke` |
| operator | viewer + `copilot.use` |
| approver | operator (future workflow permissions reserved, not granted) |
| admin | operator (no hidden admin HTTP endpoints; future `auth.manage` reserved) |

- `/v1/copilot/status|providers/health|metadata|tools` → `system.read`.
- Any other `/v1/copilot/*` (sessions, chat, parse-intent, explain, summaries, history) → `copilot.use`.
- All `/v1/ui/*` read-only views → `operations.read`.
- `/v1/auth/session` → `session.read`; `/v1/auth/logout` → `session.revoke`.
- Reserved future permissions (`workflow.prepare`, `workflow.approve`, `workflow.execute`, `auth.manage`) are deliberately not granted to any HTTP route in M014. Viewer escalation attempts via forged `X-Role` headers/body fields are ignored because authorization reads only the server-side session/operator record.
- Requests are authenticated/authorized fail-closed before route handling; unauthorized responses never echo tokens/passwords.
- JSON requests with body require `Content-Type: application/json` (else `415 unsupported_media_type`); body max 65,536 bytes (`413 request_too_large`). Loopback-only bind unchanged.

### 3.4 Production identity blocker and migration path

Local-dev sessions are **not** production authentication. Production requires an external identity provider (OIDC/SAML/mTLS) with organization-controlled MFA, short-lived tokens, server-side token introspection/JWKS validation, role mapping to CIPHERUS permissions, key rotation and audit export. Existing KMS approval identities/roles are signing roles for approvals, not web login accounts, and are not reused as browser auth. Migration path: replace `LocalDevAuthService` token issuance/resolution with IdP-backed session validation while keeping `required_permission`/RBAC middleware and frontend login/session UX contract.

## 4. Operational visibility layer

Implemented in `cipherus/copilot/operational_visibility.py` and exposed via `UiViewService` + `CopilotAPI` `/v1/ui/*` GET endpoints. Every payload uses the capability envelope (`available`, `reason`, `provenance`, `generated_at`, `read_only:true`, `execution_authority:"none"`, `secrets_included:false`) and is built only from read-only deterministic services.

### 4.1 Endpoints

| Endpoint | Purpose | Default availability |
| --- | --- | --- |
| `GET /v1/ui/wallet` | Network, backend/RPC connectivity, capabilities, balance if genuine backend supports it, last sync/freshness, safe error | unavailable unless a ZcashBackend is explicitly configured/injected (`wallet_backend_not_configured`) |
| `GET /v1/ui/trust` | Local integrity verification, local/development checkpoint, external provider checkpoint, independent verification evidence, external anchor deployment, TrustGate, recovery, freshness, warnings | available; local integrity works; external anchor `NOT_DEPLOYED`; TrustGate/recovery unavailable without runtime |
| `GET /v1/ui/infrastructure` | Network config, Zcash backend, RPC health, external anchor provider, alerting, scheduler, supervisor, KMS security level, Copilot provider availability, component provenance | available; each optional component explicit unavailable unless injected/configured |
| `GET /v1/ui/health` | API health, operational readiness (`operational_but_degraded` unless all/external available), component summary, warnings | available |
| `GET /v1/ui/capabilities` | Existing M013 matrix + M014 dynamic wallet/auth/trust/workflow/production/capability flags | available |
| `GET /v1/ui/operations` | Derived normalized lifecycle list across PaymentStore/PolicyStore/approvals; filters `status`, `q`, `limit` | unavailable only if both payment and policy stores absent |
| `GET /v1/ui/operations/{operation_id}` | Derived lifecycle detail with stages, explanation, reconciliation evidence | found false if no records |

All endpoints are GET-only (`POST/PUT/DELETE` → 405). No endpoint can create/modify payment/policy/trust/KMS/wallet state.

### 4.2 Wallet visibility

- Optional config `operations.wallet.backend = "zecd_env"` constructs existing `ZecdBackend.from_env()`; failures are captured as a safe code, never exposing RPC URL/username/password.
- Tests inject a read-only backend double implementing `ZcashBackend` methods. Only `get_capabilities()`, `get_network_info()`, and (if `supports_balance`) `get_balance()` are called. No send/history/details calls exist in visibility.
- Balance is returned only when backend advertises `supports_balance` and call succeeds; otherwise `balance_available:false`/`null` with note. Wrong network/unsupported network fails closed.
- No RPC endpoint, username, password, wallet file, seed, viewing/spending key or KMS material is returned.

### 4.3 Trust visibility — explicit scope separation

`trust_scope_summary` exposes six independent booleans:

1. `local_integrity_verified` — local Copilot audit chain + configured store integrity.
2. `local_checkpoint_available` — local/development checkpoint metadata availability.
3. `local_checkpoint_is_external_trust` — always `false` for local checkpoints.
4. `independently_verified_external_checkpoint` — only true from explicit independent verifier evidence, never provider self-report.
5. `external_anchor_deployed` — only from hardened `SecurityRuntime.health()` with independent administration attestation; default `false` / `NOT_DEPLOYED`.
6. `production_trust_claim` — always `false` in local development.

`TrustGate` execution allowance (`is_allowed("payment.execute")` + freshness) is read-only, and recovery status is derived from `TrustStateManager` via runtime. Local/fake provider output never sets external deployment/verification fields. Conflicting deployment evidence fails closed to `NOT_DEPLOYED` with warning.

### 4.4 Infrastructure visibility

Components: wallet, Zcash backend, RPC, external anchor provider, alert manager (`AlertManager.status`), checkpoint scheduler (`SecurityRuntime.scheduler_status` or `CheckpointScheduler.monitor_health`), process supervisor (`ProcessSupervisor.status` or injected status JSON file), KMS (`deployment_profile.kms_security_status`; `hardware_backed:false`, `external_kms:false`), Copilot provider availability (`CopilotCore.provider_health`), network config (`zcash-testnet`, `mainnet_allowed:false`). Each includes availability/status/reason/provenance/checked-at. Missing components are never synthesized.

Optional `operations` config keys: `wallet`, `runtime_config`, `anchor_provider`, `kms`, `kms_key_db`, `supervisor_state_file`, `deployment_evidence_file` (validated allowlist). Tests inject real/fake components directly. Runtime construction errors become safe config errors/unavailable status.

## 5. Unified lifecycle view (derived, not a second state machine)

`OperationalVisibilityService._derive_operation` reads `PaymentStore`, `PolicyStore` decisions for intent, and `FinancialContextEngine.get_approval_status`; optional TrustGate execution allowance is read-only. It emits:

- raw authoritative fields (`payment_status`, `policy_decision`, `approval_status`, counts/roles, txid, confirmations, timestamps, last error/review note),
- lifecycle state (`CONFIRMED`, `BROADCAST_UNKNOWN`, `BROADCASTING_IN_FLIGHT`, `BLOCKED_BY_POLICY`, `AWAITING_APPROVALS`, `APPROVALS_SATISFIED`, `AWAITING_EXECUTION`, `BLOCKED_PENDING_PREREQUISITES`, `FAILED`, `EXPIRED`, `POLICY_ALLOWED_NO_PAYMENT_RECORD`, `UNKNOWN_OR_PENDING`),
- stages (intent recorded, policy evaluation, approval collection, execution eligibility, broadcast, confirmation, reconciliation),
- deterministic derived explanation and reconciliation evidence (`automatic_rebroadcast:false`),
- provenance/limitations (`derived_view_only:true`, `new_financial_state_machine:false`, `execution_authority:"none"`).

`broadcast_unknown`/`broadcasting` always yields `execution_eligibility: BLOCKED` reason `broadcast_unknown_reconciliation_required`, reconciliation `REQUIRED`, manual review warning and no retry/rebroadcast control. A render/read never invokes wallet send/reconcile.

## 6. Controlled financial workflow status (Phase 3)

Design constraints are satisfied by **not** exposing unsafe/partial write actions:

- No HTTP endpoints were added for creating/signing Payment Intents, requesting/collecting approvals, executing/broadcasting, manual reconciliation, policy edits, key lifecycle or recovery.
- `capabilities` explicitly reports `controlled_payment_workflow.available=false` with reason `no_authorized_http_write_workflow_wired_wallet_kms_issuer_unavailable`; existing forbidden `/v1/copilot/*` paths remain 403 and `/v1/ui/*` remains GET-only.
- Safe future path (when dependencies are authorized/configured): an authenticated operator (role `operator`) submits a non-secret payment request to a new backend workflow service; backend loads issuer signing key only from protected env/file, creates/validates intent via existing `create_payment_intent`/`validate_signed_fields`, evaluates existing PolicyEngine, persists decision/reservation, returns non-executable operation; approvers (`approver` role) create KMS-managed approvals via existing managed-approval workflow; execution endpoint calls only existing `PaymentOrchestrator.approve/execute/reconcile` behind TrustGate/hardened runtime and idempotency/current-state revalidation; ambiguous broadcast never auto-retries. Each step requires idempotency keys, optimistic/current-state checks, audit events, CSRF/origin policy and explicit user confirmation. This workflow is **BLOCKED** until wallet/RPC, issuer key, KMS passphrase/provider, TrustGate/hardened deployment and authorization are provided and reviewed.
- Frontend has no approval/signing/execution buttons or browser key handling; Copilot remains draft/explanation only.

## 7. Copilot operational integration

- `CopilotCore.operations_service` (attached by `build_copilot_from_config`) supplies `copilot_context(now)` to `TREASURY_SUMMARY` explanations (`treasury_summary`, `explain_payment`, new `operational_summary`) as `verified_facts.operational_context` (schema `cipherus-operational-copilot-context-v1`, classification `CONFIDENTIAL`).
- New chat commands: `operations summary`, `infrastructure summary`, `trust summary`, `explain operations|infrastructure|trust|wallet` dispatch to `operational_summary` using existing `TREASURY_SUMMARY` task and existing `read_transaction_history_summary` tool. The 8-tool allowlist is unchanged.
- Context contains read-only wallet/trust/infrastructure/operations summaries/warnings and limitations, no secrets; derived eligibility/warnings are deterministic application facts, AI interpretation remains separate and advisory.
- Because task classification is `CONFIDENTIAL`, cloud providers remain excluded by default/explicit PUBLIC+INTERNAL allowlists; no `SECRET` data is ever added. Provider outage returns `PROVIDER_UNAVAILABLE` with `ai_interpretation:null` while deterministic/verified operational facts remain.
- Prompt-injection/forbidden-authority requests still reject before provider.

## 8. Frontend integration (M013 extended, not rewritten)

- New same-origin pages/routes: `#/operations` (+ `/:operationId` drawer/deep link), `#/infrastructure`, `#/trust`; sidebar adds Operations, Infrastructure, Trust & Checkpoints. Existing 9 pages, CSP, safe DOM rendering, sessionStorage-only token policy preserved.
- Login screen when `authMode=local_dev_sessions`: operator ID/password → `/v1/auth/login`; token stored only in `sessionStorage`; shell shows operator name/role; Settings shows session/permissions/expiry + Logout; logout revokes backend session and returns to login; 401/expired session returns to login; viewer hitting Copilot receives truthful `forbidden_role` error instead of fabricated workspace.
- New API client methods: `getWallet`, `getTrust`, `getInfrastructure`, `getHealth`, `getCapabilities`, `getOperations`, `getOperation`, `login`, `logout`, `getAuthSession`.
- Infrastructure page shows real injected wallet/backend values when available and explicit unavailable states by default; Trust page shows separate local/external scope cards; Operations page shows derived lifecycle/reconciliation evidence and no action buttons.
- Legacy `authMode=legacy_token_or_loopback` behavior (M013 Settings token form, optional static bearer/loopback-none) remains for backward compatibility/tests.

## 9. Deployment/configuration notes

- Loopback only; no CORS relaxation; same-origin static UI + API.
- Recommended local run with auth:
  1. Create auth DB/operator: `.\.venv\Scripts\python.exe -m cipherus copilot auth-create-operator --config docs\examples\copilot-m014.example.json --operator-id operator1 --display-name "Local Operator" --role operator --password-env CIPHERUS_OPERATOR_PASSWORD`
  2. Set env password only for bootstrap command (never commit/log); then run:
     `.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m014.example.json --host 127.0.0.1 --port 8787`
  3. Open `http://127.0.0.1:8787/` and sign in.
- Optional `operations` config can reference `wallet` (`zecd_env`), `runtime_config`, `anchor_provider`, `kms`, `kms_key_db`, `supervisor_state_file`; absence yields explicit unavailable states.
- Production blockers: IdP/MFA/role provisioning, TLS reverse proxy/auth, live authorized zecd wallet/RPC, hardened SecurityRuntime with independent external anchor/alerting/supervisor, real KMS/HSM (not implemented), real/local LLM provider (BLOCKED), authorized HTTP financial workflow.
