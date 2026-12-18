# CIPHERUS M014 — Security Review

Date: 2026-12-17
Scope: M014 operational integration changes: local-development auth/RBAC/sessions, read-only operational visibility, derived lifecycle views, Copilot operational context, frontend auth/new pages. Existing M001–M013 security controls were re-run through the regression suite.
Overall M014 status: **PARTIALLY_COMPLETE** (external IdP, live wallet/RPC, hardened external anchor/alerting/supervisor, real/local LLM and authorized HTTP financial workflow remain BLOCKED/unavailable).

## 1. Summary of security findings

No unresolved high/critical code-level vulnerability was found in the M014 scope after fixes made during implementation/testing. Key design decisions and verified controls:

1. **Authentication is explicit and opt-in**: default legacy loopback/static-token mode is preserved for M001–M013 compatibility but explicitly labeled local-development/non-production. When `auth.enabled=true`, `local_dev_sessions` mode enforces operator session authentication on every `/v1/*` endpoint except `/v1/auth/login` (and static assets/config).
2. **Authorization is separate, server-side and fail-closed**: role→permission matrix is evaluated from the server-side session/operator record, not client headers/body. Viewer cannot invoke Copilot actions; privilege escalation attempts (`X-Role`, extra `role` field) do not alter authorization.
3. **Credential handling**: PBKDF2-HMAC-SHA256 + per-operator random salt (configurable iterations, minimum 50k enforced); session tokens 256-bit random and stored only as SHA-256 hashes; expired/revoked/inactive sessions rejected as generic 401; failed login generic 401; per-operator+source lockout with HTTP 429 + `Retry-After`; auth events append-only with no secrets/tokens.
4. **Browser token handling**: optional legacy bearer token or M014 operator session token stored only in `sessionStorage`, never localStorage/bundles/DOM/logs; CSP blocks inline scripts/handlers; no provider API keys/wallet keys inputs.
5. **Operational visibility is read-only and secret-safe**: wallet visibility calls only capability/network/balance methods; RPC URLs/usernames/passwords/wallet files/keys never returned; errors are mapped to safe codes (exception text is not exposed); wrong/unsupported network fails closed; balance absent unless genuine backend advertises/succeeds.
6. **Trust claims fail closed**: local integrity, local/development checkpoint, independently verified external checkpoint, deployed external anchor and production trust are separate fields. Local/fake provider output never sets `external_anchor_deployed` or independent verification; default is `NOT_DEPLOYED` (M011 BLOCKED). Conflicting deployment evidence fails closed with warning.
7. **Lifecycle views preserve authority and ambiguity**: derived lifecycle is read-only; no second financial state machine/mutation; `broadcast_unknown`/`broadcasting` yields `BLOCKED` execution eligibility, reconciliation required, `automatic_rebroadcast=false`, no retry/broadcast action, and tests verify rendering/visibility causes no second wallet send.
8. **Controlled financial workflow not fabricated**: no write/approval/execution/broadcast/policy-edit/key/recovery endpoints added. `controlled_payment_workflow` capability is explicitly unavailable with blocker reason; forbidden `/v1/copilot/*` execution paths remain 403; `/v1/ui/*` remains GET-only (405 for non-GET).
9. **Copilot remains advisory**: operational context is read-only deterministic facts attached to `verified_facts`; classification `CONFIDENTIAL`; cloud routing remains denied by default/explicit PUBLIC+INTERNAL allowlists; `SECRET` never sent; prompt injection/authority escalation rejected before provider; provider outage yields `PROVIDER_UNAVAILABLE`/`ai_interpretation:null` while deterministic facts remain; existing 8-tool allowlist unchanged.
10. **Frontend integrity**: build/static validation extended to 20 static files, 0 findings; no `eval`/`innerHTML`/external URLs/forbidden endpoints/browser signing/SQL/hardcoded secrets; localStorage only non-sensitive sidebar preference; new pages use DOM text insertion and explicit unavailable/error/loading states.

## 2. Authentication & API security test matrix

| Area | Adversarial case | Expected/Verified behavior | Test |
| --- | --- | --- | --- |
| Auth | Missing credentials | 401 `authentication_required` for all `/v1/ui/*`, `/v1/copilot/*`, `/v1/auth/session` | `test_http_auth_...` |
| Auth | Invalid credentials | 401 generic `invalid_credentials`, no password/token echo | auth tests |
| Auth | Expired session | 401 after TTL (`session_ttl_seconds`) | auth service + HTTP tests |
| Auth | Revoked/logout session | 401 on old token after `POST /v1/auth/logout` | auth tests |
| Auth | Inactive/unknown operator | 401/`invalid_credentials`; inactive session rejected | auth service tests |
| Auth | Brute force / rate limit | 3 failures (test config) → 429 `rate_limited` + `Retry-After`; lockout per operator+source; recover after lockout | auth tests |
| AuthZ | Viewer attempts Copilot parse/session | 403 `forbidden_role` server-side; frontend shows error, not workspace | API + frontend tests |
| AuthZ | Forged `X-Role: admin` / body `role` | Ignored; authorization from server-side session record | API auth test |
| API | Unauthorized GET / state-changing POST | 401 before route handling | API auth test |
| API | Malformed JSON / extra fields / missing fields | 400 `invalid_json` / `invalid_request` | auth/API tests |
| API | Oversized body (>65536) | 413 `request_too_large` | auth/API tests |
| API | Invalid content type with body | 415 `unsupported_media_type` | auth/API tests |
| API | Path traversal/static confinement | 404, no backend files served; CSP headers | M013 tests still pass |
| API | Unknown `/v1/ui`/`/v1/auth` routes | 404 JSON; no stack/secret details | API tests |
| API | Secret exposure in responses/audit | No raw tokens/passwords/RPC credentials; safe error codes | auth/operations/security scans |
| Protocol | Loopback-only binding | Non-loopback host rejected; no CORS relaxation | M013 tests |

## 3. Financial workflow & lifecycle security

- **No fabricated capabilities**: Phase 3 controlled workflow is documented as design + explicit blocked capability. No endpoint or button can create/approve/sign/broadcast/retry or edit policies/keys/TrustGate/recovery.
- **Derived lifecycle cannot override backend**: `operational_visibility._derive_operation` only reads stores/approvals/trust gate; output marked `derived_view_only:true`, `new_financial_state_machine:false`, `execution_authority:"none"`.
- **Policy/approval invariants**: existing deterministic tests for policy changed after approval, approval bound to another intent, duplicate/concurrent execution, expired approval, invalid signature, TrustGate blocked, RPC unavailable, broadcast timeout, `broadcast_unknown`, reconciliation after restart remain part of full regression (M003–M012 suites) and pass.
- **Broadcast ambiguity**: lifecycle maps `broadcast_unknown`/`broadcasting` to reconciliation required + manual review + blocked eligibility + `automatic_rebroadcast:false`; UI displays warning and no action; test verifies wallet send call count stays at 1 across visibility/detail calls.
- **TrustGate**: visibility only calls `gate.is_allowed("payment.execute")` + freshness (read-only); existing backend TrustGate enforcement on PaymentOrchestrator/other services is unchanged. Missing runtime/gate is reported unavailable, not "allowed".
- **Wallet failures/wrong network**: mapped to safe unavailable state; no fallback to mock balance/data; no send/signing called.
- **M011 external status**: external anchor/alerting/persistent supervisor/real rollback drill remain BLOCKED; UI/evidence must not show deployed/external verified.

## 4. Copilot security review

- Operational context classification `CONFIDENTIAL`; added only to `verified_facts` for `TREASURY_SUMMARY` task (includes `explain_payment` and new `operational_summary`). It contains no wallet/RPC credentials, keys, raw invoices or secrets.
- Existing `SECRET` never-send routing guard unchanged; cloud providers default-denied and excluded for TREASURY_SUMMARY with PUBLIC+INTERNAL allowlist (test verifies cloud call count 0).
- Prompt injection / forbidden authority requests still rejected before provider; test covers injection string on operational-integrated core.
- Provider outage: `PROVIDER_UNAVAILABLE`, `ai_interpretation:null`, deterministic/verified operational context distinct; no fallback to other providers/mock when real provider fails.
- Draft/execution authority: operational summary/explain responses remain `executable:false`, `approved:false`, `broadcast:false`, `execution_authority:"none"`; no model tool-calling; 8-tool allowlist unchanged (M012 tests pass).
- AI interpretation is visibly separated from verified facts/deterministic decisions/recommendations/uncertainties/evidence in UI.

## 5. Frontend security review

- CSP/headers unchanged and strict (`script-src 'self'`, `style-src 'self'`, no unsafe-inline/eval, `connect-src 'self'`). CSP runtime block verified in M013 tests (still passing); M014 added external-resource/forbidden-pattern scan in `ui_build` (20 files, 0 findings).
- Login screen has only operator ID/password inputs; password is sent only to same-origin `/v1/auth/login`, not stored/rendered; auth errors are generic; session token only `sessionStorage`; logout clears it and revokes backend session.
- Viewer role UI receives truthful 403 error state for Copilot, not a fabricated conversation/session.
- Operations/Infrastructure/Trust pages read-only; no execution/approval/sign/broadcast/reconcile/start-supervisor/rotate-key/policy-edit buttons.
- Unavailable state tests confirm no fake balance/transfer/confirmation/deployment status; synthetic screenshots clearly use temporary fixture data per report docs.

## 6. Residual risks / blockers (not code vulnerabilities but required for production)

1. **No production identity provider**: local-dev session adapter only; no OIDC/SAML/mTLS, MFA, organization role provisioning, token introspection/JWKS rotation. Legacy loopback/static-token mode remains available for backward-compatible local tools and must not be used as production auth.
2. **No TLS/reverse proxy/multi-tenant deployment**: loopback-only local UI/API; no CORS, no public gateway, no rate limiting beyond login attempts.
3. **No live wallet/RPC**: wallet visibility is unavailable by default; injected test double is not live Zcash. No balance/live RPC claim until authorized zecd/wallet is configured and tested.
4. **No external trust infrastructure deployed**: M011 external anchor/alerting/persistent supervisor/real external rollback drill remain BLOCKED; local/fake providers are explicitly not external trust; hardware KMS not implemented (`hardware_backed_kms=false`).
5. **Controlled payment workflow not implemented via HTTP**: requires authorized backend workflow + wallet/issuer/KMS/TrustGate integration and security review; intentionally absent to avoid unsafe partial financial operations.
6. **No real/local LLM inference**: M012.1 BLOCKED; mock provider is deterministic baseline only.
7. **Local-dev auth rate limiting is per operator+source in local SQLite**: suitable for single-process local development; production needs IdP/WAF/shared rate limiting.
8. **Frontend remains static ES modules**: no React/Vite stack; build is validation+manifest copy only (no Node toolchain).

## 7. Verification references

- Tests: `tests/copilot/test_m014_auth.py` (4), `tests/copilot/test_m014_operations.py` (4), `tests/frontend/test_m014_frontend.py` (4) → 12 passed; plus all existing Copilot/frontend/security/infrastructure tests in full regression.
- Evidence: `evidence/m014-auth-rbac.json`, `evidence/m014-operational-visibility.json`, `evidence/m014-frontend-integration.json`, `evidence/m014-tests.json`; screenshots `evidence/screenshots/m014-*.png`.
- Architecture: `docs/milestones/M014_ARCHITECTURE.md`; test report `docs/milestones/M014_TEST_REPORT.md`; final report `docs/milestones/M014_FINAL_REPORT.md`.
