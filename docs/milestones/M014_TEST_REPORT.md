# CIPHERUS M014 — Test Report

Date: 2026-12-17
Milestone: M014 — Operational Integration
Status: **PARTIALLY_COMPLETE**

## 1. Test summary

| Suite | Command | Result |
| --- | --- | --- |
| M014 focused tests | `python -m pytest tests/copilot/test_m014_auth.py tests/copilot/test_m014_operations.py tests/frontend/test_m014_frontend.py -q` | **12 passed, 0 failed, 0 errors, 0 skipped in 23.436s** (`evidence/m014-tests.json`) |
| All Copilot tests | `python -m pytest tests/copilot -q` | 52 passed (44 existing M012/M012.1 + 8 M014 focused Copilot tests) |
| Frontend tests | `python -m pytest tests/frontend -q` | 20 passed (16 M013 + 4 M014) |
| Full regression | `python -m pytest` (TEMP/TMP on D:) | **1171 passed, 2 skipped in 451.55s (0:07:31)** |
| Compile | `python -m compileall -q cipherus tests scripts` | exit code 0 |
| Evidence generation | `python scripts/m014_generate_evidence.py` | exit 0 (build validation, auth/visibility probes, 5 screenshots, M014 focused tests) |
| Demos | `demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo`, `infrastructure-demo` | all seven exit 0 (`security-demo` 11/11 PASS, `infrastructure-demo` 14/14 PASS) |

Baseline before M014: 1159 passed, 2 skipped (M013 full run). M014 adds 12 tests: 8 Copilot tests (`test_m014_auth.py`: 4, `test_m014_operations.py`: 4; existing Copilot total becomes 52) and 4 headless-browser frontend tests (`test_m014_frontend.py`; existing frontend total becomes 20). Full suite includes both; exact output is recorded above and in `evidence/test-results.txt`.

## 2. M014 focused tests (12 passed)

### `tests/copilot/test_m014_auth.py` (4)
1. `test_auth_service_password_hashing_sessions_expiry_revocation_and_role_permissions` — PBKDF2 hashes/no plaintext metadata, duplicate/invalid inputs, session token hash storage, server-side role→permission authorization (viewer denied `copilot.use`; reserved workflow permissions not granted), session expiry/revocation, auth events without secrets.
2. `test_auth_rate_limiting_lockout_and_generic_failures` — 3 failed attempts → 429 + Retry-After, lockout per operator+source, lockout recovery, generic invalid credentials for unknown operator.
3. `test_http_auth_login_session_rbac_logout_rate_limit_content_type_and_size` — loopback auth server: 401 without session for UI/Copilot/session endpoints; 415 invalid content type; 400 malformed JSON/extra fields; 413 oversized login; 401 generic invalid credentials; 429 rate limit + Retry-After; operator login/session/RBAC (UI + Copilot allowed, forbidden execution endpoints 403/405); viewer read-only UI + Copilot 403 `forbidden_role`; forged `X-Role`/body `role` ignored; logout revokes; session expiry fails closed; no raw token/password leakage; `/ui-config.js` authMode.
4. `test_cli_auth_operator_bootstrap_uses_password_file_and_never_prints_secret` — operator creation via owner-only password file/env, metadata-only listing, no password CLI argument accepted, no secret printed.

### `tests/copilot/test_m014_operations.py` (4)
1. `test_default_operational_visibility_is_truthfully_unavailable_and_never_fabricates` — default wallet unavailable (`wallet_backend_not_configured`, balance null), local integrity verified, local checkpoint unavailable, external anchor `NOT_DEPLOYED`, independent verification `NOT_PERFORMED`, trust gate/recovery not configured, infrastructure components unavailable with provenance timestamps, capabilities explicit (`controlled_payment_workflow` false, production IdP false), operations derived from synthetic stores (confirmed lifecycle, read-only).
2. `test_injected_real_components_wallet_balance_trust_gate_kms_alerting_and_provider_separation` — fake read-only `ZcashBackend` double produces connected/balance/freshness; no RPC URL/password/key fields; real `SecurityRuntime` + fake anchor development provider + `TrustGate` + `AlertManager` + KMS declaration + supervisor status; local/fake provider never external trust; external anchor `NOT_DEPLOYED`; wallet failures leak only safe code; wrong network fails closed.
3. `test_operation_lifecycle_preserves_broadcast_unknown_reconciliation_without_auto_rebroadcast` — creates real `broadcast_unknown` via existing `PaymentOrchestrator`/`FaultyWallet` timeout path; derived lifecycle `BROADCAST_UNKNOWN`, `broadcast_unknown:true`, reconciliation required, manual review, eligibility blocked, `automatic_rebroadcast:false`, no second wallet send from visibility/detail calls, detail/filter behavior.
4. `test_operational_ui_endpoints_are_read_only_and_copilot_operational_context_is_advisory_and_confidential` — `/v1/ui/wallet|trust|infrastructure|health|capabilities|operations|operations/{id}` envelopes/read-only; non-GET 405; no financial execution/approval/signing/broadcast endpoints; `operations summary` chat returns verified facts including `operational_context` (classification CONFIDENTIAL), advisory interpretation, no draft/execution; cloud provider excluded by default/PUBLIC+INTERNAL allowlist; prompt injection rejected before provider; offline provider → `PROVIDER_UNAVAILABLE`, `ai_interpretation:null`, operational facts remain.

### `tests/frontend/test_m014_frontend.py` (4, headless Chrome via CDP)
1. `test_local_dev_login_invalid_credentials_session_rbac_ui_and_logout` — login UI shown, invalid credentials generic error/no token, operator login renders shell/Overview, sessionStorage-only token, operator name/role in sidebar, Settings session/RBAC/logout UI (no legacy token input), logout revokes/clears, returns to login.
2. `test_viewer_role_is_limited_in_frontend_and_api_session_status_visible` — viewer login, Settings shows role/permissions, Copilot page receives 403 error state (no fabricated workspace/session).
3. `test_new_operations_infrastructure_trust_pages_render_real_injected_visibility` — Operations page/derived drawer/read-only/reconciliation evidence; Infrastructure page shows injected wallet balance/backend/infrastructure components/capability matrix/warnings; Trust page local vs external separation, `NOT_DEPLOYED`, `M011` blocked; mobile 390px no horizontal overflow; no JS/CSP errors.
4. `test_new_pages_show_explicit_unavailable_states_without_fake_data` — empty store/default core: Operations unavailable (`payment_and_policy_stores_not_configured`), Infrastructure wallet unavailable/no fake balance, Trust `NOT_DEPLOYED`/not performed/M011 warning.

## 3. Frontend build/static validation

- `validate_ui_sources()` / `build_frontend()`: 20 static files, ~260 KB, **PASS**, 0 findings; checks include no inline HTML handlers/styles/scripts, no external URLs, no forbidden execution endpoints, no browser-signing/broadcast identifiers, no SQL/SQLite, no eval/innerHTML sinks, no hardcoded secrets, sessionStorage-only token (localStorage only sidebar preference), import graph closed.
- Manifest in `dist/m013-ui/manifest.json` (ignored build artifact), SHA-256 recorded in `evidence/m014-frontend-integration.json`.

## 4. Evidence probes

- `evidence/m014-auth-rbac.json`: local_dev_sessions mode, roles/permissions, probes: unauth overview 401; invalid credentials 401 `invalid_credentials`; viewer overview 200; viewer Copilot parse 403 `forbidden_role`; operator overview/wallet/parse-intent 200 with `executable=false`; logout 200 then old token 401; invalid content-type 415; oversized login body 413; no secrets.
- `evidence/m014-operational-visibility.json`: 7 GET endpoints 200/read-only; injected visibility wallet available connected/balance 125000000 zats (synthetic fake backend), trust local integrity VERIFIED, local checkpoint not external, external anchor NOT_DEPLOYED, independent verification not performed, infrastructure component availability, health `operational_but_degraded`, capabilities (`controlled_payment_workflow` false with reason, production IdP false), operations sample confirmed/read-only/no new state machine.
- `evidence/m014-frontend-integration.json`: build summary, new pages, 5 screenshots (`m014-login.png`, `m014-operations-desktop.png`, `m014-infrastructure-desktop.png`, `m014-trust-desktop.png`, `m014-infrastructure-mobile.png`), auth mode tested.
- `evidence/m014-tests.json`: focused M014 tests summary/cases.

All evidence uses temporary synthetic state and an injected read-only wallet test double; explicitly not live Zcash/RPC/external infrastructure/real LLM.

## 5. Regression and integrity notes

- Existing M001–M013 tests remain authoritative; M013 frontend tests still pass with the extended nav/pages and legacy auth mode.
- `TreasuryPolicy` v1 hash must remain `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`; historical evidence/reports unchanged except additive M014 documentation/evidence and appended `evidence/test-results.txt`.
- No test was deleted/weakened/skipped to obtain pass.
- Any failure in full regression is recorded explicitly in `evidence/test-results.txt`/this report and must be fixed or reported truthfully rather than hidden.
