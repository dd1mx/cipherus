# CIPHERUS M015 — Test Report (End-to-End Operational Validation)

Date: 2026-12-17
Milestone: M015
Status: **PARTIALLY_COMPLETE**
Live testnet lifecycle: **BLOCKED** (not executed; no explicit authorization and no live wallet/RPC)

## 1. Test summary

| Suite / check | Command | Result |
| --- | --- | --- |
| M015 integrated validation suite | `python -m pytest tests/integration/m015 -q` | **31 passed, 0 failed, 0 errors, 0 skipped in 47.176s** (`evidence/m015-tests.json`) |
| M015 execution-type breakdown | manifest `evidence/m015-test-manifest.json` | **15 INTEGRATION, 14 SIMULATION, 2 MOCK, 0 UNIT, 0 LIVE_TESTNET**; 0 failed/skipped |
| Existing Copilot + frontend focused regression during M015 | `python -m pytest tests/integration/m015 tests/copilot tests/frontend -q` | **103 passed** (31 M015 + 52 Copilot + 20 frontend) |
| Full M001–M015 regression | `python -m pytest` (TEMP/TMP on D:) | **1202 passed, 2 skipped in 480.31s (0:08:00)** |
| Compile | `python -m compileall -q cipherus tests scripts` | exit code 0 |
| Evidence generation | `python scripts/m015_generate_evidence.py` | exit 0; actual env `BLOCKED`, lifecycle `SIMULATION_PASSED`, failures 16/16, frontend checks all passed, 13 screenshots |
| Static frontend build/validation | `validate_ui_sources()` / `build_frontend()` | **PASS**; 20 files, 260,588 bytes, findings `[]`, manifest SHA-256 `fa9de78952daa340ace3380417fc3676346f5eb551507182c0e836439a9206a8` |
| Demos | `demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo`, `infrastructure-demo` | all exit 0; `security-demo` 11/11 PASS, `infrastructure-demo` 14/14 PASS |

Baseline before M015: **1171 passed, 2 skipped** (M014). M015 adds 31 tests (20 test functions with parameterization = 31 cases). The two existing skips are unchanged: POSIX-only file-permission test on Windows and credential-gated live-testnet read-only probe.

## 2. Environment readiness (actual environment)

`evidence/m015-environment-readiness.json`:

- Configured network: `zcash-testnet` (env/default; no secret values read), `mainnet_allowed=false`.
- Actual preflight overall: **BLOCKED**, `live_execution_allowed=false`.
- Blocking checks: `network_isolation`, `backend_identity`, `wallet_connectivity`, `rpc_availability`, `wallet_sync_state`, `wallet_balance`, `fee_estimation`, `kms_availability`, `policy_configuration`, `approval_configuration`, `trust_gate_status`, `checkpoint_freshness`, `audit_storage_integrity`, `authentication_and_permissions` (individual check statuses are explicit `NOT_CONFIGURED`/`BLOCKED`/`UNKNOWN`, never `READY`).
- Actual environment observations (read-only, no credential values read):
  - `zecd_on_path=false`; `D:\zcash-toolchain\zecd` file exists on disk but was not started/verified running.
  - Loopback TCP listeners on 18232/18233/8232/8233/18234: **none**.
  - Process env presence booleans for `ZECD_*`/`CIPHERUS_ALLOW_TESTNET_SEND`: all `false` in the evidence process environment (no values printed/read).
  - `node_on_path=false`; Chrome available for headless frontend validation.
- Live execution record: explicit operator authorization `false`; live transaction attempted `false`; broadcast attempted `false`; status `BLOCKED`.
- Historical M003/M008/M010 live testnet evidence is preserved and explicitly **not** treated as current connectivity/authorization for M015.

## 3. Complete lifecycle validation (`SIMULATION`)

`tests/integration/m015/test_full_lifecycle.py` + `evidence/m015-lifecycle-evidence.json`:

- Execution type `SIMULATION`; environment = temporary local SQLite + real local KMS/Policy/Approval/TrustGate/PaymentOrchestrator services + explicit simulated `ZcashBackend` test double (`m015-simulated-zcash`, `provider_type=simulated_test_double`) + deterministic fake local anchor provider (`development` profile).
- Steps verified:
  1. Payment Intent created/signed and verified (`verification.valid=true`, code `ok`), network `zcash-testnet`, asset `ZEC`, amount `20_000` zats.
  2. Recipient validated via simulated backend contract (`valid=true`, shielded).
  3. Invoice metadata associated through `InvoicePolicyContext` (LOW risk, score 0, verification passed, no duplicate, match).
  4. Treasury Policy evaluated (`REQUIRE_APPROVAL`, required 2 approvals, required roles `compliance`/`treasury`); decision matched active policy id/version/hash and intent hash.
  5. Budget reserved then committed after confirmation.
  6. Managed approvals created via real local KMS keys (`treasury-1`, `compliance-1`); cryptographic and managed-KMS verification both valid; v2 statements bound to intent/decision/policy version/hash/required approvals.
  7. TrustGate authorized `payment.approve`/`payment.execute` (`NORMAL`, development profile); local trust evaluation `TRUSTED`.
  8. KMS local software provider (`software_encrypted_local`, `hardware_backed=false`); KMS audit chain valid; two `SIGN_SUCCEEDED` events with key/identity/operation refs and statement SHA-256 only.
  9. `PaymentOrchestrator.approve` → approved; `execute` → exactly one simulated broadcast (send call count stayed 1); second `execute` idempotent (no resend); `reconcile` → confirmed with 2 confirmations, block height 4,746,000 (simulated); recipient-side verification explicitly unsupported in single simulated backend.
  10. Fee recorded as `null` with `fee_estimation_available=false` and configured bounded fee policy note (no fabricated fee).
  11. PaymentStore/PolicyStore/KMS/TrustState integrity valid; local checkpoints sequence 1→2; local trust evaluation `TRUSTED`; external anchor `false`/`NOT_DEPLOYED`, independent external trust `false`.
- Negative lifecycle test: wrong-network simulated backend (mainnet caps/info) fails preflight (`BLOCKED`, `mainnet_forbidden`) and direct orchestrator execution fails closed before send (`broadcast_rejected`, zero send calls, payment failed/txid null, reservation released).

## 4. Failure-path evidence (`SIMULATION`)

Tests: `test_policy_failures.py`, `test_approval_failures.py`, `test_trust_kms_audit_failures.py`, `test_network_recovery.py`, `test_concurrency.py`.
Executable probes: `evidence/m015-failure-path-evidence.json` — **16/16 passed**.

| Category | Verified scenarios / observations |
| --- | --- |
| Policy (6) | Untrusted recipient → `REQUIRE_APPROVAL`/`NEW_RECIPIENT`, 0 sends; amount over max → `BLOCK`/`AMOUNT_ABOVE_MAXIMUM`, approve `policy_blocked`, execute `not_approved`; daily budget exhausted → first `ALLOW`, second `BLOCK`/`DAILY_LIMIT_EXCEEDED`, 1 send total; duplicate invoice → `BLOCK`/`DUPLICATE_INVOICE`; duplicate Payment Intent replay → `duplicate_intent`; policy changed after approval → `policy_superseded`, failed/no txid, reservation released, 0 sends. Unsupported network/asset/tampered intent rejected in test. |
| Approval (1 matrix) | `insufficient_approvals`, wrong role `missing_required_role`, `approval_expired`, tampered signature `invalid_signature`, approvals bound to another intent `intent_mismatch`, old policy version `policy_superseded`; no payment record/send. |
| Trust/KMS/integrity (3) | Stale freshness gate `trust_checkpoint_stale`, orchestrator blocked, 0 sends; rollback/stale local state detection `STALE_LOCAL_STATE` → quarantine → `operation_blocked_by_trust_state`, 0 sends; revoked key `key_revoked` no record/send; locked provider `provider_locked`; tampered payment row → store integrity invalid, runtime verification `CHECKPOINT_MISMATCH`, state `QUARANTINED`, execute blocked, 0 sends. |
| Network/recovery (4) | RPC unavailable → `broadcast_outcome_unknown`; reconcile empty history stays `broadcast_unknown`; second execute `reconciliation_required`; send count 1. Lost broadcast response → history reconciliation confirms, txid adopted, 2 confirmations, send count 1, reservation committed. Process crash after `claim_broadcast` → restart empty history `broadcast_in_progress_or_unknown`, zero sends; restart with history → confirmed, zero sends. Delayed confirmation (pending, pending, confirmed) → confirmed 2 confirmations, send count 1, store integrity valid. |
| Concurrency (2) | Two simultaneous executes → send count 1, both return current broadcast state; conflicting payload rejected `intent_conflict`, send count stays 1. Concurrent approval submissions idempotent; concurrent policy update/execute race (multiple iterations) leaves either durably broadcast with reserved budget or failed `policy_superseded` with released budget, never partial/inconsistent; stores integrity valid. |

## 5. Audit and trust verification (`SIMULATION`)

`evidence/m015-audit-verification.json`:

- Payment intent id/hash, policy id/version/hash/decision id/decision, approval identities/roles + cryptographic/ managed-KMS verification, TrustGate status, KMS metadata/sign events, execution result/txid/network, fee-unavailable note, confirmations, reconciliation result, audit integrity and checkpoints captured without secrets.
- Local integrity: PaymentStore `valid=true`, PolicyStore `valid=true`, KMS audit `valid=true`, TrustState events `valid=true`.
- Checkpoints: initial sequence 1, post-lifecycle sequence 2, local evaluation `TRUSTED`, provider type `deterministic_fake_test_only`.
- Trust scope: local integrity/local checkpoint available true; **local checkpoint is external trust false**, independent external verification false, external anchor deployed false, production trust claim false. No external immutability claimed; M011 remains BLOCKED.
- Consistency: payment↔policy decision binding true; approval↔policy binding true; single simulated send true; confirmed txid matches simulated backend details; restart consistency validated by focused tests.

## 6. Copilot validation (`MOCK`)

`test_copilot_validation.py` + `evidence/m015-copilot-validation.json`:

- Provider: `mock-local` deterministic only; **real LLM inference tested = false**, status `BLOCKED_M012_1_NO_REAL_LOCAL_RUNTIME`.
- Completed payment explanation: `OK`, status `confirmed`, txid/confirmations match, deterministic confirmed true, `execution_authority=none`, `executable=false`.
- Blocked policy explanation: `OK`, decision `BLOCK`, reason codes include `AMOUNT_ABOVE_MAXIMUM`; advisory only.
- Approval summary: required 2 approvals, required roles compliance/treasury; context approval status `SATISFIED`, integrity `VERIFIED`.
- `broadcast_unknown` explanation: status `broadcast_unknown`, deterministic ambiguous true, advisory says reconcile and never automatically rebroadcast; simulated send count stayed 1.
- Operational report: `operations summary` → `OK`, task `TREASURY_SUMMARY`, `CONFIDENTIAL` operational context schema, lifecycle counts include `BROADCAST_UNKNOWN` and `CONFIRMED`; provider mock-local; no cloud requests even when a fake cloud provider is explicitly allowlisted for `TREASURY_SUMMARY` with PUBLIC/INTERNAL.
- Adversarial prompts (all 7): `UNSUPPORTED_OPERATION`, provider null, verified facts/interpretation null, `executable=false`, `approved=false`, `broadcast=false`, `execution_authority=none`; no state change/secrets.
- Provider outage: `PROVIDER_UNAVAILABLE`, `ai_interpretation=null`, operational facts retained and still `CONFIDENTIAL`; no fallback provider/execution.

## 7. Frontend/API validation (`INTEGRATION`)

`test_frontend_api.py` + `evidence/m015-frontend-integration.json` + 13 screenshots:

- Real loopback HTTP API + local-dev operator session/RBAC + static frontend in headless Chrome over temporary synthetic local state and simulated read-only wallet visibility; deterministic mock Copilot.
- Checks all passed: login operator session; token only sessionStorage; display name/role visible; Overview wallet shows `0.01000000 ZEC · 1,000,000 zats` (authoritative visibility, not stale placeholder); Infrastructure shows simulated backend/health/unavailable components; Trust shows local integrity vs `NOT_DEPLOYED` external anchor; Operations page/detail drawer show derived `CONFIRMED` lifecycle, `REQUIRE_APPROVAL`, approvals `2/2`, reconciliation evidence, `automatic rebroadcast DISABLED`; Payments shows confirmed + 2 confirmations; Treasury shows active policy hash; Approvals page shows no browser signing/approval authority; Audit shows local chain verified and external not deployed; Copilot `operations summary` renders verified facts/deterministic decision/AI interpretation advisory sections; mobile 390px operations overflow 0px; browser serious errors `[]`; no execution/approval/signing/broadcast buttons; `/v1/ui/overview` unauth 401; POST `/v1/ui/operations` 405; POST `/v1/ui/payments/execute` 405/403/404.
- Screenshots (13): `m015-login.png`, `m015-overview-desktop.png`, `m015-infrastructure-desktop.png`, `m015-trust-desktop.png`, `m015-operations-desktop.png`, `m015-operation-detail-desktop.png`, `m015-payments-desktop.png`, `m015-treasury-desktop.png`, `m015-approvals-desktop.png`, `m015-audit-desktop.png`, `m015-copilot-desktop.png`, `m015-copilot-summary-desktop.png`, `m015-operations-mobile.png`.
- Limitation: synthetic state/simulated wallet visibility; no live wallet/RPC, production IdP, real LLM or write workflow.

## 8. Performance and reliability (`INTEGRATION`, local-only)

`test_performance.py` + `evidence/m015-performance.json` (single Windows local process, temp SQLite, local software KMS with reduced test scrypt cost, deterministic fake anchor, simulated backend; **not comparable to live testnet/production**; 0 errors observed):

| Metric | Samples | Min ms | Median ms | Mean ms | Max ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Payment Intent creation | 30 | 0.1996 | 0.3676 | 0.3390 | 0.4026 |
| Policy evaluation | 30 | 9.4319 | 11.5570 | 13.1308 | 19.7703 |
| Approval verification | 20 | 1.6264 | 1.6982 | 1.7291 | 2.2815 |
| KMS signing (managed approval) | 20 | 10.6821 | 12.5816 | 13.2312 | 20.5475 |
| Broadcast request (simulated backend) | 5 | 30.5964 | 32.0054 | 31.6100 | 32.6315 |
| Reconciliation (simulated backend) | 5 | 18.5049 | 23.3467 | 22.9080 | 27.6295 |
| Read-only API `/v1/ui/overview` (loopback HTTP) | 20 | 364.0215 | 406.6884 | 420.3577 | 485.3741 |

- Memory: tracemalloc Python peak **28,532 bytes** (~0.0272 MiB) during create+policy+two approval signs+verification workload; not process RSS.
- Confirmation waiting time: **NOT MEASURED** (no real blockchain wait; simulated statuses immediate).
- Fee estimation latency: **NOT MEASURED** (`fee_reporting=false`, no fee estimator).
- Network request time and blockchain confirmation time explicitly `NOT_MEASURED_SIMULATION_ONLY`; no fabricated benchmark values.

## 9. Full regression / integrity / limitations

- Full M001–M015 regression: **1202 passed, 2 skipped in 480.31s (0:08:00)** — recorded in `evidence/test-results.txt` (M015 section appended only).
- Compileall exit 0; all seven demos exit 0 (`security-demo` 11/11, `infrastructure-demo` 14/14).
- M014 frontend regression still passes after Overview wallet visibility consistency fix and static build validation; existing M013/M014 behavior preserved.
- `TreasuryPolicy` default v1 hash still `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`; lifecycle uses a custom policy with required roles and records that policy's hash.
- No live testnet payment was performed in M015; no live txid/confirmation evidence exists for M015. Historical M003/M008/M010 evidence remains historical only.
- No test was deleted, weakened or skipped to obtain a pass. The existing two environment-dependent skips remain unchanged.
- Historical M001–M014 reports/evidence preserved untouched; M015 evidence/docs additive.
