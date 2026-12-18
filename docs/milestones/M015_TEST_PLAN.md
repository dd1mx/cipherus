# CIPHERUS M015 — Test Plan (End-to-End Operational Validation)

Date: 2026-12-17
Milestone: M015
Status: **PARTIALLY_COMPLETE** (deterministic/integrated simulation + local API/frontend validation passed; live testnet lifecycle BLOCKED without explicit authorization and running wallet/RPC)

## 1. Execution-type rules

Every M015 test/evidence record is classified as exactly one execution type:

| Type | Meaning in M015 |
| --- | --- |
| `UNIT` | Isolated pure logic test (none added in M015 suite; existing unit tests remain in full regression). |
| `INTEGRATION` | Real local services/APIs composed together (preflight, local frontend/API/auth, performance with local services). External dependencies may be simulated and are labelled in the manifest. |
| `SIMULATION` | Real local deterministic financial/trust/KMS services with an explicitly simulated `ZcashBackend` / deterministic fake local anchor / scripted failures. |
| `MOCK` | Deterministic mock Copilot provider/parser only; no real LLM inference. |
| `LIVE_TESTNET` | Real Zcash testnet wallet/RPC/broadcast. **Not executed in M015**; no test entry has this category. Live execution status is `BLOCKED` in the environment readiness report. |

No report mixes these categories: live testnet results are never inferred from simulation; mock Copilot results are never reported as real AI validation.

## 2. Safety gate for any live testnet operation

Live transaction execution is permitted only when ALL conditions hold:

1. Explicit operator authorization for the test operation is present (not granted for M015).
2. `EnvironmentPreflight` reports `overall_status=READY` and `live_execution_allowed=true` from real configured components.
3. `testnet_configuration`, `network_isolation` (configured/backend/wallet all positively `zcash-testnet`), wallet connectivity, sync, positive balance, fee estimation or bounded fee policy, KMS, policy, approvals, TrustGate, checkpoint freshness, audit integrity and authenticated authorized operator are all `READY`.
4. Recipient is a controlled testnet address, amount is bounded/approved, backend identity/RPC loopback verified, `CIPHERUS_ALLOW_TESTNET_SEND` explicit opt-in present.

If any condition fails, live execution must stop and be reported `BLOCKED`; no testnet/mainnet fallback or silent mock downgrade is allowed. For M015 the actual environment probe reports `BLOCKED`, no live transaction was attempted.

## 3. Phase-by-phase plan

### Phase 0 — Audit
- Inspect M001–M014 architecture/code/tests/evidence, M014 blockers, Zcash adapters, orchestrator, policy, approvals, KMS, TrustGate, checkpoints, audit journal, visibility/auth/Copilot/frontend, environment availability.
- Output: `docs/milestones/M015_INITIAL_AUDIT.md`. Do not assume operational status from unit tests alone.

### Phase 1 — Environment readiness / network isolation
- Implement read-only `EnvironmentPreflight` with classifications `READY/DEGRADED/BLOCKED/NOT_CONFIGURED/UNKNOWN`; `UNKNOWN` never `READY`.
- Strict positive testnet verification across configured/backend/wallet; reject mainnet/unknown/mismatch with no fallback.
- Tests: `test_preflight.py`:
  - actual-like missing environment is BLOCKED;
  - unknown config is UNKNOWN/BLOCKED;
  - parameterized network isolation (mainnet/mismatch/None/regtest);
  - simulated READY stack + role/fee/sync/zero-balance/mainnet/secret-leak fail-closed cases;
  - invalid audit, stale checkpoint (7200s > 3600s), denied/quarantined TrustGate.

### Phase 2 — Complete lifecycle validation
- Use existing services only: `create_payment_intent`/verification, recipient validation, invoice context, `PolicyEngine`, managed KMS approvals, cryptographic/policy-binding verification, `TrustGate`, idempotency, `PaymentOrchestrator.execute`, simulated backend broadcast, txid capture, reconciliation, confirmations, audit/checkpoint evidence.
- Tests: `test_full_lifecycle.py`:
  - complete policy-controlled lifecycle (SIMULATION) with all 20 target lifecycle evidence fields and no secret material;
  - wrong-network backend fails preflight and direct service execution fails before send (`broadcast_rejected`, no send, reservation released).

### Phase 3 — Negative / failure-path validation
- Policy: not trusted/allowlisted (approval requirement), over max, daily budget exhausted, duplicate invoice, duplicate intent, unsupported network/asset/tampered intent, policy changed after approval.
- Approval: missing/insufficient, wrong role, expired, invalid signature, bound to another intent, bound to old policy version.
- Trust/KMS/integrity: stale freshness, checkpoint rollback/stale local state, quarantine, KMS unavailable/locked, revoked key, local payment tampering + runtime mismatch.
- Network/recovery: RPC unavailable, lost broadcast response, restart during `broadcasting`/reconciliation, delayed confirmation; all verify no duplicate broadcast and `broadcast_unknown` safety.
- Concurrency: duplicate simultaneous execution/conflicting payload, concurrent approval submissions, policy change race.
- Tests: `test_policy_failures.py`, `test_approval_failures.py`, `test_trust_kms_audit_failures.py`, `test_network_recovery.py`, `test_concurrency.py`.
- Reproducible probes: `evidence/m015-failure-path-evidence.json` (16 scenarios).

### Phase 4 — Audit and trust verification
- Verify intent id/hash, policy id/version/hash/decision, approval identities/roles/signature verification, KMS metadata, TrustGate result, execution/txid/network/fee/confirmations, reconciliation, audit chain and checkpoint metadata; no secrets.
- Distinguish local integrity/local checkpoint from independent external verification/external anchor deployment (external remains `NOT_DEPLOYED`).
- Tests in `test_full_lifecycle.py`; evidence: `m015-lifecycle-evidence.json`, `m015-audit-verification.json`.

### Phase 5 — Copilot validation
- Explain completed/blocked operations, approvals/policy, `broadcast_unknown`, operational summary; adversarial prompts; provider outage; CONFIDENTIAL/cloud exclusion; advisory-only flags.
- Test: `test_copilot_validation.py` (`MOCK`); evidence: `m015-copilot-validation.json`; real LLM inference explicitly not claimed (`M012.1 BLOCKED`).

### Phase 6 — Frontend end-to-end validation
- Real loopback API + local-dev auth/RBAC + headless Chrome over existing M014 frontend (no redesign).
- Validate login/session/role, wallet/infrastructure/trust, operations/detail drawer, payments, policy, approvals, audit, Copilot operations summary; API 401/405/405; token sessionStorage-only; mobile no overflow; screenshots.
- Test: `test_frontend_api.py` (`INTEGRATION`); evidence: `m015-frontend-integration.json` + 13 screenshots.

### Phase 7 — Automated integration suite / manifest
- Run `pytest tests/integration/m015 -q` and build `evidence/m015-test-manifest.json` with per-test category/environment/timestamp/result/evidence reference/limitations.
- Run full M001–M015 regression; no silent skips/failures.

### Phase 8 — Performance and reliability
- Measure local processing latency: intent creation, policy evaluation, approval verification, KMS signing, simulated broadcast request, simulated reconciliation, read-only loopback API response.
- Measure Python allocation peak via tracemalloc; explicitly not process RSS.
- Do not measure/fabricate network or blockchain confirmation timing; label `NOT_MEASURED_SIMULATION_ONLY`.
- Test: `test_performance.py` (`INTEGRATION`); evidence: `m015-performance.json`.

### Phase 9 — Final security review
- Review mainnet isolation, testnet-only controls, auth/RBAC, cryptographic approval/policy binding, idempotency, KMS/TrustGate boundaries, secret redaction, AI classification/injection, audit integrity, frontend/API security, recovery/reconciliation.
- Output: `docs/milestones/M015_SECURITY_REVIEW.md` with severity/component/reproduction/impact/remediation/verification.

### Phase 10 — Documentation/final evidence
- Required M015 docs, docs/examples, evidence JSON/manifest/report/screenshots; additive README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH updates; append only M015 section to `evidence/test-results.txt`; preserve historical reports/evidence.

## 4. Acceptance mapping / stop conditions

| Criterion | M015 plan/result |
| --- | --- |
| M001–M014 tests remain passing | Full regression required; tracked in `M015_TEST_REPORT.md` / appended `evidence/test-results.txt`. |
| Testnet isolation positively verified | Preflight logic + parameterized tests + actual environment reports testnet config but no backend/network to verify end-to-end; live BLOCKED. |
| Full lifecycle through real integrated services | Validated in `SIMULATION` through real local services + simulated backend; live testnet integration BLOCKED. |
| Policy/approval/KMS/TrustGate enforced | Tested in lifecycle + failure matrix; all pass. |
| Real Zcash testnet broadcast/reconciliation/confirmation | **BLOCKED** in actual environment; not performed; no live txid/confirmations claimed. |
| No duplicate payment / `broadcast_unknown` safe | Tested in simulation/failure/concurrency; all pass. |
| Audit evidence consistent/verifiable | Local integrity/checkpoints verified; external anchor NOT_DEPLOYED / independent external trust not claimed. |
| Copilot advisory | Mock/parser validation passed; real LLM BLOCKED and not claimed. |
| Frontend matches authoritative backend | Passed with temporary/simulated local state; no write workflow; screenshots captured. |
| Security review no unresolved critical/high code findings | See `M015_SECURITY_REVIEW.md`; external/operational blockers listed separately. |

**Stop rule:** if live authorization or prerequisites are missing, stop live execution and record `BLOCKED`; proceed with deterministic simulation clearly labelled. This rule was followed for M015.
