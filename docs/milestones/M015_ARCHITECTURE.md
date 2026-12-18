# CIPHERUS M015 — End-to-End Operational Validation Architecture

Date: 2026-12-17
Milestone: M015 — End-to-End Operational Validation
Status: **PARTIALLY_COMPLETE**
Live testnet lifecycle: **BLOCKED** (no explicit live authorization; no live wallet/RPC configured/listening)

## 1. Purpose and constraints

M015 is an integration and validation milestone, not a feature expansion. It validates that existing M001–M014 deterministic services, trust/KMS boundaries, Copilot and read-only frontend work together under controlled operational conditions.

M015 adds only:

1. `cipherus/operational_validation.py` — a read-only preflight and strict testnet isolation helper (`EnvironmentPreflight`, `verify_testnet_isolation`, `require_testnet_isolation`).
2. `tests/integration/m015/` — a dedicated end-to-end validation suite classified by execution type.
3. `scripts/m015_generate_evidence.py` — reproducible evidence/screenshot/performance/manifest generator.
4. A minimal M014 frontend consistency fix: Overview wallet card now uses the authoritative read-only operational visibility payload when a wallet backend is configured, while preserving the legacy unavailable reason when it is not (`ui_views.overview`, `overview.js`).
5. Documentation/evidence updates.

No financial subsystem was rewritten. `PaymentStore`, `PolicyStore`/`PolicyEngine`, `approvals`, `managed_approvals`, `KeyManagementService`, `PaymentOrchestrator`, `TrustGate`/`SecurityRuntime`, `TrustStateManager`, `zcash_backend`, Copilot routing/authority and frontend security architecture remain authoritative and unchanged in behavior.

## 2. Validation architecture

```text
Actual environment readiness (read-only, no secrets, no wallet start)
  EnvironmentPreflight(configured_network, wallet_backend?, stores?, kms?, gate?, runtime?, operator?)
    -> checks: testnet_configuration, network_isolation, backend_identity,
       wallet_connectivity, rpc_availability, wallet_sync_state, wallet_balance,
       fee_estimation, kms_availability, approval_configuration, policy_configuration,
       trust_gate_status, checkpoint_freshness, audit_storage_integrity,
       authentication_and_permissions
    -> statuses: READY | DEGRADED | BLOCKED | NOT_CONFIGURED | UNKNOWN
    -> live_execution_allowed = (overall_status == READY)
Actual environment: overall_status=BLOCKED, no live execution attempted.

Integrated simulated lifecycle (existing services, temp state)
  Payment Intent signing/verification
    -> recipient validation (simulated backend)
    -> invoice policy context
    -> Treasury PolicyEngine.evaluate (policy binding, budget reservation)
    -> managed KMS approvals (create_managed_approval via KeyManagementService)
    -> cryptographic + managed approval verification
    -> TrustGate.require("payment.approve"/"payment.execute") via SecurityRuntime(development)
    -> PaymentOrchestrator.approve -> atomic claim -> execute (simulated ZcashBackend once)
    -> idempotent second execute (no resend)
    -> reconcile / confirmations (simulated backend)
    -> PaymentStore/PolicyStore/KMS/TrustState integrity + local checkpoint verification

Failure matrix (deterministic fault injection through existing boundaries)
  Policy -> Approval -> Trust/KMS/Integrity -> Network/Recovery -> Concurrency
  All scenarios assert no duplicate send and fail-closed behavior.

Copilot validation (MOCK)
  CopilotCore + OperationalVisibilityService over integrated lifecycle state
  deterministic mock provider only; adversarial prompts; provider outage; CONFIDENTIAL exclusion.

Frontend/API validation (INTEGRATION)
  real loopback CopilotHttpServer + local-dev auth/RBAC + headless Chrome
  temporary local state + simulated read-only wallet visibility + deterministic mock Copilot
  read-only pages/API only; no write workflow; screenshots saved in evidence/screenshots/.
```

## 3. Environment preflight and network isolation

`cipherus/operational_validation.py` is strictly read-only and never creates, signs, approves, broadcasts or reconciles. `zcash_backend` is only asked for `get_capabilities()`, `get_network_info()` and `get_balance()`; optional sync probe calls only `wallet_info()` or an injected read-only probe. Raw exception messages are never included: wallet/backend errors are reduced to safe `.code`/exception-type names. URLs/credential-like strings are redacted from reason text.

`verify_testnet_isolation(configured_network, backend_network, wallet_network)` accepts only the exact logical network `zcash-testnet` for all three layers. Mainnet names, other networks, missing/empty values and mismatches fail closed; `mainnet_allowed=false`, `fallback_to_mainnet_allowed=false`. `require_testnet_isolation` raises `NetworkIsolationError`. No testnet/mainnet fallback exists.

`EnvironmentPreflight.run(now)` classifies each check independently with `critical=true`. `UNKNOWN` is never treated as `READY`. Overall status is `READY` only when every check is `READY`; any critical `BLOCKED`/`NOT_CONFIGURED`/`UNKNOWN` yields `BLOCKED`; `DEGRADED` yields `DEGRADED` with `live_execution_allowed=false`. TrustGate status checks both `is_allowed()` and `require("payment.execute")` so stale freshness/quarantine is reflected. KMS availability requires a valid KMS audit chain. Audit integrity verifies real provided stores via existing `verify_integrity`/`verify_audit`/`verify_chain` methods.

The actual environment probe (`evidence/m015-environment-readiness.json`) uses no wallet backend, no operator identity, no fee policy and no KMS/TrustGate/runtime wiring, and reports `overall_status=BLOCKED`, `live_execution_allowed=false`. Loopback TCP probes to 18232/18233/8232/8233/18234 sent no RPC data and found no listeners. Process environment variable presence is reported as booleans only; credential values were not read or printed.

## 4. Lifecycle validation boundary

The lifecycle scenario uses real local Python/SQLite/Ed25519 services:

- real `IssuerKeyPair` test key, `create_payment_intent`/`verify_payment_intent`;
- real `PolicyStore` with a conservative testnet policy (`required_approval_roles=("treasury","compliance")`; the custom policy hash is recorded, default v1 policy hash remains unchanged);
- real `PolicyEngine.evaluate` with an `InvoicePolicyContext` (LOW risk, verification passed, no duplicate, MATCH);
- real `KeyManagementService` + `LocalKeyProvider` encrypted local software KMS (`software_encrypted_local`, `hardware_backed=false`), managed approvals bound to intent/policy decision/version/hash;
- real `SecurityRuntime` in explicit `development` profile, `TrustStateManager`, `TrustGate`, signed checkpoints with `DeterministicFakeAnchorProvider` (local/fake, never external trust);
- real `PaymentOrchestrator`/`PaymentStore`, policy reservation commit, `broadcast_unknown` handling and reconciliation;
- **simulated** `ZcashBackend` test double (`m015-simulated-zcash`, `provider_type=simulated_test_double`) implementing the backend contract used by the orchestrator/preflight. It is clearly labelled; no live wallet/RPC, fee or blockchain confirmation is claimed.

The evidence explicitly records `execution_type=SIMULATION`, `live_testnet=false`, `real_zcash_transaction=false`, fixed simulated txid note, no fee value (`fee_zats=null`; backend `fee_reporting=false`), and recipient-side verification unsupported in a single simulated backend.

## 5. Failure and concurrency matrix boundary

Existing service boundaries are used to inject deterministic failures:

- Policy: untrusted recipient → `REQUIRE_APPROVAL`/`NEW_RECIPIENT`; limit → `BLOCK`/`AMOUNT_ABOVE_MAXIMUM`; budget exhausted → `DAILY_LIMIT_EXCEEDED`; duplicate invoice → `DUPLICATE_INVOICE`; duplicate intent → `duplicate_intent`; policy change → `policy_superseded`.
- Approval: insufficient count, wrong role, expired approval, tampered signature, wrong intent/policy version.
- Trust/KMS/integrity: stale freshness, rollback/stale local state detection, quarantine, revoked key, locked/unavailable provider, tampered payment row + runtime mismatch detection.
- Network/recovery: RPC unavailable/lost response → `broadcast_unknown`; no auto-rebroadcast; history reconciliation sends once; restart during `broadcasting`/reconciliation never resends; delayed confirmation polls to `confirmed`.
- Concurrency: simultaneous execute sends once; conflicting payload rejected; concurrent approval submissions idempotent; policy update race leaves consistent payment/reservation state.

`evidence/m015-failure-path-evidence.json` contains executable probes for 16 scenarios (all passed); the dedicated test suite contains the full matrix.

## 6. Copilot and frontend validation boundary

- Copilot tests/evidence use real `CopilotCore` + `OperationalVisibilityService` over the integrated simulated lifecycle state with `DeterministicMockProvider` only (`execution_type=MOCK`). Real/local LLM inference remains **BLOCKED** (M012.1). Tests verify explanations of confirmed/blocked/broadcast_unknown operations, approvals/policy summary, adversarial prompt refusal, provider outage preservation of deterministic/operational facts, CONFIDENTIAL classification, and no cloud routing.
- Frontend validation (`execution_type=INTEGRATION`) uses the real loopback `CopilotHttpServer`, real local-dev auth/RBAC, real static ES-module frontend in headless Chrome, temporary synthetic local state and the simulated read-only wallet visibility. It validates login/session/role, wallet/infrastructure/trust, derived lifecycle and detail drawer, payments/policy/approvals/audit, Copilot operations summary rendering, mobile responsiveness, CSP/no serious errors, sessionStorage-only token, API 401/405 behavior, and no execution/approval/signing/broadcast buttons.
- No controlled HTTP financial write workflow was added; `/v1/ui/*` remains GET-only and execution/admin paths remain unavailable.

## 7. Evidence and reproducibility

`scripts/m015_generate_evidence.py` produces:

- `evidence/m015-environment-readiness.json` — actual environment preflight (BLOCKED) and read-only probes.
- `evidence/m015-lifecycle-evidence.json` — full simulated lifecycle evidence.
- `evidence/m015-failure-path-evidence.json` — 16 executable failure/concurrency scenario results.
- `evidence/m015-audit-verification.json` — audit/checkpoint/local trust verification summary.
- `evidence/m015-copilot-validation.json` — mock Copilot validation and adversarial prompts.
- `evidence/m015-performance.json` — local-only latency/memory measurements with environment separation.
- `evidence/m015-frontend-integration.json` — build validation + frontend checks + screenshot list.
- `evidence/m015-tests.json`, `evidence/m015-test-manifest.json` — test results and per-test category/environment/result/evidence/limitations manifest.
- `evidence/m015-summary.json` — overall evidence summary (`PARTIALLY_COMPLETE`).
- `evidence/screenshots/m015-*.png` — 13 validation screenshots.

All generated evidence uses temporary synthetic state and states `secrets_included=false`. Historical M001–M014 evidence/reports are not modified.
