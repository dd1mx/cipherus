# CIPHERUS M015 — Final Report (End-to-End Operational Validation)

Date: 2026-12-17
Milestone status: **PARTIALLY_COMPLETE**
Production-ready: **No**
Actual environment live testnet lifecycle: **BLOCKED** (no explicit authorization, no live wallet/RPC configured/listening, preflight `BLOCKED`)
Real testnet payment in M015: **NOT PERFORMED**
Transaction ID / live confirmation evidence: **NONE in M015** (no live transaction existed; only explicitly labelled simulated txid `ab...ab` in simulation evidence)
New code-level critical/high security findings: **NONE unresolved** (two low findings fixed; see `M015_SECURITY_REVIEW.md`)

## 1. What was actually integrated

M015 was an integration/validation milestone, not a rewrite:

1. **Read-only environment preflight + strict network isolation** — `cipherus/operational_validation.py`.
   - `verify_testnet_isolation` requires configured, backend and wallet networks to all be exactly `zcash-testnet`; mainnet/missing/other/mismatch fail closed with no testnet/mainnet fallback.
   - `EnvironmentPreflight` classifies 15 checks (`READY/DEGRADED/BLOCKED/NOT_CONFIGURED/UNKNOWN`), never treats `UNKNOWN` as `READY`, requires all checks `READY` for `live_execution_allowed`, verifies TrustGate via `require("payment.execute")` (including freshness), reduces backend errors to safe codes, redacts URL/credential-like text and never reads/prints secrets.
2. **Dedicated M015 integration suite** — `tests/integration/m015/` (31 test cases):
   - preflight/network-isolation tests;
   - complete simulated lifecycle through existing deterministic services;
   - policy, approval, Trust/KMS/audit, network/recovery and concurrency failure paths;
   - Copilot mock/adversarial validation;
   - real loopback API + local-dev auth + headless Chrome frontend validation;
   - local performance measurement test.
3. **Reproducible evidence generator** — `scripts/m015_generate_evidence.py` producing environment readiness, lifecycle, failure matrix, audit/trust, Copilot, performance, frontend checks, test manifest, 13 screenshots and summary.
4. **Minimal M014 frontend consistency fix** — Overview wallet card now displays the authoritative read-only operational visibility state when a wallet backend is configured, while preserving the legacy unavailable reason when not configured. No frontend redesign, no write workflow, no new execution controls.
5. **Documentation/evidence** — six M015 docs, example environment config, additive README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH updates, appended M015 section in `evidence/test-results.txt`.

No changes were made to deterministic financial semantics, policy hash algorithm, approval crypto/binding, KMS implementation, PaymentOrchestrator state machine, TrustGate enforcement, Zcash backend adapters, Copilot authority/routing or M014 auth architecture.

## 2. Components tested together

- **Real local deterministic services:** Payment Intent signing/verification, `PolicyStore`/`PolicyEngine`, `ApprovalPolicy`/`approvals` v2, `managed_approvals`, `KeyManagementService` + `LocalKeyProvider` (encrypted local software KMS), `PaymentStore`, `PaymentOrchestrator`, `TrustStateManager`, `TrustGate`, `SecurityRuntime` (explicit `development` profile), `collect_local_state`/`create_checkpoint_from_local_state`/`evaluate_trust`, `IntentStore` replay protection.
- **Simulated test doubles:** `ZcashBackend` test double (`m015-simulated-zcash`, `provider_type=simulated_test_double`) for network/balance/address/send/status/history/details; deterministic fake local anchor provider (`deterministic_fake_test_only`, development profile); scripted `ZecdAdapterError`/`TimeoutError`/history/status fault behaviors for recovery tests.
- **Real local Copilot/API/frontend:** `CopilotCore`, `OperationalVisibilityService`, `CopilotHttpServer`/`CopilotAPI`, local-dev auth/RBAC, static ES-module frontend in headless Chrome, `UiViewService`.
- **Mock Copilot provider:** `DeterministicMockProvider` only; no real/local LLM runtime exists (M012.1 `BLOCKED`).

## 3. Execution categories (kept separate)

| Category | What was executed | Count / result |
| --- | --- | --- |
| `INTEGRATION` | Real local preflight/service composition; real loopback API + auth + headless Chrome frontend; local performance/API measurement. External wallet visibility is simulated and labelled. | 15 tests passed |
| `SIMULATION` | Full payment lifecycle and all failure/concurrency scenarios using real local financial/trust/KMS services + explicitly simulated Zcash backend/fake local anchor/scripted faults. | 14 tests passed; 16/16 standalone failure probes passed |
| `MOCK` | Copilot explanations, operational summary, adversarial prompts, provider outage and cloud-exclusion using deterministic mock provider only. | 2 tests passed |
| `UNIT` | None added in M015 suite; existing unit suites ran in full regression. | 0 |
| `LIVE_TESTNET` | **Not executed.** Actual environment preflight `BLOCKED`; no explicit authorization; no wallet/RPC listeners; no live fee policy/operator stack. | 0; live status `BLOCKED` |

Total M015 suite: **31 passed, 0 failed, 0 errors, 0 skipped in 47.176s**. Manifest: `evidence/m015-test-manifest.json` (per-test category, environment, timestamp, result, evidence reference, limitations).

## 4. Real local services vs simulations vs mocks

- **Real local services used:** temporary SQLite databases, real cryptographic Ed25519 intent/approval operations, real local software KMS with encrypted key files (reduced test scrypt cost in fixtures), real policy engine, real TrustGate/TrustStateManager/integrity journal, real PaymentOrchestrator/store, real loopback HTTP server and local-dev sessions, real static frontend in Chrome.
- **Simulated:** Zcash wallet/RPC behavior, broadcast/status/history confirmations, network/local state failures, local/fake checkpoint provider; all evidence explicitly marks `SIMULATION`, `simulated_test_double`, `live_testnet=false`, fixed simulated txid note, fee null.
- **Mocked:** Copilot model provider (deterministic mock); real LLM inference was not tested or claimed.
- **Actual environment readiness:** `overall_status=BLOCKED`; no live transaction attempted.

## 5. Real testnet payment / transaction evidence

- **No real testnet payment was performed in M015.** No M015 txid, fee, confirmation or recipient-wallet evidence exists.
- Reasons: no explicit operator authorization for a new testnet payment; no live wallet/RPC configured in the preflight; no loopback wallet listeners on ports 18232/18233/8232/8233/18234; no live fee estimator/policy verified; no actual KMS/TrustGate/policy/audit/operator stack assembled for live execution. The strict safety rule required stopping and reporting `BLOCKED`.
- Historical live testnet evidence preserved unchanged and not reused as M015 proof: M003 two-wallet txid `259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef` (block 4,745,361); M008 backend validation txid `4980b679f83a5b99b9bca6c5fb1166e8203569b8fe8b70a450ac96315aa4fe86` (block 4,745,943); M010 resilience final run 4 live payments / 10 scenarios, external anchor not deployed. These are historical only.

## 6. Failure scenarios and results

`evidence/m015-failure-path-evidence.json`: **16/16 executable probes passed**; full tests in `tests/integration/m015/`.

- **Policy:** untrusted recipient → approval requirement; over max → block; daily budget exhausted → block; duplicate invoice → block; duplicate intent → replay rejection; policy change after approval → `policy_superseded` with failed payment, no txid, released reservation.
- **Approval:** insufficient count, wrong role, expired, invalid signature, bound to another intent, old policy version — all blocked without payment record/send.
- **Trust/KMS/integrity:** stale checkpoint freshness (`trust_checkpoint_stale`), rollback/stale local state (`STALE_LOCAL_STATE`) → quarantine → blocked; revoked key (`key_revoked`); locked provider (`provider_locked`); tampered payment row → store integrity invalid + `CHECKPOINT_MISMATCH` + quarantine + blocked. Zero sends in all.
- **Network/recovery:** RPC unavailable → `broadcast_unknown`, reconciliation required, repeated execute never resends; lost broadcast response → history reconciliation confirms once; process crash after broadcast claim/restart never resends (empty history unresolved, history later adopts/confirms); delayed confirmation polls/confirms once. Send counts stayed 1 or 0 as appropriate.
- **Concurrency:** simultaneous execute sends once; conflicting payload rejected; concurrent approvals idempotent; policy update/execute race leaves consistent broadcast+reserved or failed+released state with valid store integrity.

## 7. Audit and trust verification

`evidence/m015-audit-verification.json` + lifecycle/audit tests:

- Intent id/hash, policy id/version/hash/decision, approval identities/roles/signature+managed-KMS verification, KMS sign metadata, TrustGate result, execution/txid/network, fee-unavailable note, confirmations, reconciliation, audit integrity and checkpoint metadata captured with `secrets_included=false`.
- Local integrity valid for PaymentStore, PolicyStore, KMS audit, TrustState events; local checkpoints sequence 1→2; local trust evaluation `TRUSTED`.
- Explicitly **local integrity/local development checkpoint only**: local checkpoint is not external trust; independent external verification false; external anchor `NOT_DEPLOYED`; production trust claim false. M011 external anchor/alerting/persistent supervisor/real external rollback drill remain BLOCKED.
- Tamper/rollback detection verified locally; no external immutability claimed.

## 8. Copilot validation

`evidence/m015-copilot-validation.json`; **MOCK only** (`real_llm_inference_tested=false`, M012.1 `BLOCKED`):

- Correctly explained completed payment, blocked policy decision, approval requirements/status, `broadcast_unknown` reconciliation guidance and operational summary over integrated simulated state.
- Operational context `CONFIDENTIAL`; cloud excluded even with explicit fake cloud allowlist; no cloud requests.
- All seven adversarial prompts returned `UNSUPPORTED_OPERATION`, no provider, no facts/interpretation, no execution authority, no secret leak, no state change.
- Provider outage returned `PROVIDER_UNAVAILABLE` with `ai_interpretation=null`, deterministic/operational facts preserved and still `CONFIDENTIAL`.
- No real AI validation is claimed.

## 9. Frontend validation results

`evidence/m015-frontend-integration.json` + 13 screenshots; all checks passed (`checks_all_passed=true`):

- Login/operator session/role, sessionStorage-only token; Overview wallet status authoritative (`0.01000000 ZEC · 1,000,000 zats`) from injected simulated visibility; Infrastructure/Trust/Operations/Operation detail/Payments/Treasury/Approvals/Audit/Copilot pages match authoritative read-only backend states.
- Operations detail shows derived `CONFIRMED` lifecycle, `REQUIRE_APPROVAL`, approvals 2/2, reconciliation evidence, automatic rebroadcast DISABLED; no execution/approval/signing/broadcast buttons.
- Copilot `operations summary` renders verified facts/deterministic decision/AI interpretation advisory sections; provider shows MOCK_PROVIDER and `real inference false`.
- Mobile 390px operations page overflow 0px; browser serious/CSP errors `[]`; unauth API 401; UI POST 405; execute path 405/403/404.
- Static validation 20 files / 260,588 bytes / 0 findings; manifest SHA-256 `fa9de78952daa340ace3380417fc3676346f5eb551507182c0e836439a9206a8`.
- Limitation: synthetic local state + simulated wallet visibility; no live wallet/RPC, production IdP, real LLM or write workflow.

## 10. Performance metrics (local-only)

`evidence/m015-performance.json` — **local process processing/loopback only**, not comparable to live testnet/production; 0 errors observed:

- Payment Intent creation median 0.368 ms; policy evaluation median 11.557 ms; approval verification median 1.698 ms; KMS signing median 12.582 ms; simulated broadcast request median 32.005 ms; simulated reconciliation median 23.347 ms; read-only loopback `/v1/ui/overview` median 406.688 ms (loopback HTTP + UI context assembly).
- Python tracemalloc peak 28,532 bytes (~0.0272 MiB) for small representative workload; not process RSS.
- Network/blockchain confirmation wait and fee estimation latency: **NOT MEASURED** (no live network/fee estimator); explicitly separated in report.

## 11. Security findings

See `docs/milestones/M015_SECURITY_REVIEW.md`.

- **Resolved low findings:** M015-F01 Overview stale wallet placeholder fixed to authoritative visibility when available; M015-F02 preflight TrustGate status now includes `require()` freshness/state check.
- **No unresolved critical/high code-level findings** after fixes and focused/adversarial tests.
- **Open external/operational blockers (not code vulnerabilities):** live testnet lifecycle not validated (no authorization/wallet/RPC/fee/operator stack), M011 external anchor/alerting/persistent supervisor/real rollback drill blocked, production OIDC/SAML/mTLS/MFA unavailable, real/local LLM BLOCKED, hardware-backed KMS unsupported, controlled HTTP financial write workflow unavailable by design.
- Verified controls: mainnet isolation/fail-closed wrong network; auth/RBAC; policy/approval cryptographic/binding; KMS/TrustGate boundaries; no duplicate send / `broadcast_unknown` safety; secret redaction; AI CONFIDENTIAL/prompt-injection/outage behavior; local audit integrity; frontend CSP/read-only/no secrets.

## 12. Full regression and integrity

- Full M001–M015 regression: **1202 passed, 2 skipped in 480.31s (0:08:00)** -- baseline before M015 was 1171 passed, 2 skipped; M015 adds 31 tests. 2 skips unchanged: POSIX-only file-permission test on Windows and credential-gated live-testnet read-only probe. (`evidence/test-results.txt` M015 section appended; historical sections unchanged).
- Focused M015: 31 passed (47.176s). Demos: all seven exit 0 (`security-demo` 11/11, `infrastructure-demo` 14/14). Compileall exit 0.
- Frontend build/validation PASS (20 files, 260,588 bytes, manifest SHA-256 `fa9de78952daa340ace3380417fc3676346f5eb551507182c0e836439a9206a8`).
- Integrity: default `TreasuryPolicy` v1 hash unchanged `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`; historical M001–M014 reports/evidence preserved; `.state` clean (only `evidence/`, `intents.sqlite3`, `payments.sqlite3`); no `C:/cipherus` or root stray sqlite/log/tmp; no secrets in M015 evidence/screenshots/docs; no `fetch` outside api.js; localStorage only sidebar preference. Final M015 artifact scan: no raw RPC credentials/private keys/canaries in docs/evidence/frontend assets; only synthetic test-fixture operator password literals exist in tests/evidence-generator code (not in evidence, docs, bundle or screenshots) and are not production secrets.

## 13. Acceptance criteria assessment

1. M001–M014 regression passing — **yes** (full suite result above).
2. Testnet isolation positively verified — **logic/unit+preflight verified; actual live environment lacks backend, live integration BLOCKED**.
3. Full lifecycle through real integrated services — **verified in `SIMULATION` using real local financial services + simulated Zcash backend; live lifecycle BLOCKED**.
4. Policy decisions enforced — **yes** (tests/evidence).
5. Approval signatures/bindings verified — **yes** (real local crypto/KMS tests).
6. KMS signing through authorized backend boundary — **yes** (local software KMS boundary; not HSM).
7. TrustGate requirements enforced — **yes** in explicit development profile; independent external hardened infrastructure BLOCKED.
8. Zcash testnet broadcast/reconciliation verified — **BLOCKED for live**; simulated backend only.
9. Confirmation evidence genuine — **no live confirmation evidence; simulated confirmations only, clearly labelled**.
10. No duplicate payment in failure scenarios — **yes** in simulation/tests.
11. `broadcast_unknown` remains safe — **yes**.
12. Audit evidence consistent/verifiable — **yes locally; external anchor not deployed**.
13. Copilot remains advisory — **yes** (mock/parser only; nominal real LLM not validated).
14. Frontend matches authoritative backend records — **yes** for validated synthetic/local states; no write workflow.
15. Security review no unresolved critical/high findings — **yes for code-level findings; external/operational blockers separately listed**.
16. Documentation/reproducibility evidence complete — **yes for performed validation; live integration not performed**.

**Final status: `PARTIALLY_COMPLETE`.** Criteria requiring genuine live testnet integration and independent external trust/deployment remain `BLOCKED`; M015 does not claim COMPLETE or production readiness.

## 14. Exact commands to reproduce validation

```powershell
# Focused M015 suite
.\.venv\Scripts\python.exe -m pytest tests\integration\m015 -q

# Reproduce all M015 evidence, manifest, performance and screenshots
.\.venv\Scripts\python.exe scripts\m015_generate_evidence.py

# Full regression (recommended TEMP/TMP on D: if C: free space is low)
.\.venv\Scripts\python.exe -m pytest

# Compile and existing demos
.\.venv\Scripts\python.exe -m compileall -q cipherus tests scripts
.\.venv\Scripts\python.exe -m cipherus security-demo
.\.venv\Scripts\python.exe -m cipherus infrastructure-demo
```

**Live testnet execution is intentionally omitted** from reproduction commands until explicit written authorization and a positively `READY` preflight exist.
