# CIPHERUS Security Audit — Milestone 009

Date: 2026-12-15
Scope: External Trust Infrastructure & Operational Hardening (profiles/mandatory TrustGate, remote/fake anchor providers, authenticated recovery, checkpoint scheduler/freshness/monitoring, remaining record-integrity gaps, deterministic live-testnet fault scenarios, CLI, benchmarks).
Assurance: internal engineering implementation + deterministic tests. **Not** production readiness, not an independent third-party audit, not hardware-backed security. **No independently administered external trust anchor is deployed or verified in this milestone.**

## 0. Architecture assessment (repository audit before changes)

Source-of-truth inspection of the M008 codebase found:

1. **Optional TrustGate bypasses.** `PaymentOrchestrator`, `PolicyStore`, `KeyManagementService`, `TrustConfigStore` accepted `trust_gate=None` and silently behaved in legacy mode. Objects could also be constructed before any runtime was active or have `.trust_gate` set to `None`; direct `create_approval`/`sign_approval_statement`/`create_managed_approval` had no process-wide gate. Execution was not blocked by stale checkpoint freshness (only explicit `TrustStateManager` states were consulted).
2. **Recovery authorization was not authenticated.** `TrustStateManager.begin_recovery/complete_recovery/resume/degrade` accepted a plain actor string; any caller could invoke them. There were no signed admin requests, request ids, replay protection, role binding, or multi-administrator quorum. A local list of allowed admin names existed but no cryptographic proof of possession/binding to KMS registry keys.
3. **Provider interface lacked operational methods.** M008 providers had publish/retrieve/latest/list/verify/capabilities, but no health reporting, explicit latest-sequence API, monotonic-progression check or conflict detection. Only the local development file provider existed; no remote provider protocol/client or deterministic fake provider was implemented. Local provider initialization also raced across concurrent processes (`anchor.json` exclusive-create race found by M009 tests).
4. **No scheduler/freshness enforcement.** Checkpoints were explicit only; there was no periodic publication/verification, persisted last-success state, provider health, bounded exponential backoff, overlap protection, stale-checkpoint policy or structured monitoring. A missing/stale scheduler could not block financial operations.
5. **Remaining integrity gaps.** KMS registry DML tables (`identities`, `keys`, `role_assignments`, `key_rotations`, `key_providers`) and invoice duplicate-link rows (`invoice_duplicate_matches`) were not in the versioned integrity journal; trust configuration changes were not stored/journaled at all.
6. **Protected operation inventory after M009:** approval creation/signing, payment approval/execution/broadcast/reviewed retry, policy creation/change, KMS admin (identity/key/role/rotation/revocation/suspension), KMS signing, trust configuration changes, scheduler publication (hardened ownership + verification), recovery begin/complete/resume/degrade (signed auth service + manager token). Read-only audit/inspection and reconciliation of already-broadcast payments remain available outside `NORMAL`; ambiguous payments are never auto-rebroadcast.

## 1. Implementation summary

| Capability | Status |
| --- | --- |
| Local signed checkpoints / local rollback detection | Implemented and tested (M008; local provider is same trust domain, not independent) |
| Deterministic fake anchor provider | Implemented and tested (`DeterministicFakeAnchorProvider`; explicitly fake/test-only, not an anchor) |
| Remote provider interface + authenticated HTTP provider | Implemented and tested against loopback stub; **not deployed against a real remote service** |
| Independent external anchor | **NOT DEPLOYED / NOT EXTERNALLY VERIFIED** (`external_anchor_deployed=false` unless genuinely configured/attested and independently verified) |
| Mandatory hardened TrustGate / profiles | Implemented and tested (`development` vs `security_hardened`, process-wide runtime guard) |
| Authenticated recovery with roles/quorum/replay protection | Implemented and tested (`recovery_auth.py`, signed KMS-registry administrator statements) |
| Scheduler + freshness policy + monitoring | Implemented and tested (`checkpoint_scheduler.py`, persisted state, lease lock, backoff, health/incidents/status file) |
| KMS registry / invoice duplicate-link / trust-config integrity journal | Implemented and tested |
| Live testnet fault injection | **NOT RUN** in M009: local zecd RPC endpoints (ports 18232/18233) were not listening after the environment restart; destructive live wallet/RPC fault injection was not performed automatically. Deterministic equivalents for all 9 scenarios pass. Historical M008 real testnet evidence was preserved untouched. |
| Hardware-backed KMS | **NOT IMPLEMENTED / NOT CLAIMED** |

## 2. External trust provider architecture

`TrustAnchorProvider` extended (backward-compatible defaults) with `get_latest_sequence()`, `verify_monotonic_progression()`, `detect_conflicts()`, `health() -> ProviderHealth`, `provider_identity()`. `AnchorCapabilities` adds `retention_verified`, `provider_identity`, `remote`.

- `DeterministicFakeAnchorProvider` (`trust_anchor_provider.py`): in-memory, deterministic, fault injection (unavailable, one-shot publish failure, injected conflict), monotonic/timestamp checks; capabilities explicitly `provider_type=deterministic_fake_test_only`, independent/immutable/rollback false by default and "NOT an external trust anchor".
- `HttpTrustAnchorProvider` (`remote_anchor_provider.py`): bearer-token authenticated JSON over HTTPS (HTTP allowed only loopback tests); token from env/file, never in errors/logs; metadata identity pinning (`provider_id`, application, network, anchor id, public key); signed checkpoint verification before acceptance; monotonic sequence/previous-hash enforcement with server-side conflict handling (409 → conflict/idempotent duplicate detection); bounded idempotent GET retries with backoff; POST timeouts return `provider_publish_ambiguous` and are **never blindly retried**; health/metadata endpoints report independent/immutable/retention/rollback capabilities; `retention_verified` is reported from provider configuration and required by hardened policy.
- Protocol endpoints: `GET /v1/anchor`, `GET /v1/health`, `GET /v1/checkpoints/latest`, `GET /v1/checkpoints/{id}`, `GET /v1/checkpoints`, `POST /v1/checkpoints`.
- Tests use a loopback stub (`tests/infrastructure/remote_anchor_stub.py`) covering publication, invalid signatures/tampered checkpoints, wrong identity/key/network, rollback/replay/conflict, auth failure, network failure/timeout, retries, concurrent publication (two clients racing for the same next sequence → one winner, one `conflicting_checkpoint`).
- **External trust status:** no real independently administered remote storage/service was configured (no credentials/infrastructure provided), so `external_anchor_deployed=false`. The local file provider and fake provider are never represented as independent anchors. Deployment requirements are in `docs/OPERATIONS_RUNBOOK_M009.md`.

## 3. Hardened profile and bypass prevention

`cipherus/security_runtime.py`:

- Explicit profiles `development` and `security_hardened` (`SecurityProfileConfig` mapping/env loader; unknown fields/values rejected).
- **Development profile:** local/fake anchor allowed; health visibly reports `development_local_only_degraded_trust`, `independent_administration_established=false`, `external_anchor_deployed=false`; legacy constructors without gate allowed only here.
- **Hardened profile startup checks (fail closed, never silent downgrade):**
  1. provider required and available;
  2. provider capabilities must satisfy configured policy (default: independent anchor, immutable storage, verified retention; local/fake rejected with `independent_anchor_required`/`immutable_storage_required`/`retention_verification_required`);
  3. existing checkpoint required (unless explicitly configured otherwise), full chain verified (sequence, previous hash, signatures, application/network), latest must be chain head, conflicts rejected;
  4. checkpoint freshness at startup (age/clock-skew checks; stale → `trust_checkpoint_stale`);
  5. persistent recovery/trust state store required; must start in NORMAL/RECOVERED;
  6. local state paths required for startup verification; local records + `evaluate_trust` against trusted checkpoint must be `TRUSTED` (tamper/mismatch → `startup_trust_verification_failed`);
  7. authenticated-recovery token enabled on the trust state manager; owned `TrustGate` bound to freshness checker; optional trusted config store must pass integrity and must not contain a downgraded profile.
- **Process-wide enforcement:** activating hardened runtime sets the global active runtime. `require_constructor_gate` fails closed (`hardened_trust_gate_required` / `hardened_untrusted_gate`) when `PolicyStore`, `PaymentOrchestrator` or `KeyManagementService` is constructed without the runtime-owned gate. Every protected operation calls `runtime_operation_guard` again, so removing/changing `.trust_gate` after construction, or using a pre-activation object, still fails closed. Internal read-only/verification components opened by runtime helpers use a narrow bounded `internal_trusted_context` that only bypasses constructor checks for trusted internal calls; it does not bypass operation/freshness enforcement.
- Direct approval creation/signing calls `runtime_global_gate_operation("approval.create"/"approval.sign")`; managed approvals also require service gate; trust configuration changes call `runtime_operation_guard(gate, "trust.configure")`.
- Unauthorized/foreign `RecoveryAuthorizationService` or `CheckpointScheduler` instances fail closed while a hardened runtime is active (`hardened_recovery_service_untrusted`, `hardened_scheduler_untrusted`).
- Freshness blocks critical operations with `trust_checkpoint_stale`; reads/audit and `payment.reconcile` remain allowed. Quarantine blocks new approvals/execution, policy changes, key admin/signing and config changes.
- Tests in `tests/infrastructure/test_hardened_enforcement.py` cover missing/weak providers, stale checkpoint, tampered local state, legacy constructor/operation bypass, foreign gate, pre-activation objects, gate removal, direct approvals, config changes, quarantine, stale verification recovery, and untrusted scheduler.

## 4. Authenticated administrative recovery

`cipherus/recovery_auth.py`:

- Canonical signed statement `cipherus-recovery-auth-v1` bound to domain `CIPHERUS-RECOVERY-AUTH-V1`: operation (`RECOVERY_BEGIN/COMPLETE/RESUME/DEGRADE`), unique UUID request id, 32-byte nonce, actor identity, incident reference, reason, target checkpoint id + expected sequence, affected records, created/expiry timestamps (≤24h).
- Signers are registered KMS administrator identities/keys. Verification requires: key exists and belongs to stated identity, identity ACTIVE, key currently ACTIVE (not pending/suspended/revoked/expired/retired, material not deleted), key active at statement creation, identity holds required `administrator` role now and at signing time, valid Ed25519 signature over canonical statement bytes. Non-admin roles and attackers' unregistered keys are rejected. No implicit admin or self-declared privilege.
- Append-only tables: requests (immutable), approvals (immutable; `PRIMARY KEY(request_id, identity_id)` + `UNIQUE(signature_hash)`), executions (immutable; `PRIMARY KEY(request_id)` + hash chain). Same request id with different content → `conflicting_recovery_request`; duplicate identity → `duplicate_approver_identity`; replay of signature/request execution → `approval_replayed`/`request_already_executed`.
- Quorum: default `RECOVERY_BEGIN=1`, `RECOVERY_COMPLETE=2`, `RECOVERY_RESUME=1`, `RECOVERY_DEGRADE=1` (configurable; high-risk completion requires two distinct administrators). Actor identity must be one of the approvers; approvals are re-verified at execution time (revoked/suspended admin/key invalidates execution).
- Execution verifies the selected checkpoint exists at the trust-anchor provider, signature/structure/application/network, and expected sequence; requires `verification_outcome == "TRUSTED"` for completion (optionally recomputing `evaluate_trust`). Manager transitions receive an internal authorization token enabled by hardened runtime, so direct `begin_recovery/complete_recovery/resume/degrade` calls fail with `authenticated_recovery_required` in hardened mode.
- Execution log is hash-chained and verified; original recovery evidence/records are preserved, never auto-rewritten; ambiguous payments remain unresolved (no auto-rebroadcast).
- CLI: `trust recovery request/approval/submit/completion/status` use KMS provider signing for request/approval and verified signed approvals for state transitions; no unauthenticated transition command. Tests cover unsigned/tampered/non-admin/wrong-key approvals, role revocation, replay, conflict, expiry, checkpoint mismatch/network, interrupted/restarted recovery, quorum and hardened direct-call blocking.

## 5. Scheduler, freshness and monitoring

`cipherus/checkpoint_scheduler.py`:

- `CheckpointScheduler` verifies provider health + full checkpoint chain + conflict list before publication, verifies local record integrity, compares local state with latest trusted checkpoint (refusing publication and quarantining on rollback/mismatch/verification failure/stale local state), publishes the next signed monotonic checkpoint, verifies the published checkpoint and monotonic progression, and re-evaluates local state against it. It refuses to publish when trust state is `QUARANTINED`, `RECOVERY_PENDING` or `TRUST_VERIFICATION_REQUIRED`, when local record verification fails, when provider chain is invalid/conflicting, or when provider latest sequence regressed/was replaced vs last verified high-water mark.
- Persisted SQLite state: lock owner/expiry, last run/success/publication/verification times, last local checkpoint/sequence/created_at, last verified checkpoint/sequence, consecutive failures, next retry, last error code/message, provider availability, skipped reason; append-only scheduler events log. Structured output excludes secrets/sensitive wallet metadata.
- Cross-thread/process overlap: SQLite lease lock (`BEGIN IMMEDIATE`, owner + expiry, lease timeout) plus provider serialization; concurrent thread test shows one owner and one `overlapping_execution_locked`; multiprocessing spawn test shows monotonic non-conflicting provider chain. Local provider first-time initialization race was fixed with an initialization file lock.
- Retry/backoff: bounded exponential `min(retry_base * 2^(failures-1), retry_max)`; backoff window skips without hammering provider; success resets failures/error/backoff. Graceful shutdown via stop event/background thread (tested). Optional atomic status JSON file.
- Freshness policy (`SchedulerConfig`): max checkpoint age, max time since successful publication, max verification age, max consecutive publication failures. `freshness()` returns fresh/degraded/reasons/ages/failures/provider availability/next retry. `TrustGate.set_freshness_check(scheduler.freshness)` blocks critical operations with `trust_checkpoint_stale` when stale while reads/audit/recovery remain available. Scheduler re-publishes a fresh checkpoint to restore freshness when state is healthy; never silently continues financial execution when stale.
- Monitoring: `monitor_health()` and `trust scheduler-status`/`scheduler status` report active provider type/identity/availability/independent/immutable/rollback/retention, latest local checkpoint, latest remotely confirmed checkpoint, sequence consistency, last successful publication/verification, checkpoint/verification age, consecutive failures/last error/next retry, TrustGate/trust state, recovery state, unresolved incidents, freshness policy results; `secrets_included=false`. `trust incidents`/`hardened-diagnostics` expose incident/diagnostic views.
- Tests: initial publication persistence/restart, periodic publication advancing sequence, provider outage/backoff/skip/recovery, stale freshness blocking gate and scheduler republish, quarantine/tamper/regression/conflict refusal, concurrent threads + spawn processes, graceful shutdown/status file/config validation.

## 6. Financial record integrity coverage (new in M009)

Existing journal (`record_integrity.py`) extended (no historical hash rewritten; existing journal rows untouched):

| Newly protected record type | Where / integration | Tests |
| --- | --- | --- |
| `KMS_PROVIDER`, `KMS_IDENTITY`, `KMS_ROLE_ASSIGNMENT`, `KMS_KEY`, `KMS_ROTATION` | `KeyStore` low-level writer methods append version atomically inside caller transactions; `KeyStore.verify_integrity/inspect_integrity/journal_head`; startup schema verification includes journal triggers; `verify_local_records` includes KMS registry + audit chain | Direct SQLite tampering of identity/role/key/provider/rotation/status detected; rotation lifecycle metadata versions; journal deletion detected; legacy pre-M009 DB migration adds journal without rewriting historical rows (missing evidence reported, not auto-repaired); journal triggers included in startup DDL verification |
| `INVOICE_DUPLICATE_LINK` | `InvoiceStore` journals each duplicate link on insert; tombstones links during retention purge; `verify_integrity` includes links | Link explanation tamper detected; missing link detected; purge produces valid record+link tombstones |
| `TRUST_CONFIG` | New `TrustConfigStore` versioned config table + integrity journal; rejects secret fields; requires gate `trust.configure`; config changes journaled atomically | Versioned changes, secret rejection, actor/reason validation, quarantine gate block, tamper detection, append-only journal triggers |

Checkpoint `journal_heads` remains backward-compatible for existing M008 callers; when the `keys` DB is included in `state_paths` (hardened runtime composition), its journal head is anchored in checkpoints as well. KMS audit chain remains anchored via audit count/head. No per-row KMS registry trigger is claimed; integrity is hash-journal + checkpoint anchored and detects DML tampering unless an attacker recomputes local journal hashes (then trusted checkpoint detects divergence).

## 7. Deterministic fault-injection scenarios (live equivalent not run)

`tests/infrastructure/test_live_fault_injection_scenarios.py` (all pass):
1. RPC unavailable before submission → `broadcast_unknown`, reservation reserved, reconciliation required, no rebroadcast.
2. RPC unavailable immediately after submission → history reconciliation adopts txid once, confirms, reservation committed, one send call.
3. Application restart while broadcasting → stale `broadcasting` record not resent; history adoption confirms; budget committed.
4. Anchor unavailable before approval → blocked (`trust_checkpoint_stale`/blocked); no payment record or send.
5. Anchor unavailable before execution → approved payment not broadcast, reservation reserved; after anchor recovery + `verify_now`, executes exactly once.
6. Local DB restored from older backup → `STALE_LOCAL_STATE`, quarantine, critical ops blocked, evidence preserved.
7. Provider returns older checkpoint after newer observed → `ROLLBACK_DETECTED` (`checkpoint_regression`).
8. Provider returns conflicting checkpoint → conflict detection, chain verification fails, hardened startup fails closed (`trust_checkpoint_chain_invalid`/`trust_checkpoint_conflict`).
9. Recovery interrupted/restarted → pending signed request persists; second admin quorum completes only on TRUSTED; resume to NORMAL; replay rejected; evidence logs valid.

**Live testnet fault injection:** NOT RUN in M009. Local zecd endpoints 18232/18233 were not listening after the environment restart (earlier M008 real testnet payment evidence remains untouched). No live results are claimed.

## 8. Tests, demos and final verification

- Baseline M008: 1017 passed, 2 skipped.
- M009: **1059 passed, 2 skipped** (42 new tests across `test_external_anchor_provider.py` 7, `test_hardened_enforcement.py` 6, `test_recovery_auth.py` 6, `test_checkpoint_scheduler.py` 7, `test_integrity_gaps.py` 5, `test_live_fault_injection_scenarios.py` 7, `test_cli_m009.py` 4). Skips remain the POSIX-only permission test and the credential-gated live read-only testnet probe.
- All pre-existing tests remain intact (Treasury Policy v1 hash, payment state machine/idempotency/reservations, legacy+managed approvals, KMS, invoice/fraud, M007 security suite, M008 infrastructure suite).
- Demos preserved (`demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo` 11/11, `infrastructure-demo` 14/14) — final results in `evidence/test-results.txt`; M009 demo outputs saved as `evidence/security-demo-m009.json` and `evidence/infrastructure-demo-m009.json`.
- Final full pytest run: **1059 passed, 2 skipped in 181.45s**; `compileall` exit 0; all seven demos and both benchmark commands exit 0.
- New CLI commands tested: `provider health`, `checkpoint publish/inspect/verify`, `trust verify/provider-health/incidents/scheduler-status/scheduler-run-once/hardened-diagnostics/recovery ...`, `scheduler status/run-once`, `hardened-diagnostics`.

## 9. Benchmarks (measured 2026-12-15; full JSON `evidence/infrastructure-benchmark-m009.json`)

Environment: CPython 3.10.11, Windows 10 (10.0.26200), AMD64, SQLite 3.40.1. Temporary files, fake backend, loopback HTTP stubs only.

| Benchmark | Result (mean) | Notes |
| --- | ---: | --- |
| Backend `get_network_info` (3 loopback stub RPC) | 2.1848 ms (457.7 ops/s) | not real network latency |
| Backend `get_transaction_status` (2 RPC) | 1.5006 ms (666.4 ops/s) | |
| Execute → confirmed reconciliation (fake backend + SQLite, with integrity journal) | 20.8812 ms/payment | M008 earlier run measured 7.50 ms on this environment; this M009 run is slower (shared host variance / broader journaled runtime). Informational only; no performance guarantee, and no verification was weakened |
| Local checkpoint creation (file store) | 9.0319 ms (110.7 ops/s) | includes sign+fsync+pointer |
| Checkpoint verification (hash+signature) | 0.1656 ms (6,037 ops/s) | |
| Journal verification (600 versions / 300 records + live content) | 29.333 ms | O(n) explicit/periodic check |
| Integrity append (committed transaction) | 7.4676 ms/op | includes fsync transaction |
| SQLite contention 8 threads × 15 journal ops | 8.1974 ms/op, 121.99 ops/s, 0 errors | chain valid |
| Policy store open + schema verification | 1.9151 ms | |
| Payments store open | 0.7961 ms | |
| Fraud store open + verification | 1.9167 ms (521.7 ops/s) | 40×3 iterations |
| Invoice store open | 0.8959 ms (1,116.3 ops/s) | 40×3 iterations |
| TrustGate `require` NORMAL | 0.2538 ms (3,940 ops/s) | 2,000×3 iterations |
| TrustGate `require` with freshness check | 0.2880 ms (3,472 ops/s) | freshness callback overhead ~0.034 ms |
| Hardened startup verification | 28.2607 ms | chain+state+config/recovery validation |
| Scheduler verify-only cycle (no publish) | 28.0984 ms/cycle | provider health+chain+record verification+evaluate |
| Recovery log verification (100 events) | 1.3457 ms | |
| KMS registry integrity verify (151 records/entries) | 10.4237 ms | |
| Remote HTTP publish (loopback stub) | 4.8687 ms/checkpoint (205 ops/s) | loopback only, not real remote latency |

No verification step was weakened for performance; full-journal verification remains explicit/periodic/checkpoint-time rather than per-operation.

## 10. Remaining risks / limitations / not implemented

- **Independent external anchor NOT DEPLOYED/EXTERNALLY VERIFIED.** Remote HTTP provider is implemented/tested only against a loopback stub. No real independent service, credentials, object-lock/versioning configuration, or external administration attestation was provided. Hardened startup accepts provider-reported independent/immutable/retention capabilities; operators must independently verify those controls before relying on them; `external_anchor_deployed` remains false without genuine deployment/verification.
- **Hardware-backed KMS / remote/HSM signing is NOT implemented.** HTTP provider signing in tests uses a local seed supplied out-of-band; production remote signing should use a remote/HSM signer integrated behind provider/signer boundary.
- **Live testnet fault injection NOT RUN** in M009 (local zecd endpoints unavailable after environment restart; destructive live fault injection not executed). Deterministic equivalents pass. Historical M008 real testnet evidence preserved.
- **Local provider limitation remains:** not independent; rollback of both DB and anchor directory undetectable by it.
- **PaymentStore low-level store methods** are internal persistence primitives; hardened enforcement is applied at constructed services (`PaymentOrchestrator`, `PolicyStore`, `KeyManagementService`, approvals, config store, scheduler/recovery services). Direct filesystem/SQLite access is outside application-level gate enforcement (detected by record integrity/checkpoints where not recomputed).
- **KMS registry integrity / invoice links / trust config** are hash-journaled locally; an attacker who rewrites DB and recomputes local chains is detected only by an external trusted checkpoint (and only if those journal heads are included in anchored state paths; hardened runtime composition includes `keys` when configured).
- **Hardened runtime is per-process**; enforcement relies on starting the process through `start_security_runtime`/operational config. A process that never activates hardened runtime runs legacy/development behavior (explicitly visible/degraded; not a hardened deployment). There is no OS-level interlock forcing other processes to use a hardened runtime.
- SCHEDULER: overlap protection uses SQLite lease; crashed scheduler lock expires after lease timeout. No external alerting integration (only structured status file/CLI/monitoring output); no daemon supervisor/service installation included.
- Recovery CLI request/approval signing uses the local software KMS provider/unlock passphrase for administrator keys; production should use HSM/remote signer. Recovery transitions still rely on 1-2 administrator identities depending on operation; no hardware quorum attestation.
- Freshness without scheduler: hardened runtime's basic freshness (checkpoint age, verification age tracked in memory) expires after `max_verification_age_seconds` until `verify_now`/scheduler runs; automatic background verification requires deploying scheduler.
- `create_approval` direct legacy path in hardened NORMAL is gated by runtime state/freshness but uses caller-supplied issuer/approver keys; managed production should use KMS-signed approvals (`create_managed_approval`).
- No production readiness, no third-party audit, no unverified NU8 claims.

## 11. Final assessment

Milestone 009 is **complete for the locally implementable and testable scope**: provider architecture (local/fake/HTTP remote client), explicit security profiles with mandatory hardened TrustGate and bypass prevention, authenticated role-bound quorum recovery with replay protection, scheduler/freshness/monitoring, remaining integrity gaps, deterministic fault scenarios, CLI, documentation and benchmarks. **Independent external trust anchoring is not deployed or externally verified**, and **live testnet fault injection was not run**; these are reported accurately as not deployed/not executed rather than claimed complete.
