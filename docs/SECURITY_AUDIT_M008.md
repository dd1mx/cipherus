# CIPHERUS Security Audit — Milestone 008

Date: 2026-12-15 (UTC sources/live checks: 2026-12-14/15 UTC)
Scope: Zcash Infrastructure Assessment, External Trust Anchor, Financial Record Integrity, rollback
detection, trust-failure recovery, CLI/demo and regression verification.
Assurance statement: internal engineering implementation and deterministic tests. **Not** an independent
third-party audit, **not** production readiness, **not** HSM/hardware security, and **no** unverified NU8
compatibility claim. Independent external trust anchoring is **NOT DEPLOYED**.

## 1. Executive summary

- **Backend:** preserved and upgraded the existing loopback `zecd` integration with a capability-based
  backend abstraction (`cipherus/zcash_backend.py`: `ZcashBackend`, `ZecdBackend`). Selected because
  `zecd v0.12.0-rc2` is the only wallet in the environment with an explicit NU8 testnet release note and
  a live verified connection (`/zecd:0.12.0-rc2/`, `chain=test`, `protocolversion=170200`); see
  `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md` for the evidence matrix and UNKNOWN entries.
- **Real testnet validation:** a real shielded A→B testnet payment through the new backend + policy +
  approvals + `PaymentOrchestrator` succeeded: amount 10,000 zats, fee 10,000 zats, Ironwood pool, txid
  `4980b679f83a5b99b9bca6c5fb1166e8203569b8fe8b70a450ac96315aa4fe86`, block `4,745,943`, confirmed.
  Evidence: `evidence/testnet-m008-backend-validation.json` (no secrets). Lost-RPC/live-restart fault
  injection against real zecd was not performed; those are covered with deterministic fakes.
- **External trust anchor:** implemented signed, canonical, monotonic, hash-chained checkpoints
  (`trust_checkpoint.py`, provider interface, local development file provider, evaluation outcomes,
  checkpoint chain/regression detection). **Only a local development provider is implemented** and is
  explicitly reported as `independent_trust_anchor=false`, `immutable_storage=false`,
  `rollback_protected=false`; an independently administered external provider/HSM-backed signer is
  **NOT DEPLOYED**.
- **Financial record integrity:** implemented a shared append-only, versioned, hash-chained record
  integrity journal (`record_integrity.py`) integrated transactionally into payments, treasury policies,
  policy decisions, budget reservations, invoice records, and fraud assessments/models. KMS security
  state continues to use its existing append-only hash-chained audit log (not duplicated) and is anchored
  in checkpoints by count/head hash.
- **Rollback detection:** detects restored old payments/policy/KMS DBs, whole-state restoration,
  audit-tail deletion, recomputed local hashes/chains, stale/older checkpoints (with remembered
  high-water mark), wrong-application/network checkpoints and corrupted/replaced checkpoint files.
  Explicitly tests and documents the limitation that the local development anchor cannot detect rollback
  when the attacker restores both the DB and the anchor directory.
- **Recovery:** trust states `NORMAL / DEGRADED / TRUST_VERIFICATION_REQUIRED / QUARANTINED /
  RECOVERY_PENDING / RECOVERED`, fail-closed `TrustGate` wired optionally into
  `PaymentOrchestrator`/`PolicyStore`/`KeyManagementService`, explicit authorized recovery with
  append-only hash-chained recovery log. Read-only audit remains available; ambiguous financial outcomes
  are never auto-repaired.
- **Tests:** added 68 infrastructure tests in `tests/infrastructure/` (67 pass + 1 live-testnet test
  skipped when RPC credentials are absent). Final suite: **1017 passed, 2 skipped** (pre-M008 baseline:
  950 passed, 1 skipped; all pre-existing tests kept). Policy v1 hash remains
  `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`; payment state machine,
  reservation accounting, legacy/managed approval compatibility, idempotency and existing evidence remain
  intact.
- **Demo:** `python -m cipherus infrastructure-demo` reports **14/14 explicit PASS** in isolated temporary
  storage with a deterministic fake backend and the local development anchor (explicitly labelled not
  independent).

## 2. Findings addressed during M008

No CRITICAL or HIGH severity vulnerability was identified in the new M008 code under the documented trust
boundaries. The following genuine implementation defects were found by the new tests and fixed:

### F-01 — MEDIUM — Concurrent trust failures could downgrade `QUARANTINED` to `TRUST_VERIFICATION_REQUIRED`

- **Location:** `cipherus/trust_recovery.py` (`TrustStateManager.record_trust_failure`).
- **Problem:** the target state was computed from a stale read outside the state transaction. Under a
  concurrent `ANCHOR_UNAVAILABLE` + `ROLLBACK_DETECTED` race, the weaker `TRUST_VERIFICATION_REQUIRED`
  transition could commit after quarantine, weakening blocking semantics (both states block critical
  operations, but quarantine is the stronger incident state).
- **Fix:** state decision now happens inside one `BEGIN IMMEDIATE` transaction; quarantine/recovery
  pending can never be downgraded to a weaker state by a concurrent failure.
- **Test:** `tests/infrastructure/test_trust_anchor_concurrency.py::test_concurrent_trust_failures_serialize_recovery_state_and_events`.

### F-02 — MEDIUM — Backend `unsupported_capability` was treated as an ambiguous broadcast instead of a definite pre-send refusal

- **Location:** `cipherus/payments.py` (`DEFINITE_SEND_REJECTION_CODES`), new capability checks in
  `cipherus/zcash_backend.py`.
- **Problem:** capability checks intentionally happen before any wallet send, but `unsupported_capability`
  was not classified as a definite rejection. The orchestrator therefore marked a never-sent payment
  `broadcast_unknown` and held budget until manual reconciliation instead of failing it definitely.
- **Fix:** added `unsupported_capability` to `DEFINITE_SEND_REJECTION_CODES` (alongside `wrong_network`,
  `sending_disabled`, `unsupported_network`); no send occurs, payment becomes `failed`, reservation is
  released.
- **Tests:** `tests/infrastructure/test_zcash_testnet_integration.py::test_network_mismatch_and_capability_downgrade_fail_closed_before_broadcast`,
  `tests/infrastructure/test_zcash_capabilities.py`.

### F-03 — LOW/MEDIUM — Local anchor concurrent publication on Windows and unstructured publication errors

- **Location:** `cipherus/local_anchor_provider.py`, `cipherus/trust_checkpoint.py`.
- **Problem:** (a) concurrent readers/publishers could hit transient `PermissionError` during Windows
  atomic `latest.json` replacement; (b) missing/invalid checkpoint fields raised raw `KeyError`/
  `TrustCheckpointError` instead of provider `TrustAnchorError`; (c) timestamp regression was not
  rejected at publication.
- **Fix:** retry with bounded timeout for replace/read sharing violations on Windows; temp cleanup on
  failure; provider wraps checkpoint construction errors in `TrustAnchorError`; publication rejects
  timestamps older than latest; missing required fields produce structured `invalid_checkpoint_format`.
- **Tests:** `tests/infrastructure/test_trust_anchor_concurrency.py`, `test_checkpoint_chain.py`.

Earlier M007 findings remain fixed; no M007 test was removed or weakened.

## 3. Backend capability and contract coverage

- Contract: `get_capabilities`, `get_network_info`, `get_balance`, `validate_address`,
  `send_shielded_payment`, `get_transaction_status`, `get_transaction_history`,
  `get_transaction_details`, `get_block_height`, `get_confirmations`, plus legacy aliases for
  `PaymentOrchestrator`.
- Explicit network (`zcash-testnet`, chain must be `test`), explicit shielded/transparent/orchard/sapling
  capabilities; Ironwood reported **UNKNOWN** (adapter cannot force pool selection); `fee_reporting=false`;
  no silent downgrade to transparent/unsupported formats.
- Strict response validation: canonical 64-lowercase-hex txids, matching status txid, integer
  confirmations (booleans rejected), block height/hash/chain tip validation, history entry type checks,
  balance field checks, address validation errors as explicit invalid result.
- Structured errors (`ZcashBackendError` subclass of `ZecdAdapterError`, preserving payment definite/
  ambiguous semantics); timeouts/transport failures mapped; no credentials in outputs/evidence.
- Existing adapter hardening retained: loopback-only RPC URL, testnet assertion, transparent recipient
  refusal, send opt-in, memo 512-byte limit, exact decimal ZEC↔zats conversion.

## 4. Trust anchor implementation status

| Capability | Status |
| --- | --- |
| Checkpoint format, canonical hash/domain separation, Ed25519 signature, immutable id | Implemented & tested |
| Provider interface + capabilities | Implemented |
| Local development file provider | Implemented; explicitly NOT independent (same host/trust domain) |
| Monotonic sequence, previous-hash chain, chain verification | Implemented & tested |
| Evaluation outcomes `TRUSTED / STALE_LOCAL_STATE / CHECKPOINT_MISMATCH / ROLLBACK_DETECTED / ANCHOR_UNAVAILABLE / VERIFICATION_FAILED` | Implemented & tested |
| Checkpoint includes audit count/head, policy id/version/hash, journal heads; contains only hashes/counts/ids | Implemented & tested |
| Detection of older local state, audit head changes, policy rollback, checkpoint replacement/regression, wrong app/network, invalid signature/hash | Implemented & tested |
| Concurrent publication/verification | Tested (8-thread-style contention and 5-thread publish/read tests) |
| Independent external provider (remote immutable storage/transparency log/remote signer/HSM) | **NOT DEPLOYED** (interface ready; no unverified integration faked) |
| Independent rollback protection against attacker controlling both DB and anchor | **NOT DEPLOYED**; local provider limitation explicitly tested |
| Automatic periodic checkpoint scheduler / external monitoring | Deferred (explicit/caller-driven checkpointing) |

## 5. Financial record integrity coverage

| Record type | Versions created | Verification / tamper detection |
| --- | --- | --- |
| `PAYMENT` | approved, broadcasting claim, broadcast, unknown, reviewed-approved, failed/expired, confirmation updates, confirmed | Content/version/journal chain; tampering row or deleting journal evidence detected; concurrent payments valid |
| `TREASURY_POLICY` | each policy version append | Tampered policy row detected; journal append-only triggers verified by startup schema check |
| `POLICY_DECISION` | each decision insert | Tampered decision row detected |
| `BUDGET_RESERVATION` | reserved, committed, released (idempotent no-op appends nothing) | Amount/status tamper detected; invalid transition appends nothing; concurrent reservations valid |
| `INVOICE_RECORD` | creation, assessment update, intent link, retention tombstone | Live record tamper/deletion detected; tombstone distinguishes legitimate purge |
| `FRAUD_ASSESSMENT`, `FRAUD_MODEL` | creation/registration | Tamper/deletion detected; non-monetary float canonicalization deterministic; no raw context stored |
| KMS registry/lifecycle | Existing append-only hash-chained audit events; schema triggers verified | Audit count/head anchored in checkpoint; per-row KMS registry DML remains residual |

Mechanism properties: canonical sorted-key JSON, domain separation by record type, no floating-point
monetary values, exact integer zatoshis, per-record previous-version chain, per-database journal hash
chain, `UNIQUE(record_type, record_id, record_version)`, append-only triggers, atomic with the business
write, idempotent for unchanged content.

Residual boundaries are documented in `docs/FINANCIAL_RECORD_INTEGRITY.md`: local hash recomputation is
detectable only with a trusted external checkpoint; satellite invoice duplicate-link rows/KMS registry
rows are not individually hash-chained; verification is explicit/full-journal (not every business read).

## 6. Rollback / tamper scenarios tested

Tests in `tests/infrastructure/test_rollback_detection.py`, `test_record_integrity.py`,
`test_reservation_integrity.py`, `test_payment_integrity.py`, `test_trust_anchor.py`, `test_checkpoint_chain.py`:

1. Create trusted checkpoint; modify local financial record; recompute all local hashes/chains → local
   verify can pass, trusted checkpoint evaluation returns `CHECKPOINT_MISMATCH` (`journal_head_mismatch`/
   `journal_history_mismatch`) — the trusted anchor is what catches it.
2. Modify payment/reservation/policy/invoice/fraud row without journal recomputation →
   `record_content_mismatch`; `evaluate_trust` also reports `record_integrity_failure` and
   `trust status --enforce` quarantines.
3. Restore older payments DB only → `STALE_LOCAL_STATE` (`journal_stale`).
4. Restore older policy DB/policy version → `ROLLBACK_DETECTED` (`policy_rollback`/`journal_stale`).
5. Restore older KMS audit chain / delete recent audit events → `ROLLBACK_DETECTED` (`audit_rollback`/
   history mismatch).
6. Restore all local DBs to older snapshot → `ROLLBACK_DETECTED`.
7. Present older/stale checkpoint after a newer sequence was observed → `ROLLBACK_DETECTED`
   (`checkpoint_regression`); replace checkpoint at same sequence with another signed checkpoint →
   `CHECKPOINT_MISMATCH` (`checkpoint_replaced`).
8. Present checkpoint from another application/network or signed by another key → `CHECKPOINT_MISMATCH`
   or `VERIFICATION_FAILED`.
9. Broken chain (gap, duplicate sequence, broken previous hash, empty chain) → chain verification fails.
10. Local provider limitation: restore both DB copies and anchor directory → `TRUSTED`; explicitly
    documented as NOT independent rollback protection.
11. Tampered checkpoint file / corrupt latest pointer / wrong anchor config or signing key → structured
    error, fail closed.
12. Concurrent checkpoint publication and journal writes remain contiguous/valid.

## 7. Recovery behavior summary

- States and allowed operations are defined in `cipherus/trust_recovery.py` and
  `docs/RECOVERY_PROCEDURES.md`. Reads/audit/reconcile remain available; new approvals/executions,
  policy changes and key admin/signing require `NORMAL`.
- `record_trust_failure`: `ANCHOR_UNAVAILABLE` → `TRUST_VERIFICATION_REQUIRED`; rollback/mismatch/
  integrity/verification failure → `QUARANTINED`; never auto-clears and cannot downgrade quarantine.
- `begin_recovery` requires authorized admin, non-empty reason, checkpoint id (+ optional sequence) and
  allowed prior state → `RECOVERY_PENDING`; `complete_recovery` only accepts verification outcome
  `TRUSTED` → `RECOVERED`; `resume` → `NORMAL`.
- Recovery log is append-only, hash-chained and tamper-evident; records actor, reason, previous/new
  state, checkpoint ref, affected records/stores. Existing evidence is never erased by recovery.
- End-to-end test: rollback → quarantine (blocked approval) → begin recovery → restore cp2 backups →
  verify TRUSTED → complete → resume → new payment confirmed; recovery evidence chain valid.
- Gate integration tests cover orchestrator, PolicyStore, KeyManagementService; `payment.reconcile`
  remains permitted while quarantined.

## 8. Real testnet result

See `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md` §4 and `evidence/testnet-m008-backend-validation.json`:

- Backend `/zecd:0.12.0-rc2/`, testnet chain, protocol version 170200.
- Policy-gated real shielded A→B payment, 10,000 zats + 10,000 fee, memo `INV-M008-REAL-1`,
  `REQUIRE_APPROVAL` decision with 2 approvals; broadcast once via `PaymentOrchestrator` + `ZecdBackend`.
- txid `4980b679f83a5b99b9bca6c5fb1166e8203569b8fe8b70a450ac96315aa4fe86`, block `4,745,943`,
  block hash `00000385254329d221225b2b19f0ac33653535fbabe54d4dd2d847ce05ba8b5b`, pool `ironwood`,
  confirmed (1 confirmation at snapshot). Wallet B observed the tx as pending/0 confirmations at snapshot.
- Not performed live: fault-injected lost RPC response, wallet restart; covered deterministically with
  fakes and documented as such. No secrets appear in evidence.

## 9. Tests added (68 collected / 67 pass + 1 skip by default)

| File | Tests | Focus |
| --- | ---: | --- |
| `test_zcash_backend_contract.py` | 7 | ZecdBackend capabilities/network/balance/address/send/txid/status/history/details/timeouts/aliases |
| `test_zcash_capabilities.py` | 5 | Capability checks before operations, transparent/shielded matrix, network mismatch, structured errors |
| `test_zcash_testnet_integration.py` | 4 | Lost response/reconciliation, duplicate prevention, confirmation mismatch, network/capability fail-closed; 1 live read-only testnet probe skipped without RPC credentials |
| `test_trust_anchor.py` | 8 | Checkpoint format/privacy, local provider capabilities/config/corruption, invalid checkpoints, outcomes, record verification |
| `test_checkpoint_chain.py` | 5 | Monotonic chain, broken chains, older checkpoint substitution, invalid publication, concurrent publish |
| `test_rollback_detection.py` | 7 | Recomputed local chain, DB/policy/KMS/full rollback, stale/foreign/network checkpoint, local anchor limitation |
| `test_record_integrity.py` | 7 | Envelope/version/journal mechanics, tampering, tombstones, append-only triggers, reordering, canonical floats, interleaving |
| `test_payment_integrity.py` | 5 | Payment lifecycle versions, tamper/missing evidence, retry/ambiguous versions, concurrent payments, invalid transitions |
| `test_reservation_integrity.py` | 6 | Policy/decision/reservation versions, release/commit idempotency, tamper/deleted journal, schema trigger verification, concurrent reservations |
| `test_financial_recovery.py` | 5 | State policy matrix, authorization/transitions, gate on orchestrator/policy/KMS, end-to-end rollback/quarantine/recovery |
| `test_trust_anchor_concurrency.py` | 4 | Concurrent publish/evaluate, failed publish lock release/timestamp regression, concurrent journal appends, concurrent trust failures |
| `test_cli_infrastructure.py` | 5 | CLI info/demo/bench, trust status/create/verify/chain/inspect/records, integrity verify/inspect, rollback+enforce, tampered checkpoint |

Supporting helpers: `tests/infrastructure/helpers.py`, `tests/infrastructure/__init__.py`.
Existing M007 security suite (137 tests) and all prior tests remain intact.

## 10. Performance (measured locally, 2026-12-15)

Full output: `evidence/infrastructure-benchmark-m008.json` (`python -m cipherus infrastructure-bench`).
Environment: CPython 3.10.11, Windows 10 (10.0.26200), AMD64 Intel64 Family 6 Model 141, SQLite 3.40.1.
All measurements use temporary storage/synthetic data/loopback stub RPC; not production guarantees.

| Benchmark | Iterations / repeats | Mean latency | Throughput / result |
| --- | ---: | ---: | ---: |
| Backend `get_network_info` (3 loopback stub HTTP RPC calls) | 30 × 3 | 2.1266 ms | 470.2 ops/s |
| Backend `get_transaction_status` (2 RPC calls) | 30 × 3 | 1.3426 ms | 744.8 ops/s |
| Backend `get_balance` (3 RPC calls) | 30 × 3 | 1.9444 ms | 514.3 ops/s |
| Payment execute → confirmed reconciliation (fake backend + SQLite) | 40 × 1 | 7.5000 ms | 133.3 ops/s |
| Checkpoint creation (local file provider, sign + fsync + pointer) | 30 × 1 | 3.8514 ms | 259.6 ops/s |
| Checkpoint verification (hash + Ed25519) | 500 × 3 | 0.1513 ms | 6,610 ops/s |
| Full journal verification (600 versions / 300 records + live content) | 10 × 3 | 36.5421 ms | 27.4 ops/s |
| Integrity append (one committed transaction incl. journal) | 300 × 1 | 3.7879 ms | 264.0 ops/s |
| SQLite contention: 8 threads × 15 committed journal ops | 120 ops total | 4.5643 ms/op | 219.1 ops/s, 0 errors, chain valid |
| PolicyStore open with schema/trigger verification | 40 × 3 | 3.8949 ms | 256.8 ops/s |
| Payments store open | 40 × 3 | 1.6363 ms | 611.2 ops/s |
| Fraud store open with schema verification | 40 × 3 | 3.2127 ms | 311.3 ops/s |
| Invoice store open | 40 × 3 | 1.3695 ms | 730.2 ops/s |

Notes: loopback measurements exclude real network latency; local file checks benchmarking includes fsync
cost on this machine. Full journal verification is linear in journal size and is intended for explicit/
periodic/checkpoint checks, not every operation (no full-table hashing on every application read/write).

## 11. Remaining limitations, deferred features and NOT DEPLOYED items

- **Independent external trust anchor:** NOT DEPLOYED. Only local development file provider exists;
  test explicitly demonstrates it cannot detect rollback when DB and anchor are both rolled back.
- **Hardware-backed signing/HSM/remote signer:** not implemented; no hardware security claimed.
- **Periodic checkpoint scheduler/daemon & external monitoring:** deferred (explicit CLI/API checkpointing).
- **Per-row KMS registry integrity:** relies on existing audit chain + checkpoint; registry DML rows are
  not separately hash-chained. Direct local DB rewrite remains within the local threat model boundary.
- **Satellite tables:** `invoice_duplicate_matches` rows are not individually journaled (main invoice
  record is). Fraud assessment row content includes all JSON fields; no raw context stored.
- **Trust gate is opt-in:** existing constructors/tests without `trust_gate` retain previous behavior;
  embedders/CLI operators must wire the gate and call `record_trust_failure`/`--enforce` for fail-closed
  automatic blocking. `evaluate_trust` itself does not mutate trust state.
- **Record verification cost:** full journal verification for `evaluate_trust`/status is O(journal size);
  incremental caching/periodic verification policy is not implemented.
- **Live testnet fault injection/restart:** not performed against running wallets; covered by fake-backend
  tests. Wallet B confirmation lag in the snapshot is reported as observed (pending/0 conf).
- **Zcash protocol scope:** only shielded testnet sends/reads used by the adapter; no transparent, PQ
  (`tutest`), migration, or mainnet operations. NU8 status of other components marked UNKNOWN where not
  verified. zecd v0.12.0-rc2 is a prerelease dependent on unreleased libraries per its release notes.
- **Recovery CLI wrappers:** recovery begin/complete/resume are Python API (`TrustStateManager`) with
  configured allowed admin identities; unauthenticated CLI shortcuts were deliberately not added.
- **Production readiness:** not claimed; this remains a testnet feasibility spike.

## 12. Files created / modified (summary)

Created (production): `cipherus/zcash_backend.py`, `cipherus/trust_checkpoint.py`,
`cipherus/trust_anchor_provider.py`, `cipherus/local_anchor_provider.py`, `cipherus/trust_anchor.py`,
`cipherus/trust_recovery.py`, `cipherus/record_integrity.py`, `cipherus/infrastructure_lab.py`,
`cipherus/infrastructure_bench.py`.

Created (tests): `tests/infrastructure/` package (12 test files + `helpers.py` + `__init__.py`).

Created (docs): `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md`, `docs/TRUST_ANCHOR_ARCHITECTURE.md`,
`docs/FINANCIAL_RECORD_INTEGRITY.md`, `docs/RECOVERY_PROCEDURES.md`, `docs/SECURITY_AUDIT_M008.md`.

Modified: `cipherus/zcash_zecd.py` (network info RPC, strict status/blockhash confirmation validation),
`cipherus/payments.py` (definite `unsupported_capability` classification, optional trust gate, record
integrity journal + verification, testnet validation smoothness), `cipherus/policy_store.py`
(policy/decision/reservation journal + verification + optional trust gate), `cipherus/invoice_store.py`
(invoice journal + tombstones + verification), `cipherus/fraud_store.py` (fraud journal + verification),
`cipherus/key_management.py` (optional trust gate), `cipherus/cli.py` (infrastructure/trust/integrity
commands), README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH, `evidence/test-results.txt` (M008 final
section appended).

New evidence: `evidence/testnet-m008-backend-validation.json`, `evidence/infrastructure-demo-m008.json`,
`evidence/infrastructure-benchmark-m008.json`. Existing M001–M007 evidence files were not overwritten;
runtime `.state` was not touched by tests/demos.
