# CIPHERUS Security Audit — Milestone 007

Date: 2026-12-15
Scope: this repository's local Python implementation, SQLite stores, key files, model artifacts, CLI and
offline demos. Environment: Windows 10 (10.0.26200), CPython 3.10.11, SQLite 3.40.1, virtualenv in `.venv`.
Nature of work: internal, deterministic security audit and fault-injection exercise performed by the
implementation team. **This is not an independent third-party penetration test, not a cryptographic
certification, and not an HSM/hardware security evaluation.**

Related documents:

- `docs/THREAT_MODEL.md` — assets, actors, trust boundaries, attack surfaces, assumptions.
- `docs/SECURITY_INVARIANTS.md` — FIN/APP/PRV/PERS invariants mapped to enforcing code and tests.

## 1. Executive summary

- Pre-existing verification baseline was **813 passed, 1 skipped** (the skipped test is a POSIX-only file
  permission check on Windows). After Milestone 007: **950 passed, 1 skipped** — all pre-existing tests
  were kept, none deleted or weakened.
- Added a deterministic security/fault-injection suite under `tests/security/` (137 collected tests) and
  `python -m cipherus security-demo` (11 explicit PASS/FAIL scenarios; exits nonzero on any failure).
- Fixed **6 genuine findings** (3 MEDIUM, 3 LOW; no CRITICAL/HIGH findings in the audited local code):
  1. Malformed wallet txids could be recorded as broadcast / accepted in history.
  2. Confirmation responses not bound to the payment txid (or non-integer confirmations) could confirm
     the wrong payment.
  3. Security-critical SQLite DDL (append-only triggers, partial unique indexes, expected table columns)
     was not verified at startup, so a replaced/weakened schema was used silently.
  4. Direct `PaymentStore.mark_broadcast` calls could transition `approved`/`failed`/`expired` records
     to `broadcast` without the atomic broadcast claim.
  5. Deeply nested JSON raised an uncaught `RecursionError` in invoice ingestion/parsing instead of an
     explicit `invalid_json` rejection.
  6. Unexpected non-adapter wallet exceptions during status/history calls escaped as raw exceptions
     instead of structured fail-safe `PaymentError`s.
- All 11 `security-demo` scenarios pass: valid fake payment, duplicate payment, invalid approval,
  ambiguous broadcast, safe reconciliation, policy bypass attempt, revoked key attempt, malformed invoice,
  corrupted fraud model, audit integrity, no secret leakage.
- Compatibility preserved: `TreasuryPolicy` schema/v1 policy hash
  `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`, Payment Intent canonicalization and
  approval domains/v1/v2 behavior are unchanged; legacy and managed approval tests still pass.
- Security level remains `software_encrypted_local` / `hardware_backed=false`; no HSM/hardware claim is made.

## 2. Methodology

1. Reviewed code paths and SQLite schemas for payment execution/reconciliation, policy decisions and
   reservations, approvals (legacy/wire v1/v2 and managed), KMS provider/store/rotation/revocation,
   invoice ingestion/parsing/verification/duplicates/risk, fraud features/model/load/fusion/store, CLI
   output and error handling.
2. Built deterministic fakes (`FaultyWallet`, thread events, multiprocessing spawn with barrier, full-disk
   `PRAGMA max_page_count`, corrupted files, canary secrets) so failures are reproducible without network,
   sleep-based races, real wallets, real credentials or real funds.
3. Wrote adversarial tests first where practical, ran them, fixed only genuine findings with minimal
   changes, and re-ran the complete regression suite.
4. Recorded residual risks as tests where they represent an intentional trust boundary (e.g., local DML
   tampering, stale database copies) rather than hiding them.

Commands:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pytest tests\security -q
.\.venv\Scripts\python.exe -m cipherus demo
.\.venv\Scripts\python.exe -m cipherus policy-demo
.\.venv\Scripts\python.exe -m cipherus invoice-demo
.\.venv\Scripts\python.exe -m cipherus fraud-demo
.\.venv\Scripts\python.exe -m cipherus keys-demo
.\.venv\Scripts\python.exe -m cipherus security-demo
.\.venv\Scripts\python.exe -m cipherus.security_bench
```

## 3. Findings and fixes

Severity follows `docs/THREAT_MODEL.md`. No CRITICAL or HIGH findings were identified in the audited local
code under the stated trust boundaries. The findings below were genuine defects found during the audit and
were fixed with regression tests.

### F-01 — MEDIUM — Malformed wallet txid could enter the payment record as a known broadcast

- **Location:** `cipherus/payments.py` (`PaymentOrchestrator.execute`, `PaymentStore.mark_broadcast`,
  `PaymentOrchestrator._find_in_history`).
- **Problem:** Values returned by `send_shielded` or supplied directly to `mark_broadcast` were stored
  without canonical txid validation; history matching could also accept non-hex/empty-like txids. A
  malformed identifier could be treated as definitive broadcast evidence, blocking safe reconciliation or
  enabling invalid state.
- **Fix:** Added `_is_canonical_txid` (exactly 64 lowercase hex characters). `mark_broadcast` validates and
  raises `PaymentError("invalid_txid")`; `execute` treats a malformed returned txid as an ambiguous outcome
  (`mark_unknown` + `PaymentError("broadcast_outcome_unknown")`), never records it and never resends;
  history entries with malformed txids are ignored.
- **Regression tests:** `tests/security/test_payment_faults.py::test_malformed_wallet_txid_is_unknown_never_recorded_as_broadcast`,
  `::test_payment_store_rejects_invalid_txid_and_unclaimed_transitions`,
  `::test_unrelated_or_ambiguous_history_is_never_treated_as_success`.

### F-02 — MEDIUM — Inconsistent wallet confirmation data could confirm the wrong payment

- **Location:** `cipherus/payments.py` (`PaymentOrchestrator._refresh`).
- **Problem:** Status responses were not required to reference the payment's txid; non-integer
  confirmations could be coerced or cause type errors; block hash/height were stored without validation.
  A faulty/malicious wallet could confirm a payment with another transaction's status or malformed data,
  committing budget incorrectly.
- **Fix:** `_refresh` rejects a status txid that differs from the record (`PaymentError("status_mismatch")`),
  requires the txid on non-negative confirmation responses (`invalid_wallet_response`), requires
  `type(confirmations) is int` (booleans/floats/strings rejected), validates optional block height
  (non-negative int) and block hash (canonical 64-hex). Expired status responses (`confirmations < 0`,
  no txid) keep the existing expiry path.
- **Regression tests:** `test_payment_faults.py::test_inconsistent_confirmation_lookup_never_confirms_or_commits`,
  `::test_malformed_confirmation_data_is_rejected_safely`,
  `::test_wallet_status_temporarily_unavailable_preserves_broadcast_state`.

### F-03 — MEDIUM — Tampered/weakened SQLite DDL was not verified at startup

- **Location:** new `cipherus/schema_integrity.py`; wired into `cipherus/policy_store.py`,
  `cipherus/fraud_store.py`, `cipherus/key_store.py`.
- **Problem:** Append-only triggers and partial unique indexes were created with `IF NOT EXISTS`, and
  opening a store did not verify that existing triggers/indexes matched the expected definitions or that
  table columns matched the expected schema. An attacker or faulty migration that replaced a trigger with
  a no-op, downgraded a unique index to non-unique, or left a partial/extra-column schema would be used
  silently.
- **Fix:** `verify_schema_objects(conn, _SCHEMA, error_cls)` parses expected `CREATE TABLE` column lists,
  `CREATE TRIGGER ... END;` and `CREATE UNIQUE INDEX ...;` definitions from each store's own `_SCHEMA`,
  normalizes whitespace/`IF NOT EXISTS` (which SQLite omits in `sqlite_master`), and compares them to the
  live database. It also verifies expected table columns exactly. Stores call it in `__init__` and expose
  `verify_schema()` for long-running processes. Removed triggers/indexes are recreated by
  `CREATE ... IF NOT EXISTS` when data permits; replaced definitions or mismatched columns raise
  `schema_integrity_error` (`PolicyError`, `FraudStoreError`, `KeyStoreError`). A missing unique index with
  duplicate rows fails loudly instead of silently repairing.
- **Regression tests:** `tests/security/test_sqlite_integrity.py::test_policy_store_detects_replaced_append_only_trigger`,
  `::test_fraud_store_detects_replaced_trigger_and_missing_trigger_is_restored`,
  `::test_key_store_detects_replaced_trigger_and_weakened_unique_index`,
  `::test_partial_migration_or_unexpected_schema_columns_fail_closed`,
  `::test_missing_unique_index_with_duplicate_rows_fails_loudly_instead_of_silently_repairing`.

### F-04 — MEDIUM — `mark_broadcast` allowed unclaimed transitions into `broadcast`

- **Location:** `cipherus/payments.py` (`PaymentStore.mark_broadcast`).
- **Problem:** Direct store calls could change an `approved`, `failed`, or `expired` record (with no txid)
  into `broadcast`, bypassing the atomic `claim_broadcast` ownership protocol and the state machine.
- **Fix:** `mark_broadcast` now accepts a new txid only when the record is `broadcasting` (after the atomic
  claim) or already `broadcast_unknown`/`broadcast` (reconciliation). `confirmed` remains idempotent; other
  states raise `PaymentError("invalid_transition")`.
- **Regression tests:** `test_payment_faults.py::test_payment_store_rejects_invalid_txid_and_unclaimed_transitions`.

### F-05 — LOW — Deeply nested JSON caused uncaught `RecursionError` in invoice ingestion/parsing

- **Location:** `cipherus/invoice_ingestion.py` (`ingest_bytes`), `cipherus/invoice_parser.py`
  (`_parse_json_invoice`).
- **Problem:** JSON-looking input with ~2000 nesting levels raised `RecursionError` from `json.loads`
  during ingestion (and would do so in the parser), escaping as an uncontrolled exception instead of an
  explicit input rejection.
- **Fix:** Ingestion catches `RecursionError` alongside `JSONDecodeError` and defers to the parser; the
  parser maps `RecursionError` to `InvoiceParseError("invalid_json", "malformed JSON invoice: nesting depth
  exceeds the supported limit")`. Malformed/ambiguous JSON (duplicate keys, `NaN`/`Infinity`, non-object,
  broken syntax) continues to fail with `invalid_json`.
- **Regression tests:** `tests/security/test_invoice_adversarial.py::test_malformed_or_ambiguous_json_is_rejected_with_explicit_error`,
  `::test_duplicate_json_keys_cannot_override_invoice_fields`,
  `::test_oversized_deeply_structured_and_binary_inputs_are_rejected_without_memory_blowup`.

### F-06 — LOW — Unexpected non-adapter wallet exceptions escaped as raw exceptions

- **Location:** `cipherus/payments.py` (`PaymentOrchestrator._refresh`, `_find_in_history`).
- **Problem:** Only `ZecdAdapterError` was translated to structured errors. A buggy adapter/wallet raising
  `TimeoutError`, `RuntimeError`, etc. during status/reconciliation escaped raw, bypassing callers' error
  handling (e.g., `wait_for_settlement` transient-error handling). State was not corrupted, but the
  contract "fail safely with structured errors" was not met.
- **Fix:** Non-adapter exceptions from `transaction_status` map to `PaymentError("status_unavailable")` and
  from `list_transactions` to `PaymentError("reconciliation_unavailable")`, preserving payment record and
  budget reservation.
- **Regression tests:** `test_payment_faults.py::test_unexpected_non_adapter_wallet_exceptions_become_structured_errors`;
  `tests/security/test_recovery.py::test_status_unavailable_then_recovered_does_not_lose_broadcast_or_reservation`.

## 4. Test coverage overview

`tests/security/` (137 collected tests):

| File | Tests | Focus |
| --- | ---: | --- |
| `test_payment_faults.py` | 34 | Payment execution fault injection, broadcast/status/history failures, state transition matrix |
| `test_policy_bypass.py` | 14 | Policy/approval bypass attempts, replay, threshold/role/decision binding, managed enforcement, legacy mode boundaries |
| `test_concurrency.py` | 14 | Thread races (execute, budget, reservations, approvals, rotation/revocation, policy updates, invoices, fraud) and process-level budget race via multiprocessing spawn |
| `test_sqlite_integrity.py` | 15 | Trigger/index/column tamper detection, append-only checks, audit reorder/delete/truncate/recompute, DML residual risks, lock/disk-full/process-kill/corruption |
| `test_key_attacks.py` | 12 | Wrong passphrase, envelope swaps/AAD rewrite/tamper, planted plaintext, missing material, metadata tampering, cross-provider handles, revoked/suspended/expired/retired keys, actor authorization, forgery, secret audit |
| `test_invoice_adversarial.py` | 21 | Malformed/duplicate/NaN/deep JSON, oversize, traversal, encrypted PDF/polyglot, unsigned/forged/tampered signatures, address/network substitution, prompt injection/HTML text, conflicting instructions, financial inconsistencies |
| `test_fraud_adversarial.py` | 11 | Bit-flipped artifact, recomputed internal hash vs metadata checksum, path traversal in metadata, malformed/oversized artifact/model params, invalid feature inputs, fail-safe fusion, persistence privacy and append-only |
| `test_secret_leakage.py` | 4 | Canary passphrase/private key/message scans across files, DB, envelopes, API outputs, exception text, CLI logs; demo/help output checks |
| `test_recovery.py` | 9 | Restart after approval/broadcast/crash-after-claim/unknown outcome/status unavailable/policy supersession, kill mid-transaction, invoice/fraud/KMS persistence and audit checkpoint |
| `test_security_demo.py` | 3 | 11 explicit PASS scenarios, canary redaction, nonzero exit on injected failure, benchmark CLI contract |

Reusable helpers: `tests/security/fault_injection.py` (deterministic wallet, step clock, policy stack),
`tests/security/process_workers.py` (spawn worker), `tests/security/__init__.py`.

Security demo (`python -m cipherus security-demo`, also saved as `evidence/security-demo-m007.json`):
**11 passed, 0 failed**; `ok=true`; `security_level=software_encrypted_local`; `hardware_backed=false`;
`network="none (local fake wallet only)"`.

## 5. Residual risks (not fixed in M007)

These are documented boundaries, tested where practical so they remain visible:

1. **Mutable local business data without per-row tamper-evidence.** `payments`, `budget_reservations`,
   `invoice_records`, `fraud_assessments` content, and KMS registry DML (`keys`, `identities`,
   `role_assignments`, `key_rotations`) are not hash-chained per row. A local attacker with SQLite write
   access can alter rows (after dropping triggers where present, or directly for tables without triggers)
   without a cryptographic inconsistency inside the file. Confirmed by
   `test_sqlite_integrity.py::test_fraud_and_invoice_records_are_mutable_only_after_dropping_protections_and_are_residual_risk`
   and `test_key_attacks.py::test_database_tampering_with_key_registry_is_a_documented_residual_risk`.
2. **No external anchor for the KMS audit chain.** Reordering, deletion and truncation are detected; a
   fully recomputed hash chain is internally consistent and is caught only when verified against an
   externally stored checkpoint (`expected_head`, `expected_count`). An attacker who replaces the DB *and*
   the checkpoint can hide history. No external checkpoint service/HSM is implemented.
   (`test_sqlite_integrity.py::test_kms_audit_reorder_delete_truncate_and_recompute_attacks`.)
3. **Stale database copies are accepted as their own version.** Restoring an older backup yields a valid
   internal policy hash chain at an older policy version; freshness requires an external monotonic
   checkpoint or evidence store. (`test_sqlite_integrity.py::test_policy_and_decision_tampering_detected_but_stale_database_copy_is_a_residual_risk`.)
4. **Local software KMS is not an HSM.** KEK/passphrase-derived material and decrypted Ed25519 seeds exist
   in process memory during operations. OS memory protection, crash dumps, swap, environment visibility,
   endpoint malware and physical access are outside the model. Repeated wrong-passphrase attempts are not
   rate-limited or locked out (they fail explicitly and do not modify state; scrypt cost is the main
   friction). Windows ACL/permission verification is not implemented (POSIX mode checks are skipped on
   Windows).
5. **Administrative commands are authorized by a local registry actor, not separately signed.** An
   operator able to invoke the admin identity (or alter the local registry DML) holds administrative
   authority; there is no separate admin transaction signing/quorum for revocation/rotation commands.
6. **Legacy approval mode is opt-in by configuration.** Omitting `policy_engine`/`key_management` enables
   legacy v1 approvals with ephemeral keys. This is tested and intentional for backward compatibility;
   embedders must construct `PaymentOrchestrator` with policy/KMS components for managed enforcement.
7. **Unsigned/untrusted-issuer invoices are warning-level in deterministic verification.** They are
   surfaced as findings and risk reasons (`UNSIGNED_DOCUMENT`, `ISSUER_KEY_NOT_TRUSTED`, `UNKNOWN_ISSUER`)
   and invoices still require the Treasury Policy Engine for payment, but invoice verification alone does
   not always return `BLOCK` for them. Embedders should require trusted issuer keys/policy for production.
8. **Model/file integrity assumes metadata and artifact are not both replaced consistently.** Verification
   checks the artifact against metadata SHA-256; an attacker who can rewrite both model artifact and
   metadata can substitute any model. Tampered artifacts tested are detected and degrade to fail-safe
   review; deterministic blocks cannot be downgraded.
9. **DoS/resource limits are bounded but not exhaustive.** Document size/page limits, field caps, JSON
   depth handling, SQLite busy timeouts and key file size limits exist; extreme CPU/memory/disk exhaustion
   by an authorized local user or huge valid invoices beyond tested sizes is not fully modelled.
10. **Fraud model quality is synthetic-only.** Metrics/benchmarks on synthetic data are not evidence of
    real-world fraud detection performance.

## 6. Untested scenarios and external-infrastructure assumptions

- Real HSM, external KMS/cloud KMS, hardware-backed keys, attestation, key ceremony and dual control.
- Independent third-party penetration test, formal verification, cryptographic protocol proof, side-channel
  analysis, fuzzing at scale, supply-chain/release signing verification.
- Zcash mainnet, real funds, real `zecd` wallet versions beyond the earlier testnet evidence, reorgs deeper
  than modelled confirmation data, and real network adversarial behaviour.
- Multi-host/networked deployment, replicated databases, distributed locks, cloud/Modal deployment.
- Operating-system hardening: Windows ACLs, DPAPI/credential vault integration, memory zeroization
  guarantees in Python, disk encryption, backup security, host compromise.
- External audit checkpoint/anchor service, tamper-evident remote logging/SIEM.

## 7. Local performance benchmarks (measured 2026-12-15)

Full measured output: `evidence/security-benchmark-m007.json` (generated by
`python -m cipherus.security_bench` / `python -m cipherus security-bench`). Environment: CPython 3.10.11,
Windows 10 (10.0.26200), AMD64 `Intel64 Family 6 Model 141 Stepping 1`, SQLite 3.40.1. All benchmarks use
temporary local files and synthetic/fake data; figures are descriptive, not a scalability guarantee.

| Operation | Iterations / repeats | Mean latency | Throughput |
| --- | ---: | ---: | ---: |
| Create legacy approval (Ed25519 sign + statement) | 400 × 3 | 0.2059 ms | 4,857 ops/s |
| Verify legacy approval | 400 × 3 | 0.1288 ms | 7,766 ops/s |
| PolicyEngine evaluate new intent (SQLite decision/reservation) | 200 × 1 | 5.7983 ms | 172.5 ops/s |
| Execute approved payment (SQLite state machine + fake wallet) | 100 × 1 | 10.8926 ms | 91.8 ops/s |
| KMS `sign_with_key` (Ed25519 + SQLite + audit chain) | 150 × 1 | 6.0447 ms | 165.4 ops/s |
| KMS `verify_audit_chain` (~172 events) | 5 × 1 | 3.5942 ms | 278.2 ops/s |
| Invoice parse + verify + risk + persist (JSON) | 40 × 1 | 12.6206 ms | 79.2 ops/s |
| Fraud `assess_features` (GBT model, synthetic features) | 500 × 3 | 1.3953 ms | 716.7 ops/s |

Notes: SQLite write timings include local filesystem durability on this Windows machine. KMS timing
excludes one-time provider creation/unlock (scrypt) and uses reduced `scrypt_n=4096` test parameters, not
production `2**15`. Fraud scoring latency does not imply real-world detection quality.

## 8. What was not changed / compatibility checks

- No existing tests were removed or weakened; all previously passing tests still pass.
- `TreasuryPolicy` v1 hash remains `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`; policy
  schema semantics and evaluation outcomes are unchanged.
- Payment Intent canonicalization/verification, approval signing domains/v1/v2 behavior, legacy approval
  tests and managed approvals tests remain compatible.
- Existing evidence files were not overwritten: `evidence/explorer-check.json`,
  `evidence/testnet-shielded-payment.json`, `evidence/testnet-two-wallet-payment.json`,
  `evidence/testnet-two-wallet-payment-legacy.json` are untouched. New files added:
  `evidence/security-demo-m007.json`, `evidence/security-benchmark-m007.json`; `evidence/test-results.txt`
  is updated with the M007 final run (appended/current section).
- Root `.state`-like artifacts (`intents.sqlite3`, `payments.sqlite3` in the repository root from earlier
  milestones) were not accessed or modified by M007 tests/demos; all M007 state is created under temporary
  directories.

## 9. Recommended next steps (beyond M007)

1. External checkpoint anchoring for KMS audit chain and policy/decision high-water marks (or export to
   append-only remote storage) to address truncation/replacement/stale-copy residual risks.
2. Per-row integrity tags/hash chains for payments, reservations, invoice records, fraud assessments and
   KMS registry rows, with canonical signed export/verification.
3. Real provider integration (HSM/external KMS) behind the existing `KeyProvider` interface plus operational
   ceremony documentation; replace local passphrase-in-memory assumptions for production.
4. Rate limiting/lockout policy for passphrase attempts and OS-level secret storage integration.
5. Independent third-party security review/pentest before any mainnet or real-funds use.
