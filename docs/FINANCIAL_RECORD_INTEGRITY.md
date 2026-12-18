# Financial Record Integrity (Milestone 008)

## 1. Goal and scope

Milestone 007 showed that several local financial/registry tables lacked per-record tamper evidence:
payments, budget reservations, invoice records, fraud assessments, and policy/decision rows. Milestone 008
adds a reusable, append-only, versioned integrity journal (`cipherus/record_integrity.py`) integrated
atomically into the existing stores without changing their public record shapes or business semantics.

Coverage:

- **Payments** (`PaymentStore`): every state transition / confirmation update.
- **Treasury policy, policy decisions and budget reservations** (`PolicyStore`): creation and
  reservation commit/release transitions.
- **Invoice records** (`InvoiceStore`): creation, assessment update, intent link and retention tombstone.
- **Fraud assessments and model registry** (`FraudStore`): creation of assessments/models.
- **KMS registry/lifecycle**: not duplicated into this journal. The existing KMS append-only,
  hash-chained audit log plus trust checkpoint `audit_event_count`/`audit_head_hash` covers KMS security
  state (the checkpoint design explicitly avoids duplicating the existing audit system).

This is **local hash integrity + local append-only storage**. It is not, by itself, protection against an
attacker who can rewrite the database and recompute the journal; that requires the external trust anchor
checkpoint (`docs/TRUST_ANCHOR_ARCHITECTURE.md`).

## 2. Canonical integrity envelope and hashes

All serialization uses compact sorted-key UTF-8 JSON. Monetary amounts remain integer zatoshis; raw
floating-point JSON numbers are never used for money. Non-monetary REAL columns (currently only fraud
`feature_coverage`) are canonicalized as a tagged decimal string (`{"__cipherus_float__": "<repr>"}`) so
serialization is deterministic and NaN/Infinity are rejected.

Record content hash:

```text
content_hash = SHA-256("CIPHERUS-RECORD-CONTENT-V1\n" || record_type || "\n" || canonical_json(content))
```

Envelope fields:

| Field | Description |
| --- | --- |
| `record_type` | Domain-separated type: `PAYMENT`, `TREASURY_POLICY`, `POLICY_DECISION`, `BUDGET_RESERVATION`, `INVOICE_RECORD`, `FRAUD_ASSESSMENT`, `FRAUD_MODEL` |
| `record_id` | Store record identifier (`intent_id`, `decision_id`, `<policy_id>:v<version>`, `record_id`, `assessment_id`, `model_version`) |
| `schema_version` | Envelope schema version `"1"` |
| `record_version` | 1-based monotonically increasing version per `(record_type, record_id)` |
| `content_hash` | Hash of canonical content; tombstone hash for deleted versions |
| `previous_version_hash` | `ZERO_HASH` (`"0"*64`) for version 1, otherwise prior envelope's `envelope_hash` |
| `integrity_algorithm` | `sha256-canonical-json-v1` |
| `deleted` | 0 live version, 1 tombstone (retention purge) |
| `created_at`, `updated_at` | First creation timestamp and this version's timestamp |
| `envelope_hash` | `SHA-256("CIPHERUS-RECORD-INTEGRITY-V1\n" || canonical_json(envelope_fields))` |

Append-only journal entry (SQLite table `record_integrity_journal` in each store DB):

| Column | Description |
| --- | --- |
| `seq` | `INTEGER PRIMARY KEY AUTOINCREMENT`; global contiguous sequence per store DB |
| `record_type`, `record_id`, `record_version` | Unique record version (`UNIQUE(record_type, record_id, record_version)`) |
| `schema_version`, `content_hash`, `previous_version_hash`, `envelope_hash`, `integrity_algorithm`, `deleted`, `created_at`, `updated_at`, `timestamp` | Integrity envelope + journal timestamp |
| `previous_journal_hash` | Prior journal entry `journal_hash` or `ZERO_HASH` for seq 1 |
| `journal_hash` | `SHA-256("CIPHERUS-RECORD-JOURNAL-V1\n" || canonical_json({previous_journal_hash, record_type, record_id, record_version, envelope_hash, timestamp}))` |

Append-only triggers `record_integrity_journal_no_update` and `record_integrity_journal_no_delete` reject
UPDATE/DELETE. Stores that already perform schema verification (`PolicyStore`, `FraudStore`) now include
the journal table/triggers in their `_SCHEMA` verification, so replaced journal triggers are also detected
at startup (`schema_integrity_error`).

## 3. Versioned lifecycle

- A write appends a new version only when content/schema/algorithm changed; re-appending identical content
  is idempotent and returns the latest version (no journal growth on idempotent calls).
- Each state transition produces a new linked version. Payment example:
  `approved (v1) → broadcasting claim (v2) → broadcast (v3) → confirmed (v4)`; ambiguous/reviewed retry and
  confirmation updates similarly append versions. Historical envelopes remain immutable and linked.
- Reservation example: `reserved (v1) → committed (v2)` or `reserved (v1) → released (v2)`.
- Invoice example: creation (v1) → assessment update / intent link (next version) → retention purge
  tombstone (`deleted=1`) so legitimate deletion is distinguishable from evidence loss.
- All business writes and their `append_record_version` call occur inside the **same SQLite transaction**
  (`BEGIN IMMEDIATE`), so the business row and integrity evidence commit or roll back together.

## 4. Verification

`verify_journal(conn, record_types=..., live_records=...)` returns an `IntegrityReport`
(`valid`, checked types, journal entry count, records checked, head hash, structured errors) and
`require_valid()` raises `RecordIntegrityError`. Checks include:

- journal `seq` contiguous from 1; `previous_journal_hash` link; recomputed `journal_hash`;
- envelope hash matches fields; supported integrity algorithm; canonical 64-hex hashes;
- per-record versions start at 1, increment by one, link via `previous_version_hash`;
  missing/duplicate/reordered/changed events detected;
- with `live_records`: every live row must match its latest live version's `content_hash`; tombstoned
  records must be absent; latest non-deleted versions must have a live row; live rows without journal
  evidence are rejected.

Store methods:

- `PaymentStore.verify_integrity()`, `inspect_integrity(intent_id)`, `journal_head()`
- `PolicyStore.verify_integrity()` (policy + decision + reservation), `inspect_integrity(type, id)`, `journal_head()`
- `InvoiceStore.verify_integrity()`, `inspect_integrity(record_id)`, `journal_head()`
- `FraudStore.verify_integrity()`, `inspect_integrity(type, id)`, `journal_head()`
- `verify_local_records(store_paths, key_db=...)` verifies all configured stores plus KMS schema/audit chain.
- CLI: `integrity verify --store <policy|payments|invoice|fraud> --db <path>`,
  `integrity inspect <record_id> --store ... --db ... [--record-type ...]`,
  `trust verify-records --policy-db ... --payments-db ... --invoice-db ... --fraud-db ... --key-db ...`.

**Important boundary:** these are incremental/local checks; there is no full-table hashing on every
application read/write (performance section in `docs/SECURITY_AUDIT_M008.md`). Full verification is
explicit, used by integrity CLI/demo, pre-checkpoint validation (`trust create-checkpoint` refuses to
anchor invalid local records) and by `evaluate_trust` against trusted checkpoints.

## 5. Failure behavior

- Verification never silently repairs or rewrites records or journals; structured errors identify record
  type/id and error code (`record_content_mismatch`, `missing_integrity_evidence`, `missing_live_record`,
  `deleted_record_present`, `journal_*`, etc.).
- `trust create-checkpoint` fails with `record_integrity_error` and does not publish a checkpoint when
  local records fail verification.
- `evaluate_trust` includes live record verification for existing configured stores; a duplicate/tampered
  business row makes the outcome `CHECKPOINT_MISMATCH` with a `record_integrity_failure` error
  (`detail` carries the underlying code). `trust status --enforce` then calls
  `TrustStateManager.record_trust_failure(...)`, which (a) transitions to `QUARANTINED` (or
  `TRUST_VERIFICATION_REQUIRED` for anchor unavailability), (b) emits a structured, append-only recovery
  event, and (c) through `TrustGate` blocks new payment approval/execution, policy changes and key
  administration/signing. Payment reconciliation of an already-broadcast transaction stays allowed so a
  legitimate in-flight transaction is not stranded.
- Original rows, journal entries and recovery evidence are preserved for investigation; no destructive
  automatic repair is performed. Recovery is explicit and auditable (`docs/RECOVERY_PROCEDURES.md`).
- If a store's verification fails during `verify_local_records`, the report marks it invalid with error
  codes; KMS schema/tamper errors fail closed similarly. Integrators must wire `TrustGate` into
  `PaymentOrchestrator`, `PolicyStore` and `KeyManagementService` for automatic blocking; default
  construction without a gate preserves pre-M008 behavior for compatibility.

## 6. Residual limitations

- A local attacker with SQLite write access can drop journal triggers, modify business rows, recompute
  all local envelope/journal hashes and produce a locally valid journal. The trusted checkpoint stores the
  journal head/count; `evaluate_trust` detects divergence (`CHECKPOINT_MISMATCH`) as long as the trusted
  checkpoint is outside the attacker's control. With only the local development provider an attacker who
  also rewrites the anchor directory/old snapshot is out of scope (documented and tested).
- Journal content stores hashes, not a copy of historical business content; historical verification proves
  the chain and envelope integrity, while live row content is compared to the latest version only. If
  older business versions are needed for forensics, use existing evidence/backups.
- Invoice duplicate-link rows and fraud feature/explanation columns are part of the invoice/fraud record
  content hashed at creation; however rows in satellite tables (e.g. `invoice_duplicate_matches`) are
  not separately versioned. Invoice links to intents update the main record and are versioned; purge
  tombstones the record.
- KMS registry DML (`keys`, `identities`, `role_assignments`, `key_rotations`) is not individually
  hash-chained per row; KMS audit chain + checkpoint anchor covers audit-visible lifecycle operations.
  Direct DB DML tampering of registry rows without corresponding audit records is detected only to the
  extent audit/checkpoint/registry consistency checks exist; per-row registry integrity remains a future
  enhancement.
- The trust `evaluate_trust` record verification opens each configured store and verifies full journals;
  this is intended for status/checkpoint gates, not every payment read. Incremental caching/periodic full
  verification policy is left to the embedding service.


## 7. M009 addendum ? remaining integrity coverage

The existing versioned journal (`record_integrity.py`) is extended without rewriting any historical journal rows:

| New record type | Integration | Detection |
| --- | --- | --- |
| `KMS_PROVIDER`, `KMS_IDENTITY`, `KMS_ROLE_ASSIGNMENT`, `KMS_KEY`, `KMS_ROTATION` | `KeyStore.ensure_provider`, identity/role/key/rotation writer methods append versions atomically inside the caller's transaction; `KeyStore.verify_integrity()/inspect_integrity()/journal_head()`; journal triggers included in KeyStore startup schema verification; `verify_local_records` includes KMS registry + audit chain | Direct DML tampering of registry rows, lifecycle metadata, rotation state or deleted journal events detected; legacy pre-M009 DBs add journal without rewriting old rows and report missing evidence for legacy rows |
| `INVOICE_DUPLICATE_LINK` | `InvoiceStore.insert_assessment_conn` journals each link; `purge_expired` appends link tombstones before deletion; `verify_integrity()` includes links | Link content tamper, missing live link or resurrected tombstone detected; legitimate purge remains valid |
| `TRUST_CONFIG` | `TrustConfigStore.set_config` updates single-row config + appends linked journal version atomically; requires gate `trust.configure`; rejects secret fields and empty actor/reason | Config tamper/change history detected; append-only journal triggers reject UPDATE/DELETE; config changes blocked in quarantine |

When the `keys` DB is included in runtime `state_paths`, its journal head is anchored in trust checkpoints as well. KMS audit chain remains anchored via audit count/head. Verification remains explicit/checkpoint-time (O(n)), not per-operation. Bounded public context: local-hash recomputation is detected only by a trusted external checkpoint; independent external anchor deployment status is reported in `docs/SECURITY_AUDIT_M009.md`.


## 8. M010 addendum - backup/restore validation and integrity preservation

- `cipherus/backup_restore.py` creates consistent SQLite online backups of all eight state databases (`policy`, `payments`, `invoice`, `fraud`, `keys` registry, `trust_recovery`, `trust_config`, `scheduler`) plus public checkpoint metadata; ordinary backups exclude encrypted KMS key material, tokens, passwords/seeds, `.env`, anchor signing keys.
- Backup manifest records SHA-256, size, SQLite `quick_check`, schema fingerprint/user_version and row counts per database; validation detects incomplete backups, missing/corrupted files, schema mismatch, SQLite corruption and tampered anchor metadata.
- Restore validation checks schema versions, record/journal integrity across the four record stores + KMS registry/audit, journal-head consistency with the external anchor, recovery state, payment status counts, unresolved broadcast intent ids and budget reservation counts. It is diagnostic only and always returns `automatic_financial_resume=false`; historical records are never rewritten or auto-repaired.
- Simulated 10-step rollback exercise results and live testnet resilience evidence are documented in `docs/RESTORE_AND_ROLLBACK_M010.md` and `evidence/rollback-exercise-m010.json` / `evidence/live-testnet-resilience-m010.json`.
