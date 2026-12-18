# CIPHERUS M010 — Backup, Restore Validation & Rollback Exercise

## 1. Scope and status

| Item | Status |
| --- | --- |
| Consistent SQLite backup utility | Implemented and tested |
| Backup manifest/hash/schema/integrity validation | Implemented and tested |
| Restore validation (schema, record integrity, journal heads, anchor, recovery, payments, broadcasts, reservations) | Implemented and tested |
| Automatic financial resume after restore | **Never** — `automatic_financial_resume=false` |
| Rollback exercise (10 steps) | Completed on disposable data with loopback anchor stub: **SIMULATED** (`external_anchor_deployed=false`, `live_testnet_used=false`) |
| Rollback exercise against real independent external anchor | **NOT PERFORMED** (no external anchor deployed) |
| Live testnet wallet resilience | Separate evidence `evidence/live-testnet-resilience-m010.json`; scenarios using loopback anchor/restore are labelled simulated |

Evidence: `evidence/rollback-exercise-m010.json` (contains the full 10-step result), `evidence/live-testnet-resilience-m010.json`, `evidence/external-anchor-m010.json`.

## 2. What is backed up

`cipherus/backup_restore.py::create_backup(dest_dir, databases, provider=..., now=...)` requires and backs up eight SQLite databases:

| Logical name | Contents |
| --- | --- |
| `policy` | treasury policy versions, decisions, budget reservations |
| `payments` | payment intents lifecycle records, txids, errors |
| `invoice` | invoice assessments, duplicate links, retention tombstones |
| `fraud` | fraud assessments/models registry |
| `keys` | KMS provider/identity/role/key/rotation **registry metadata** + append-only audit chain (SQLite) |
| `trust_recovery` | trust state + append-only recovery events |
| `trust_config` | versioned trust configuration + journal |
| `scheduler` | scheduler state + append-only events |

Also included when `provider` is supplied:

- `anchor-checkpoints.json` — public checkpoint bundle (`export_bundle`) and public provider identity metadata (provider type/identity/application/network/anchor id/public key/capability booleans/retention mode). No signing key or token.

**Explicitly excluded from ordinary application backups:**

- encrypted KMS private key material/files (use a separate explicitly protected key-backup/escrow procedure; the KMS metadata DB alone cannot sign);
- provider bearer tokens, RPC passwords, wallet seeds/spending/viewing keys, `.env` files, anchor signing keys, age identities/keys;
- temporary/session files.

The backup function rejects:

- potential secret/credential file names (`password`, `token`, `secret`, `seed`, `private`, `identity`, `.env`, `keys.toml`, `.key`, `.pem`, etc.);
- non-SQLite files (checks `SQLite format 3\0` magic even for `.sqlite3` names);
- missing required database (`backup_incomplete`);
- non-empty destination directory (never overwrites existing backups/retention).

Manifest (`cipherus-backup-manifest-v1`, `manifest.json`) contains:

- timestamp, application/network, consistency method (`read_transactions_started_together_then_sqlite_backup_api`), `backup_contains_secrets=false`, exclusion list;
- per database: relative file path, source basename, SHA-256, size, `quick_check=ok`, full schema info (tables, indexes, triggers, user_version, schema fingerprint), row counts;
- anchor metadata file hash/checkpoint count/latest id/sequence, public provider identity;
- optional free-form metadata (caller should not put secrets there).

## 3. Consistency and concurrency

`create_backup` opens every source database and starts a read transaction (`BEGIN` + schema read) on all of them before copying any database. It then copies each via SQLite's Online Backup API into the destination directory, verifies `PRAGMA quick_check`, schema and row counts, commits/closes sources, hashes files, writes public anchor metadata, and finally writes `manifest.json`.

- In WAL mode each connection's snapshot starts at its first read; starting all read transactions before copying provides a common snapshot barrier across the eight databases.
- Operationally, backups should still be scheduled during low write activity or coordinated with the application; SQLite snapshots protect consistency but external anchor metadata is read separately from the provider at backup time. If the provider is unavailable, backup fails (`anchor_metadata_unavailable`) rather than producing a backup claiming anchor consistency.
- A backup is an evidence/restore bundle, not a substitute for the authoritative external anchor. Ordinary local backups do not provide rollback protection by themselves.

## 4. Backup validation

`validate_backup(manifest_path)` checks:

1. manifest exists/parses and has supported schema;
2. all eight required database entries are present (`backup_incomplete` if missing);
3. relative paths stay within backup directory (`backup_path_escape`);
4. each file exists, size matches, SHA-256 matches (`backup_file_missing`, `backup_file_size_mismatch`, `backup_file_corrupted`);
5. SQLite magic, `PRAGMA quick_check=ok`, schema fingerprint and `user_version` match manifest (`backup_not_sqlite`, `backup_sqlite_unreadable`, `backup_sqlite_corrupted`, `backup_schema_mismatch`, `backup_schema_version_mismatch`);
6. anchor metadata file exists and hash matches (`backup_anchor_metadata_missing/corrupted`).

Exit CLI `backup validate` returns 0 only if `valid=true`, with structured errors; `backup_contains_secrets` must be false. Tampered/truncated/corrupted/incomplete backups are rejected by both validation and `extract_backup`.

## 5. Extraction / restore and validation

`extract_backup(manifest_path, target_dir)`:

- validates the backup first;
- refuses non-empty target directories (`restore_target_not_empty`) — existing/current databases are never overwritten automatically;
- copies each database to `<target>/<name>.sqlite3`, verifies copied hash, copies `anchor-checkpoints.json`;
- returns `restored=true`, `automatic_financial_resume=false`, `requires_hardened_startup=true`, `requires_explicit_recovery=true`.

`validate_restored_state(extracted, manifest, provider=..., expected_application_id=..., expected_network=..., now=...)` checks:

- all eight databases present/readable (`restore_incomplete`), schema/version still matching manifest, SQLite quick_check;
- **record integrity** for policy, payments, invoice, fraud, keys: journals, live record content, KMS audit chain, KMS registry integrity;
- **journal heads / local state vs external anchor** via `collect_local_state` + `evaluate_trust` against the live/pinned provider (must be `TRUSTED`; stale/mismatch/rollback/tamper yields specific outcomes e.g. `STALE_LOCAL_STATE`, `ROLLBACK_DETECTED`, `CHECKPOINT_MISMATCH`, `VERIFICATION_FAILED`);
- **external anchor state**: provider available, provider identity, latest checkpoint sequence/id/created_at, capability flags reported; missing/unavailable anchor is an error, never success;
- **recovery state** from restored `trust_state` table (must be NORMAL/RECOVERED for validity; anything else flagged);
- **payment states** counts by status and unresolved broadcast intent ids (`broadcasting`, `broadcast_unknown`, `broadcast`) — preserved, never resolved/rebroadcast by validation;
- **budget reservations** counts by status (`reserved`, `committed`, `released`, ...);
- always returns `automatic_financial_resume=false`, `requires_hardened_startup=true`, `requires_explicit_recovery=true`.

Validation is diagnostic/read-oriented and only reads/drives trust evaluation; it does not execute payments, reconcile ambiguously broadcast transactions, repair journals or rewrite historical records. Even if `valid=true`, **financial execution is not resumed automatically**: hardened startup verification and explicit authenticated recovery (if trust state requires it) are mandatory.

CLI:

```powershell
.\.venv\Scripts\python.exe -m cipherus backup create --backup-config <backup.json> --dest <new-backup-dir> --now <unix>
.\.venv\Scripts\python.exe -m cipherus backup validate --manifest <dir>\manifest.json
.\.venv\Scripts\python.exe -m cipherus backup extract --manifest <dir>\manifest.json --target <empty-restore-dir>
.\.venv\Scripts\python.exe -m cipherus restore validate --manifest <dir>\manifest.json --restored-dir <empty-restore-dir> --provider-url <url> --provider-id <id> --token-file <read-token> --expected-public-key <key> --anchor-id <anchor> --application-id cipherus --network zcash-testnet
```

Example backup config (non-secret): `docs/examples/backup-m010.example.json`. For local tests `provider.type=local` can be used with `--anchor-dir`; production hardened restore validation should use the pinned remote provider/read token.

## 6. Rollback exercise (10 steps, simulated external anchor)

Implemented in `tests/infrastructure/m010_helpers.py::run_rollback_exercise`, executed by `scripts/m010_generate_evidence.py`, result in `evidence/rollback-exercise-m010.json`.

**Infrastructure label:** `deterministic_simulation_loopback_http_anchor_stub_plus_temporary_sqlite` — disposable temporary SQLite databases + loopback `RemoteAnchorStub` as the “remote” anchor. **Not** a real external deployment; **no live testnet funds** were used in this exercise. The live testnet wallet resilience exercise is separate and recorded in `evidence/live-testnet-resilience-m010.json`.

Actual recorded steps (all `ok=true`):

| Step | Action | Actual result |
| ---: | --- | --- |
| 1 | Valid current state + remote checkpoint 1 | Local evaluation `TRUSTED`; checkpoint sequence 1 published to loopback stub |
| 2 | Backup before later financial operation | Consistent backup of all 8 SQLite databases + public anchor metadata; validation valid; checkpoint sequence 1 |
| 3 | Restore old backup to separate directory | Extracted successfully to empty target; `automatic_financial_resume=false` |
| 4 | Start hardened CIPHERUS against restored old DBs | **Failed closed**: `startup_trust_verification_failed` — `STALE_LOCAL_STATE: local financial record journals are behind the trusted checkpoint` |
| 5 | External checkpoint comparison | Remote head sequence 2 vs restored state sequence 1; evaluation outcome `STALE_LOCAL_STATE` |
| 6 | Rollback detection via `validate_restored_state` | `valid=false`, `consistent_with_external_anchor=false` — old backup detected as behind external checkpoint |
| 7 | Quarantine | Trust state `QUARANTINED`; blocked code `operation_blocked_by_trust_state` |
| 8 | Blocking new financial execution | `gate.is_allowed("payment.execute")=false`; read-only `gate.is_allowed("read")=true` |
| 9 | Authorized recovery, interrupted after BEGIN | BEGIN with 1 admin approval → `RECOVERY_PENDING`; manager/service recreated (simulated interruption); operator restored latest consistent financial/KMS DBs (current at checkpoint 2) while keeping recovery evidence DB; TRUSTED verification; COMPLETE with 2 distinct admin approvals → `RECOVERED`; RESUME with 1 admin → `NORMAL`; execution log and recovery event chain valid |
| 10 | Successful verification and resumption | Payment execution allowed after resume; subsequent payment recorded/confirmed in temporary environment; evidence/history preserved |

Note on classification: restoring an older DB while the external anchor has a newer checkpoint is reported by CIPHERUS as `STALE_LOCAL_STATE` (local state behind trusted checkpoint), which is a rollback of local state. `ROLLBACK_DETECTED` specifically covers the provider presenting an older/replaced checkpoint relative to a remembered high-water mark (covered by verifier and scenario tests). Both fail closed and require recovery.

## 7. Rollback detection semantics and limitations

- External checkpoint comparison is the authority: local DB state behind it → `STALE_LOCAL_STATE`; local journal mismatches → `CHECKPOINT_MISMATCH`/`VERIFICATION_FAILED`; provider checkpoint older/replaced vs remembered high-water → `ROLLBACK_DETECTED`.
- With only `LocalAnchorProvider` (same host/trust domain), an attacker restoring both DBs and the anchor directory defeats rollback detection. A real independent external anchor is required; M010 did not deploy one.
- The rollback exercise restored “latest consistent” financial/KMS stores after quarantine while preserving recovery evidence in the recovery DB; in a real incident the operator must independently verify the latest consistent backup/source and checkpoint before completing with `verification_outcome="TRUSTED"`. Do not overwrite compromised evidence.
- Unresolved broadcasts remain unresolved through backup/restore validation; reconciliation and optional reviewed retry (`retry_after_review` with note) are separate explicit operations and never automatic.
- Backup of encrypted KMS key material is deliberately excluded from ordinary backups; restoring only `keys.sqlite3` restores registry metadata/audit, not the encrypted private key files. A protected key-backup/escrow procedure is required separately.
- Live testnet transactions performed in M008/M010 are recorded in chain/wallet history outside these backups; historical evidence files were not modified.

## 8. Actual live testnet wallet resilience (summary)

See `evidence/live-testnet-resilience-m010.json` for per-scenario results, transaction ids, states, reservations and classifications. The script `scripts/m010_live_resilience.py` uses Zcash testnet `zecd` wallets only, small 10,000-zat payments, and enforces no automatic rebroadcast of ambiguous outcomes.

- Scenarios 1–4 exercise real testnet wallets/RPC: pre-send RPC unavailable (no funds), lost response after real broadcast + history reconciliation (one send), process killed mid-broadcast + restart reconciliation (no resend), real broadcast + separate reconcile process after restart before confirmation (no resend).
- Scenarios 5–6 pair the live testnet wallet with a loopback HTTP anchor stub (`SIMULATED` external anchor, not deployed) and hardened TrustGate: anchor unavailable blocks approval/execution; restoration + `verify_now` allows exactly one execution.
- Scenarios 7–10 are deterministic simulations with loopback anchor/temporary state: provider checkpoint regression, old backup restore+hardened startup failure+quarantine, interrupted signed recovery, successful recovery/resumption (details above).
- Actual final exercise result: **10/10 scenarios passed** (6 live-testnet-wallet scenarios, 4 simulated scenarios; 4 real testnet payments in the final run; 0 ambiguous payments automatically rebroadcast). All four final-run txids and per-scenario states/reservations/trust/recovery states are in `evidence/live-testnet-resilience-m010.json`.
- **Disclosure:** earlier debugging runs of the live script (before final evidence generation) sent 9 additional small 10,000-zat testnet payments before failing prior to evidence write (causes: intent-id format, waiting for spendable change, approval gate exception handling, rollback-exercise time base). They are listed in `prior_partial_run_transactions` in the evidence file and are included in the mature wallet balance delta; they are not counted among the final run txids. No mainnet funds or wallet secrets involved.
- Final mature balances recorded after confirmations: wallet A 12,150,000 zats spendable (final-run delta -80,000 zats including fees), wallet B 180,000 zats spendable (final-run delta +40,000 zats). The final-run wallet delta reflects only the 4 recorded live payments; prior partial-run sends explain the remaining historical testnet spend.
- No mainnet, no wallet secrets, no automatic rebroadcast; full per-scenario classification/labels are in the evidence file.
