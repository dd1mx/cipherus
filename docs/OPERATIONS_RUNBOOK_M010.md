# CIPHERUS M010 Operations Runbook — Hardened Deployment, Alerting, Supervision, Backup & Restore

This runbook covers the M010 operational layer. It does not replace `docs/OPERATIONS_RUNBOOK_M009.md` (TrustGate, recovery authorization, scheduler internals) or `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md` (external anchor deployment status/checklist).

## 1. Status honesty

| Capability | Implemented | Tested | Deployed / externally verified |
| --- | --- | --- | --- |
| Explicit hardened deployment profile/diagnostics | Yes | Yes (local tests) | Example config only; no production deployment claimed |
| External independent trust anchor | Remote client/automation only | Loopback stub tests | **NOT DEPLOYED** (`external_anchor_deployed=false`) |
| Independent verifier (remote/offline) | Yes | Yes (loopback stub + unit tests) | No real external provider verified |
| External alerting | Webhook provider + fake + local incident/delivery store | Loopback/fake tests | **NOT DEPLOYED** (`external_alerting_deployed=false`) |
| Scheduler supervision (Windows/portable) | Yes (`supervisor`, `scheduler_service`, scheduled-task script) | Real child process tests | Supervisable locally; no system service installed in M010 |
| Backup/restore/rollback validation | Yes | Yes (temporary data, simulated external anchor) | Operational procedure ready; not run against real external anchor |
| Hardware-backed KMS/HSM | **No** | n/a | **NOT IMPLEMENTED/CLAIMED** |
| Live testnet resilience | Script/evidence | Controlled live testnet scenarios (see `evidence/live-testnet-resilience-m010.json`) | Testnet only; external anchor scenarios use loopback stub where labeled |

## 2. Hardened deployment configuration

Use explicit JSON, never implicit defaults. Example (no secrets): `docs/examples/hardened-runtime-m010.example.json`.

Sections validated:

- `provider`: `type: "http"` for remote hardened deployment with `base_url` (HTTPS outside loopback), `provider_id`, pinned `expected_public_key_b64`, `application_id`, `network`, `anchor_id`, `token_file` or token env (`CIPHERUS_TRUST_ANCHOR_TOKEN`), timeouts/retries, `publish` flag. Bearer token and signing seed are **never** in JSON. Signing seed for publication: `CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE` (32-byte hex/base64url, owner-only).
- `state_paths`: `policy`, `payments`, `invoice`, `fraud`, `keys` (SQLite paths; include `keys` so KMS registry journal head is anchored).
- `security_profile`: `profile: "security_hardened"`, identity/network/anchor, `require_independent_anchor=true`, `require_immutable_storage=true`, `require_retention_verified=true`, startup checkpoint/verification/freshness requirements, max ages, `recovery_db`, optional `config_store_db`, `status_file`, optional `external_administration_attestation` (operator attestation string; does not substitute for real external evidence).
- `scheduler`: `state_db`, intervals/lease/freshness/failure thresholds.
- `alerts`: optional; if present validated strictly. `enabled`, `required` (if true, a provider must be configured or startup fails), `provider: "webhook" | "fake" | "none"`, non-secret `webhook_url_env`/`webhook_url`, `webhook_token_env`/`webhook_token_file`, `store_path` (default `<status_file dir>/alerts.sqlite3` or `./alerts.sqlite3`), dedup/storm/retry settings. Unknown fields and inline secrets are rejected. Webhook URL must be HTTPS outside loopback unless `allow_loopback_http: true` for tests.
- `kms`: optional explicit declaration. Only `provider_type: "local_software"`, `security_level: "software_encrypted_local"`, `hardware_backed: false` are accepted; hardware claims fail (`hardware_kms_not_implemented`).
- `independent_verifier`: optional verifier config path (relative to deployment config) or object. Used by deployment report for pinned independent verification.
- `allowed_admins`: recovery administrator identities.

Startup is **fail closed** in hardened mode:

1. profile/config/alert/KMS config validation;
2. provider capabilities and availability;
3. existing valid non-stale monotonic checkpoint chain, latest as head, no conflicts;
4. persistent recovery store present and in NORMAL/RECOVERED;
5. local records + trust evaluation against latest checkpoint must be TRUSTED;
6. config store integrity/no downgrade;
7. runtime-owned TrustGate and authenticated recovery token enabled.

No fallback to local/development. Any failure is fatal (and emitted as `hardened_startup_failure` when an alert store is configured).

## 3. Deployment report and diagnostics

```powershell
.\.venv\Scripts\python.exe -m cipherus hardened-diagnostics --runtime-config C:\cipherus\config\runtime.json
.\.venv\Scripts\python.exe -m cipherus deployment-report --runtime-config C:\cipherus\config\runtime.json
```

`deployment-report` outputs (JSON, no secrets):

- active security profile/status;
- active anchor provider type/identity/availability/capabilities;
- independent anchor status: `external_anchor_deployed`, runtime attestation, verifier configured/outcome, deployment scope (`remote_configured`, `loopback_test_only`, `local_or_test`);
- latest confirmed checkpoint, freshness;
- TrustGate status/ownership/trust state;
- scheduler health/freshness/unresolved incidents;
- external alerting configured/deployed, provider and delivery status counts;
- KMS security level (`software_encrypted_local`) and `hardware_backed=false`;
- recovery status/events validity/pending signed requests;
- unresolved incidents.

**Honesty guard:** `external_anchor_deployed` is true only when hardened profile is active, a non-loopback remote provider has explicit operator administration attestation, and a pinned independent verifier actually returns `VALID_INDEPENDENTLY_RETRIEVED_CHAIN`. Loopback test stubs always report false. `external_alerting_deployed` remains false in this repository (no external channel deployed).

Exit code: 0 if core deployment checks pass; nonzero otherwise (report still printed on validation errors? config/startup errors return structured error with nonzero).

## 4. Alerting

`cipherus/alerts.py`:

- `AlertProvider` interface; `DeterministicFakeAlertProvider` (tests only); `WebhookAlertProvider` (real HTTPS POST JSON transport; loopback-tested only, no external channel deployed).
- `AlertManager(store_path, provider, config)`: local SQLite incident records (`alerts`, `alert_deliveries`) persist even when delivery fails. Delivery status (`pending`, `delivered`, `delivery_failed`), attempts, last error and `alert_delivery_failed` flag are distinct from the original security incident.
- Events: `remote_anchor_unavailable`, `checkpoint_publication_failure`, `checkpoint_verification_failure`, `stale_checkpoint`, `sequence_rollback`, `checkpoint_conflict`, `trustgate_quarantine`, `hardened_startup_failure`, `recovery_initiated`, `recovery_completed`, `scheduler_failure`, `repeated_failed_verification`.
- Dedup: same event type + subject within `dedup_window_seconds` increments occurrence count and suppresses duplicate delivery. Storm prevention: at most `max_per_type_in_storm_window` new alerts per type per `storm_window_seconds` (later ones recorded `suppressed_storm`, not delivered). Retry: per emit up to `max_attempts` with bounded exponential backoff (`min(base*2^(n-1), max)`); `retry_pending()` retries locally recorded undelivered alerts later.
- Payload/redaction: only structured allowlisted scalars/lists; keys matching password/token/secret/seed/private/viewing/mnemonic/credential/authorization/wallet-key are dropped; string values matching credential assignments or Bearer tokens are redacted; nested objects dropped; values bounded. Never include wallet transaction metadata/memos/addresses.
- Integration: scheduler emits alerts on provider outage, publication/verification failure, rollback, conflicts, quarantine skip, stale, repeated failures; runtime verification failures/quarantine; recovery execution (`recovery_initiated`/`recovery_completed`); hardened startup failure in runtime config builder/worker. Alert errors never alter security decisions or rollback committed recovery transitions.

Commands:

```powershell
.\.venv\Scripts\python.exe -m cipherus alerts status --store C:\cipherus\data\alerts.sqlite3
```

If no real channel is configured, report `external_alerting_deployed=false`; local incidents still appear in `alerts status` and `hardened-diagnostics`/`deployment-report`. External alerting deployment is incomplete in M010.

## 5. Scheduler worker and process supervision (Windows + portable)

Components:

- `python -m cipherus.scheduler_service --runtime-config <runtime.json> --heartbeat-file ... --pid-file ... --stop-file ... --log-file ...`:
  - runs hardened startup validation; failure exit code **78** and structured `startup_failed` log/heartbeat (plus alert when configured);
  - runs scheduler cycles, writes JSON heartbeat after each cycle;
  - handles stop file / SIGINT / SIGTERM gracefully and shuts down runtime (releases lease/locks, stops scheduler);
  - never publishes in quarantine/inconsistent/untrusted state (scheduler enforces).
- `cipherus/supervisor.py` / `python -m cipherus.supervisor` / CLI `cipherus supervisor --config <supervisor.json> start|stop|restart|status|run`:
  - spawns worker with `sys.executable -m cipherus.scheduler_service ...`; resolves Windows venv launcher PID from validated live heartbeat PID;
  - persistent state `supervisor_state.json`, structured `worker.log` (worker + supervisor JSON lines), heartbeat, pid/stop files in `state_dir`;
  - **startup failure**: exit 78 or heartbeat `startup_failed` → state `startup_failed`, `startup_failure` recorded, **no automatic restart**; repeated `tick`/`run` leaves it visible. Fix config then explicit `restart`/`start --force`.
  - **crash**: unexpected exit → `restart_scheduled` with exponential backoff (base * 2^(attempt-1)); `tick`/`run` restarts up to `max_restarts` within `restart_window_seconds`; exceeding budget → terminal `restart_budget_exhausted` visible incident (no more automatic restarts); explicit `restart` resets budget.
  - `stop`: writes stop file, waits `stop_timeout_seconds` for graceful shutdown, then forcibly terminates process tree (`taskkill /T /F` on Windows) if needed; updates state.
  - `status`: structured liveness (PID alive), state, heartbeat age/staleness, total startups, restarts in window, next restart, last exit code/error, startup failure, recent structured events, `secrets_included=false`. Exit 0 only if alive+running+not stale heartbeat.
  - `run`: supervision loop for a service wrapper (Task Scheduler/portable init); returns when terminal incident or stopped.

Example config: `docs/examples/supervisor-m010.example.json` (runtime config and state dir should be absolute).

Windows Task Scheduler registration (current user, no admin needed, no secrets in task action):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_windows_scheduled_task.ps1 `
  -SupervisorConfig C:\cipherus\config\supervisor.json -TaskName CIPHERUS-Scheduler-Supervisor
Start-ScheduledTask -TaskName CIPHERUS-Scheduler-Supervisor
```

Portable/Linux alternative: run `python -m cipherus.supervisor --config <supervisor.json> run` under systemd/supervisord/runit/etc. (unit files not shipped/installed; supervisor itself provides bounded restarts and fail-closed startup).

Operational check commands:

```powershell
.\.venv\Scripts\python.exe -m cipherus supervisor --config C:\cipherus\config\supervisor.json status
.\.venv\Scripts\python.exe -m cipherus supervisor --config C:\cipherus\config\supervisor.json restart
.\.venv\Scripts\python.exe -m cipherus supervisor --config C:\cipherus\config\supervisor.json stop
```

## 6. Backup and restore (summary; full detail in `docs/RESTORE_AND_ROLLBACK_M010.md`)

- Ordinary backups include eight SQLite databases: `policy`, `payments`, `invoice`, `fraud`, `keys` (KMS registry metadata), `trust_recovery`, `trust_config`, `scheduler`, plus public checkpoint metadata (`anchor-checkpoints.json`), manifest hashes/schema info. **Excluded:** encrypted KMS key material/files, provider tokens, RPC passwords, wallet seeds/keys, `.env`, anchor signing keys. Use a separate protected key-backup/escrow procedure if key material must be backed up.
- `create_backup` validates SQLite magic/non-secret file names, starts read transactions on all sources before copying (consistent snapshot per DB), uses SQLite backup API, quick_check/schema/row counts, hashes, refuses non-empty destination.
- `validate_backup` checks manifest completeness, required databases, path escape, file existence/hash/size, SQLite magic/quick_check, schema fingerprint/user_version, anchor metadata hash.
- `extract_backup` refuses invalid backups and non-empty targets (never overwrites current DBs automatically); copies into a new directory; `automatic_financial_resume=false`.
- `validate_restored_state` checks schema versions, record integrity (all five record-integrity stores + KMS registry), journal heads vs live external anchor, external anchor availability/latest checkpoint, recovery state, payment status counts, unresolved broadcasts (intent ids), budget reservations. Even when valid, it never resumes execution; hardened startup and explicit authenticated recovery are required.

CLI:

```powershell
.\.venv\Scripts\python.exe -m cipherus backup create --backup-config C:\cipherus\config\backup.json --dest D:\backups\cipherus-2026-12-15
.\.venv\Scripts\python.exe -m cipherus backup validate --manifest D:\backups\cipherus-2026-12-15\manifest.json
.\.venv\Scripts\python.exe -m cipherus backup extract --manifest D:\backups\...\manifest.json --target D:\restore\candidate
.\.venv\Scripts\python.exe -m cipherus restore validate --manifest D:\backups\...\manifest.json --restored-dir D:\restore\candidate --provider-url https://anchor.example --provider-id ... --token-file ... --expected-public-key ... --anchor-id ... --application-id cipherus --network zcash-testnet
```

Restore never auto-resumes. After validation: start hardened runtime against restored DBs; if trust verification fails (old backup/rollback/tamper) it fails closed and the system is contained/quarantined. Perform the signed recovery procedure (`docs/OPERATIONS_RUNBOOK_M009.md` §5, `docs/RECOVERY_PROCEDURES.md`) using a trusted checkpoint/consistent latest state and explicit verification; then resume.

## 7. Incident response quick flow

1. **Detect:** deployment-report/status health nonzero, unresolved incidents, alert store events, worker heartbeat stale, verifier failure, scheduler freshness degraded.
2. **Preserve evidence:** copy DBs + journals, anchor metadata/checkpoint chain, scheduler/alert/recovery stores, worker logs, KMS registry+key files (protected), supervisor state; do not edit historical records or logs.
3. **Contain:** hardened runtime/scheduler state should be QUARANTINED or `TRUST_VERIFICATION_REQUIRED`; TrustGate blocks approvals/execution/policy/KMS/trust config changes. Verify gate denies payment execution and reads remain available.
4. **Diagnose:** `deployment-report`, `trust incidents`, `provider health`, `scheduler status`, `alerts status`, `trust verify-records`, `integrity verify`, `independent-verify`, `restore validate`, supervisor status; distinguish original incident from alert delivery failure.
5. **Decide recovery:** choose independently trusted checkpoint/known-good latest consistent state. For rollback, old backup is preserved as evidence; restore latest consistent financial/KMS stores while retaining recovery/incident evidence DBs as appropriate; verify local state TRUSTED against trusted checkpoint.
6. **Authenticated recovery:** `RECOVERY_BEGIN` (1 admin) → verification TRUSTED → `RECOVERY_COMPLETE` (2 distinct admins) → `RECOVERY_RESUME` (1 admin); confirm execution log and recovery event chain valid. Never rewrite/delete incident evidence.
7. **Resume & verify:** start hardened runtime + supervisor scheduler; verify deployment report/recovery NORMAL/fresh checkpoint; run a new checkpoint and integrity verification.
8. **Post-incident:** rotate compromised credentials/keys/provider tokens externally (key rotation/revocation per KMS), review why divergence occurred, update evidence additively.

## 8. Limitations / not deployed

- Independent external anchor **NOT DEPLOYED**; external alerting **NOT DEPLOYED**; hardware-backed KMS/HSM **NOT IMPLEMENTED**.
- Supervisor is tested as real child process on this Windows host; no service was installed/started persistently as part of M010; Task Scheduler script provided for operator use.
- Alerting has no external channel integration/supervisor alert delivery verification; local incident records still persist.
- Loopback benchmark/test numbers are not real external network/service latencies.
- M010 status is **PARTIALLY COMPLETE** because required external infrastructure is unavailable; acceptance criteria were not downgraded.
