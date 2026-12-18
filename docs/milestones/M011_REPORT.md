# CIPHERUS Milestone 011 Report — External Trust Deployment & Infrastructure Integration

Date: 2026-12-15
Milestone status: **PARTIALLY_COMPLETE**
Production-ready: **No**
External anchor deployed: **false** (`BLOCKED`)
External alerting deployed: **false** (`BLOCKED`)
Persistent Windows supervisor installed: **false** (`BLOCKED` pending explicit user approval)
External rollback/recovery drill passed: **false** (`BLOCKED`; M010 simulation is not counted)
Hardware-backed KMS: **false** (out of scope for M011)

## 1. Executive summary

M010 delivered local/simulated trust deployment, verification, alerting, supervision, backup and recovery tooling. M011 was tasked with closing the external gaps wherever credentials and authorization permit. The mandatory audit found **no external cloud/object-storage account, no external notification destination/credentials, no paid-resource authorization, and no explicit approval to install a persistent Windows Task Scheduler task**. Local `zecd` Zcash testnet wallets are available on loopback but are not an independent trust anchor.

Consequently M011 implements and verifies all non-blocked integration work while keeping external deployment tasks explicitly **BLOCKED**:

- Extended the deployment report with evidence-based M011 readiness statuses (`external_anchor_deployed`, `external_anchor_immutable`, `independent_verification_passed`, `external_alerting_deployed`, `external_alert_delivery_verified`, `persistent_supervisor_installed`, `external_rollback_drill_passed`, `hardware_backed_kms`) and a dedicated `deployment-readiness` CLI. Statuses are derived from machine-readable deployment evidence, not config intent; conflicting evidence against a loopback/non-hardened runtime fails closed.
- Hardened `WebhookAlertProvider` for real external use: mandatory TLS verification, 401/403 non-retryable auth failure, 429 `Retry-After` bounded backoff, 5xx/timeout retry, local incident/delivery persistence, redaction, duplicate/storm protection. Tested only with a loopback fixture because no real external destination is authorized/configured.
- Added Windows Task Scheduler deployment support: per-user wrapper with explicit interpreter/working directory/protected env file, install script with `-DryRun` and evidence JSON, uninstall script, read-only task status script, and supervisor manual recovery instructions. **Task was not installed**; dry-run evidence emitted `installed=false`.
- Prepared `scripts/m011_external_rollback_drill.py` for a real external-provider drill (requires non-loopback pinned provider/verifier configs and explicit `--confirm-external`, refuses loopback as external). It was **not executed against a real external anchor** and no external drill completion is claimed.
- Added deterministic tests for retention/immutability misconfiguration, remote outage fail-closed behavior, alert auth/timeout/HTTP/rate-limit/recovery/redaction, evidence-based readiness and fail-closed conflicts, and PowerShell script dry-run/parse.
- Full suite: **1099 passed, 2 skipped**. All demos and compile checks pass. Treasury Policy v1 and fraud model/dataset hashes unchanged; historical evidence untouched.

M011 cannot be marked COMPLETE because acceptance criteria requiring a genuine external anchor, external alert delivery, installed persistent supervision and a real external-anchor rollback drill are blocked by missing external infrastructure/credentials/authorization.

## 2. Initial audit findings

Audit performed before modifications (read-only; secret values never printed):

- Repository `D:\hackathon\cipherus`; no git repository.
- M010 baseline `1085 passed, 2 skipped`; M010 evidence: `external_anchor_deployed=false`, `external_alerting_deployed=false`, rollback exercise simulated, live testnet resilience 10/10 (6 live-wallet, 4 simulated; 5-6 used loopback anchor stub).
- No `docs/milestones/` directory existed; `docs/milestones/M011_REPORT.md` created by this milestone.
- Inspected reusable components: `security_runtime.py`, `remote_anchor_provider.py`, `independent_verifier.py`, `trust_anchor_provider.py`, `recovery_auth.py`, `checkpoint_scheduler.py`, `supervisor.py`, `scheduler_service.py`, `alerts.py`, `deployment_profile.py`, `backup_restore.py`, CLI, scripts, tests, docs and evidence. Existing payment/policy/approval/invoice/fraud/KMS/Zcash components were not redesigned.
- Available environment: Windows host, Python 3.10, WSL2 Ubuntu, local `zecd 0.12.0-rc2` testnet wallets already running on loopback RPC `127.0.0.1:18232/18233`, `schtasks.exe`/`sc.exe`/`curl.exe`/`wsl` available. No existing `CIPHERUS*` Scheduled Task found.
- Missing credentials/infrastructure (names/existence checked only):
  - no AWS/Azure/GCP/cloud/S3/MinIO/B2/Wasabi/DigitalOcean/SMTP/webhook/alert environment variables;
  - no `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.config/rclone`, `~/.docker`, `~/.kube`, `~/.ssh` configs;
  - `aws`, `az`, `gcloud`, `gsutil`, `rclone`, `minio`, `mc`, `docker`, `podman`, `nssm`, `pm2` missing;
  - repository `.env` contains only `ZECD_*` testnet RPC settings and `CIPHERUS_ALLOW_TESTNET_SEND`.
- Found and removed empty stray artifacts in repo root from earlier local tests/runs (`alerts.sqlite3`, `unused.sqlite3`, `zecd-b-m010.log`); adjusted a test to use `tmp_path` so it does not recreate `unused.sqlite3`. Historical evidence and `.state` untouched.

## 3. Architecture changes

| Area | Change | Files |
| --- | --- | --- |
| Evidence-based readiness | Added schema `cipherus-deployment-evidence-m011-v1`, strict validation (booleans, unknown fields rejected, `hardware_backed_kms` must be false, `secrets_included` must be false), `compute_readiness_statuses`, `resolve_deployment_evidence`; deployment report exposes explicit fields + `deployment_readiness` + `milestone_status`; evidence claiming external anchor on loopback/non-hardened runtime fails closed (`evidence_conflicts`). | `cipherus/deployment_profile.py` |
| CLI | `deployment-report --evidence-file`; new `deployment-readiness --evidence-file`; exit 1 while partially complete, 0 only if evidence says complete-for-M011; hardware KMS and production-ready always false. | `cipherus/cli.py` |
| Alert delivery hardening | `AlertDeliveryError` carries `retryable`/`retry_after_seconds`/`http_status`; `WebhookAlertProvider` explicit TLS verification (rejects `verify=False`), 401/403 non-retryable `alert_auth_failed`, 429 `alert_rate_limited` with bounded `Retry-After`, 5xx/408/timeout/unavailable retry, other 4xx non-retryable; manager honors retryability and bounded Retry-After; dedup/storm/local incident/delivery status/redaction preserved. | `cipherus/alerts.py` |
| Windows supervision deployment | Added `run_supervisor.ps1` wrapper (explicit interpreter/working dir, optional protected env file loaded without printing values); install script enhanced with `-EnvFile`, `-EvidencePath`, `-DryRun`, explicit evidence fields (`installed`, `lifecycle_verified`, `blocked`, working dir, Python, task args, restart policy, fail-closed, no secrets/no payment rebroadcast); added uninstall and read-only task status scripts. Task NOT installed in M011. | `scripts/run_supervisor.ps1`, `scripts/install_windows_scheduled_task.ps1`, `scripts/uninstall_windows_scheduled_task.ps1`, `scripts/windows_task_status.ps1` |
| External rollback drill automation | Generalized rollback helper to accept a real provider and optionally publish/verify a recovery checkpoint; added `scripts/m011_external_rollback_drill.py` with loopback refusal, pinned verifier pre/post check, explicit `--confirm-external`, evidence schema and honest BLOCKED output. Not run against real external anchor. | `tests/infrastructure/m010_helpers.py`, `scripts/m011_external_rollback_drill.py` |
| Examples/evidence/docs | Added `docs/examples/deployment-evidence-m011.example.json`, updated hardened example with `deployment_evidence_file`; added M011 evidence files and this report. | `docs/`, `evidence/` |
| Benchmarks | Added `deployment_readiness` benchmark section; benchmark id `infrastructure-trust-integrity-m011`. | `cipherus/infrastructure_bench.py`, `evidence/infrastructure-benchmark-m011.json` |

No changes to payment execution, policy engine, approvals, invoices, fraud, KMS, Zcash adapter, recovery authorization semantics, TrustGate enforcement or historical evidence.

## 4. External provider selection and justification

Provider evaluation (full detail retained in `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md` and `evidence/external-anchor-m010.json`):

| Provider option | Independent admin | Immutability/retention | Versioning | Read-only verification | Cost/complexity | M011 status |
| --- | --- | --- | --- | --- | --- | --- |
| AWS S3 Object Lock Compliance + versioning in separate account | Yes if separate account/org | Compliance-mode lock | Yes | Separate read-only IAM | Paid; moderate-high complexity | Not deployed: no account/credentials/authorization |
| Google Cloud Storage Bucket Lock + versioning | Yes if separate project | Locked retention policy | Yes | Separate read-only service account | Paid; moderate | Not deployed: no account/credentials/authorization |
| Azure immutable Blob + versioning | Yes if separate tenant/subscription | Locked time-based policy/legal hold | Yes | Read-only SAS/Entra role | Paid; moderate-high | Not deployed: no account/credentials/authorization |
| Backblaze B2 / Wasabi Object Lock | Yes if separate account | Provider/config dependent | Yes | Separate read-only key | Paid; moderate | Not deployed: no account/credentials/authorization |
| Separately administered MinIO/S3-compatible | Only with separate host/admin/credentials | Object Lock if configured/separately administered | Yes | Read-only S3 policy | Infra cost; high operational complexity | Not deployed: no independent host/credentials |
| Transparency log | Yes with independent operator | Operator-policy dependent | Append-only | Inclusion/consistency proofs | Infrastructure; high complexity | Not deployed/not implemented |
| Local files / loopback stub / same-host second directory | No (same trust domain) | No enforced external immutability | No external | Not independent | Free | Rejected as external anchor; tests only |

No provider was selected for actual deployment because no authorized existing account/endpoint/credentials and no independent administrative domain were available, and no paid resource creation was authorized. Recommended future provider: S3-compatible object storage with Object Lock compliance mode + versioning in an independently administered account/project, fronted by the authenticated `/v1` anchor API with separate write/read credentials, pinned Ed25519 verification key and server-side monotonic/conflict enforcement.

## 5. Actual deployment evidence

**Status: BLOCKED — no external anchor deployed.**

Machine-readable evidence: `evidence/external-anchor-m011.json` (status `BLOCKED`), `evidence/deployment-readiness-m011.json` (`external_anchor_deployed=false`, `external_anchor_immutable=false`).

- Provider name, account/deployment id, storage location, retention/Object Lock config, versioning config: **none** (not deployed).
- Checkpoint publication: **NOT_PERFORMED**.
- Independent read-only verification from separate trust domain: **NOT_PERFORMED**.
- Human-readable reasons/operator actions: `evidence/external-anchor-m011.json` and `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md` checklist.
- Local loopback HTTP provider tests (`tests/infrastructure/remote_anchor_stub.py`) and `evidence/independent-verification-m010.json` are explicitly local tests and are **not** counted as deployment.

Exact actions required to unblock:

1. Provide an authorized existing external provider endpoint/account in an independent administrative domain.
2. Provide protected paths/env names (never values in chat/repo) for a write-only publish credential and a separate read-only verification credential.
3. Provide pinned `provider_id`, `application_id`, `network`, `anchor_id`, public verification key, and pinned verifier/runtime configs.
4. Provide/verify real retention/Object Lock and versioning configuration and evidence of administrative separation.
5. Explicitly authorize external changes and any provider costs.
6. Run `scripts/external_anchor_preflight.py`, `scripts/external_anchor_publish.py`, `scripts/independent_verify.py`/`trust independent-verify`, then record real deployment evidence and update `evidence/deployment-readiness-m011.json` from actual results.

## 6. External anchor verification evidence

- **Status: BLOCKED** for real external provider verification (`independent_verification_passed=false` in `evidence/deployment-readiness-m011.json`).
- Independent verifier implementation remains read-only with pinned key/provider/application/network/anchor and distinct outcomes/exit codes (`docs/INDEPENDENT_VERIFICATION_M010.md`). Local loopback + offline bundle tests pass (`tests/infrastructure/test_independent_verifier.py`), and M011 added retention/immutability/outage fail-closed tests (`tests/infrastructure/test_external_anchor_faults_m011.py`).
- No real external provider identity/checkpoint chain was available to verify; no external verification claim is made.
- M011 deployment report now separates runtime candidate verification (`independent_anchor_status.runtime_verification_candidate_passed`) from evidence-based readiness (`independent_verification_passed`), and rejects evidence claiming external deployment when runtime/config is loopback/non-hardened.

## 7. Alert delivery evidence

**Status: BLOCKED for real external delivery (`external_alerting_deployed=false`, `external_alert_delivery_verified=false`).**

No external webhook/SMTP destination or credentials exist and no authorization to send real notifications to third parties was granted. `evidence/alerting-m011.json` records the blocked status, provider hardening and loopback fixture tests only.

Implemented/tested in M011 (`tests/infrastructure/test_alert_delivery_m011.py`, 6 tests pass):

- HTTPS required outside loopback; TLS verification enforced (`verify=False` rejected; explicit `verify` passed to requests).
- Successful delivery, bearer token from env/owner-only file (never in payload/status/errors).
- Invalid credentials: HTTP 401/403 → `alert_auth_failed`, non-retryable, 1 attempt, local incident preserved.
- Timeout: `alert_delivery_timeout`, bounded retries, local incident preserved.
- HTTP 500 then success: retry delivered.
- Rate limiting: HTTP 429 with `Retry-After` honored with bounded backoff (`retry_max` cap), then delivered.
- Duplicate incident suppressed; storm protection preserved; secret redaction of password/seed/private key/Bearer assignments in payload/store/status.
- Recovery after temporary outage via `retry_pending`; no duplicate incident row; delivery attempts accumulated; final delivered status.

Operator actions to unblock: authorize a real external destination, place URL/credentials in protected env/file, configure `alerts` in deployment config, send an authorized test notification, record actual delivery result in evidence and update readiness from that evidence. Loopback remains test fixture only.

## 8. Supervisor installation evidence

**Status: BLOCKED pending explicit user approval; task NOT installed.**

- Dry-run checked with `scripts/install_windows_scheduled_task.ps1 -SupervisorConfig docs/examples/supervisor-m010.example.json -DryRun -EvidencePath evidence/supervisor-installation-m011.json`; exit 0.
- `evidence/supervisor-installation-m011.json`: `installed=false`, `lifecycle_verified=false`, `dry_run=true`, `status=NOT_INSTALLED_DRY_RUN`, `blocked=["EXPLICIT_USER_APPROVAL_REQUIRED_FOR_INSTALLATION"]`; explicit working directory, Python executable, task action/arguments, trigger `AtLogOn` (current user, starts after reboot/logon), non-elevated limited principal, restart policy (supervisor bounded restarts + Task Scheduler 3 restarts/1m; failed hardened startup not auto-restarted), fail-closed, no secrets in task arguments, no payment rebroadcast.
- Read-only status script confirmed task not installed (`scripts/windows_task_status.ps1` exit 1, `state=NOT_INSTALLED`). Existing supervisor lifecycle tests from M010 (`test_supervisor_m010.py`) still pass (real child processes: startup/publish/graceful stop, failed hardened startup no auto-restart, crash restarts/budget). M011 added PowerShell parse + dry-run/no-install/uninstall-not-found test (`test_supervisor_scripts_m011.py`).
- Scripts provided: install (`scripts/install_windows_scheduled_task.ps1`), uninstall (`scripts/uninstall_windows_scheduled_task.ps1`), task status (`scripts/windows_task_status.ps1`), worker wrapper (`scripts/run_supervisor.ps1`), supervisor status/stop/restart (`python -m cipherus supervisor --config <supervisor.json> status|stop|restart`).
- Manual recovery instructions are in `docs/OPERATIONS_RUNBOOK_M010.md` §5/§7 and repeated in §8 operator actions below.

After explicit approval, operator installs with real config paths:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_windows_scheduled_task.ps1 `
  -SupervisorConfig C:\cipherus\config\supervisor.json `
  -TaskName CIPHERUS-Scheduler-Supervisor `
  -PythonExecutable C:\cipherus\.venv\Scripts\python.exe `
  -ProjectRoot C:\cipherus -EnvFile C:\cipherus\config\supervisor.env `
  -EvidencePath C:\cipherus\evidence\supervisor-installation.json
Start-ScheduledTask -TaskName CIPHERUS-Scheduler-Supervisor
powershell -ExecutionPolicy Bypass -File scripts\windows_task_status.ps1 -TaskName CIPHERUS-Scheduler-Supervisor
python -m cipherus supervisor --config C:\cipherus\config\supervisor.json status
```

Uninstall: `scripts\uninstall_windows_scheduled_task.ps1 -TaskName CIPHERUS-Scheduler-Supervisor` (does not delete data/evidence). Note: without a deployed external anchor, hardened supervisor startup will fail closed and record a visible startup incident; install only with a valid anchor config or with explicit acceptance of that blocked/failed-startup state.

## 9. External rollback/recovery drill

**Status: BLOCKED — not performed against a real external anchor; `external_rollback_drill_passed=false`.**

- `evidence/external-rollback-drill-m011.json` records `status=BLOCKED`, `drill_completed=false`, `external_provider_used=false`; required checks/evidence fields are not fabricated.
- M010 10-step rollback exercise (`evidence/rollback-exercise-m010.json`) used disposable test data and loopback anchor stub and remains explicitly SIMULATED; it is not counted as M011 external drill.
- Automation prepared: `scripts/m011_external_rollback_drill.py` requires real non-loopback HTTP provider config, pinned non-loopback verifier config, signing key env/file, explicit `--confirm-external`; refuses loopback/local as external; uses disposable temporary SQLite only, never mainnet; includes post-recovery checkpoint publication/verification and individual verifier checks. It will print/write BLOCKED and exit nonzero if prerequisites are absent.
- Once a real anchor exists, operator runs (with `CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE` and read token file configured):

```powershell
python scripts\m011_external_rollback_drill.py `
  --runtime-config C:\cipherus\config\runtime.json `
  --verifier-config C:\cipherus\config\independent-verifier.json `
  --out C:\cipherus\evidence\external-rollback-drill-m011.json --confirm-external
```

Required scenario covered by the tool: publish/verify checkpoint; coordinated backup; advance state/newer checkpoints; restore old backup isolated; hardened startup fail-closed; stale detection vs external anchor; new financial operations blocked; read-only audit/reconciliation allowed; authorized signed quorum recovery; publish/verify recovery checkpoint; resume; no automatic payment rebroadcast. Update readiness evidence only from actual passed result.

## 10. Security test results

New M011 tests: **14 new tests, all pass**.

- `test_deployment_readiness_m011.py` (5): no-evidence partial; valid evidence/CLI exit; invalid hardware/secrets/schema; report uses evidence not config intent + loopback conflict fail-closed; repository M011 evidence honestly partial.
- `test_alert_delivery_m011.py` (6): TLS verification rejection/verify=True; invalid credentials non-retryable + secret redaction/local incident; timeout bounded retries; HTTP 500 retry + 429 Retry-After; duplicate suppression/redaction; outage recovery via retry_pending.
- `test_external_anchor_faults_m011.py` (2): retention verified false → `retention_verification_required`; immutable false → `immutable_storage_required`; independent false → `independent_anchor_required`; remote anchor unavailable at hardened startup → `trust_anchor_provider_unavailable`, explicit development profile visibly degraded (no implicit downgrade).
- `test_supervisor_scripts_m011.py` (1): all M011 PowerShell scripts parse; install dry-run evidence `installed=false`/approval blocked/no task registered; uninstall dry-run safe NOT_FOUND.

Deterministic fault-injection coverage mapping (existing + new tests):

| Required fault | Coverage |
| --- | --- |
| Remote anchor unavailable | `test_external_anchor_provider.py`, `test_live_fault_injection_scenarios.py`, `test_independent_verifier.py`, new `test_external_anchor_faults_m011.py` + hardened startup outage |
| Invalid signature | `test_external_anchor_provider.py`, `test_independent_verifier.py`, `test_external_anchor_faults_m011.py` (signature/tamper paths) |
| Conflicting checkpoint | `test_external_anchor_provider.py`, `test_checkpoint_scheduler.py`, `test_independent_verifier.py` |
| Sequence rollback | `test_live_fault_injection_scenarios.py`, `test_checkpoint_scheduler.py`, `test_independent_verifier.py` |
| Retention misconfiguration | new `test_external_anchor_faults_m011.py` (retention_verified/immutable/independent) |
| Alert provider timeout | new `test_alert_delivery_m011.py` |
| Alert provider authentication failure | new `test_alert_delivery_m011.py` (401/403 non-retryable, local incident preserved) |
| Supervisor crash | `test_supervisor_m010.py` real process crash/bounded restart/budget exhaustion |
| Failed hardened startup | `test_supervisor_m010.py`, `test_hardened_enforcement.py`, `test_external_anchor_faults_m011.py`, `test_alerts_m010.py` |
| Stale restored database | `test_backup_restore_m010.py`, `test_live_fault_injection_scenarios.py` |
| Interrupted recovery | `test_recovery_auth.py`, `test_live_fault_injection_scenarios.py`, `test_backup_restore_m010.py` rollback exercise |
| Recovery replay | `test_recovery_auth.py` (`approval_replayed`, `request_already_executed`) |
| Recovery quorum failure | `test_recovery_auth.py` (`insufficient_approvals`, duplicate approver identity rejected, distinct admin quorum) |

Security invariants preserved: no wallet secrets sent externally; AI fraud remains restrictive; deterministic policy overrides AI; approval binding/managed roles intact; no automatic rebroadcast of ambiguous payments (`broadcast_unknown` requires reconciliation); reservations transactional; hardened failure no silent downgrade; rollback detection fail-closed; recovery signed/quorum/replay-protected; historical evidence intact; Treasury Policy v1 hash unchanged; no mainnet.

## 11. Full test-suite results

```text
.\.venv\Scripts\python.exe -m pytest
1099 passed, 2 skipped in 283.62s (0:04:43)
```

- Baseline M010: `1085 passed, 2 skipped`; M011 adds 14 tests.
- Skips unchanged: POSIX-only file-permission test on Windows; credential-gated live-testnet read-only probe (no zecd RPC env vars in pytest process).
- All demos exit 0: `demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo` 11/11 PASS, `infrastructure-demo` 14/14 PASS.
- `python -m cipherus deployment-readiness --evidence-file evidence/deployment-readiness-m011.json` exits 1 with `milestone_status=PARTIALLY_COMPLETE` and all external statuses false (correct fail-closed/partial reporting).
- `compileall -q cipherus tests scripts` exit 0.
- Treasury Policy v1 hash unchanged: `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`.
- Fraud model hash `056f1d80aa70800f3de2fee0dc32ce305ca1be96e0157e2e8619cf22237c70e2` and dataset hash `8153f65dacddfeca3695e339df512a4d8add249924e03dcf68f8df64590c8cd4` unchanged.
- Historical evidence M007–M010 and `.state` untouched; `.env` unchanged; secrets/canary scan clean.

## 12. Benchmark results

Full JSON: `evidence/infrastructure-benchmark-m011.json` (benchmark `infrastructure-trust-integrity-m011`, 17 sections). Local/temp/loopback only; not real external provider/network latency or production capacity.

| Metric | M011 result |
| --- | ---: |
| Deployment readiness: compute statuses from validated evidence | 0.0027 ms (375,277 ops/s) |
| Deployment readiness: load/validate evidence JSON | 0.0977 ms |
| Independent verifier remote loopback (5 checkpoints full GET + verify) | 14.8155 ms |
| Latest checkpoint retrieval loopback | 1.7459 ms |
| Alert delivery webhook loopback incl local SQLite store | 17.5791 ms/event |
| Backup create 8 minimal SQLite DBs once | 0.11021 s |
| Backup manifest validation (8 DBs) | 25.78 ms |
| Full restore validation (integrity + anchor + state, fake anchor) | 69.4968 ms |
| Reopen stores + reconcile after restart | 20.7429 ms/payment |
| TrustGate require NORMAL / with freshness check | 0.3451 ms / 0.3863 ms |
| Hardened startup verification | 37.6843 ms |
| Scheduler verify-only cycle | 50.4286 ms |

Loopback alert/verifier/remote publication numbers are not external alerting or external anchor performance.

## 13. Remaining limitations

- **BLOCKED:** independent external trust anchor not deployed; immutability/retention and independent verification not demonstrated; no provider account/credentials/admin separation/paid authorization.
- **BLOCKED:** external alerting destination not configured and no authorization to send real notifications; all alert delivery tests use loopback fixture.
- **BLOCKED:** persistent Windows Task Scheduler task not installed (explicit approval required); supervisor lifecycle verified only as real child process in tests; no installed-task evidence.
- **BLOCKED:** real external-anchor rollback/recovery drill not executed; M010 simulation and M011 drill automation are not counted as completion.
- Deployment readiness is only as trustworthy as the machine-readable evidence file; report cross-checks loopback/non-hardened conflict but real external evidence/attestation must be produced by authorized operators and protected from tampering.
- No hardware-backed KMS/HSM/TPM signer (explicitly out of scope M011; `hardware_backed_kms=false`; deployment validation rejects false hardware claims).
- No production readiness, third-party audit, or unverified NU8 compatibility claims.
- Local zecd testnet wallets remain test-only (loopback RPC, testnet TAZ); no mainnet.

## 14. Explicit production-readiness assessment

**CIPHERUS M011 is PARTIALLY_COMPLETE and NOT production-ready.**

Completed: evidence-based readiness reporting, external-anchor/alerting deployment prerequisites/automation, alert transport hardening and loopback fault tests, Windows supervisor deployment scripts and dry-run evidence, rollback drill tooling, 14 new deterministic tests, full regression (`1099 passed, 2 skipped`), demos/compile/hash/evidence preservation checks.

Not complete (must remain false until actually deployed/verified/approved):

- `external_anchor_deployed=false` — BLOCKED
- `external_anchor_immutable=false` — BLOCKED
- `independent_verification_passed=false` — BLOCKED
- `external_alerting_deployed=false` — BLOCKED
- `external_alert_delivery_verified=false` — BLOCKED
- `persistent_supervisor_installed=false` — BLOCKED pending explicit approval
- `external_rollback_drill_passed=false` — BLOCKED
- `hardware_backed_kms=false` — out of scope / not implemented

To move to COMPLETE, provide the external credentials/infrastructure/authorization and approval listed in sections 5–9, execute actual deployments/verification/alert send/supervisor installation/external rollback drill, update machine-readable evidence from actual results only, and rerun full verification. Do not downgrade acceptance criteria or treat simulations as external deployment.
