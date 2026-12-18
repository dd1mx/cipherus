# CIPHERUS M009 Operations Runbook — Hardened Trust, Recovery & Scheduler

This runbook documents how to operate the Milestone 009 security-hardened profile, trust provider,
checkpoint scheduler, authenticated recovery and monitoring. It also states what is **not deployed**.

## 1. Security status (honest capability table)

| Capability | Status |
| --- | --- |
| Local signed checkpoints | Implemented and tested (local development file provider) |
| Local rollback detection | Implemented and tested; same-trust-domain limitation documented |
| Deterministic fake anchor provider | Implemented and tested only; not an external anchor |
| Remote provider interface + authenticated HTTP provider | Implemented and tested against loopback stub |
| Independent external anchor | **NOT DEPLOYED / NOT EXTERNALLY VERIFIED** (`external_anchor_deployed=false` by default) |
| Security profiles (`development` / `security_hardened`) | Implemented and tested |
| Mandatory hardened TrustGate | Implemented and tested (process-wide fail-closed enforcement) |
| Authenticated recovery (roles, signing, quorum, replay protection) | Implemented and tested |
| Scheduler + freshness + monitoring | Implemented and tested |
| KMS registry / invoice duplicate-link / trust-config integrity | Implemented and tested |
| Live testnet fault injection | **NOT RUN** in M009 (local zecd RPC endpoints unavailable after environment restart); deterministic scenarios pass |
| Hardware-backed KMS / HSM / remote HSM signer | **NOT IMPLEMENTED / NOT CLAIMED** |

## 2. Local vs independent trust

- **Local development provider (`LocalAnchorProvider`)**: files on the same host as the databases; dev
  signing key in the same directory. Useful for tests/demos; **not independent**; an attacker who can
  restore both DB and anchor directory defeats rollback detection. Capabilities report
  `independent_trust_anchor=false`, `rollback_protected=false`.
- **Deterministic fake provider**: in-memory test double; never acceptable in hardened deployment
  (hardened startup rejects it unless explicitly misconfigured with fake capabilities; default policy
  requires independent administration).
- **Remote HTTP provider (`HttpTrustAnchorProvider`)**: authenticated protocol for an independently
  administered service. Its metadata is provider-reported; hardened startup requires independent,
  immutable storage with verified retention (configurable), but true independence must be established
  operationally and verified externally. This repository ships **no deployed external service**.
- **Hardware/HSM-backed signer**: not implemented. HTTP provider can use a signing seed supplied out of
  band via `CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE` (for test/controlled deployment); production should
  use a remote/HSM signing service behind the provider interface.

## 3. Security profiles configuration

Explicit JSON config (no implicit default upgrade/downgrade). Example hardened runtime config:

```json
{
  "provider": {
    "type": "http",
    "base_url": "https://anchor.example.invalid",
    "provider_id": "independent-anchor-prod-1",
    "token_file": "/secure/anchor-token",
    "expected_public_key_b64": "<pinned Ed25519 public key>",
    "application_id": "cipherus",
    "network": "zcash-testnet",
    "anchor_id": "prod-anchor-1",
    "publish": false,
    "require_https": true
  },
  "state_paths": {
    "policy": "/var/lib/cipherus/policy.sqlite3",
    "payments": "/var/lib/cipherus/payments.sqlite3",
    "keys": "/var/lib/cipherus/kms.sqlite3",
    "invoice": "/var/lib/cipherus/invoice.sqlite3",
    "fraud": "/var/lib/cipherus/fraud.sqlite3"
  },
  "security_profile": {
    "profile": "security_hardened",
    "application_id": "cipherus",
    "network": "zcash-testnet",
    "anchor_id": "prod-anchor-1",
    "require_independent_anchor": true,
    "require_immutable_storage": true,
    "require_retention_verified": true,
    "require_startup_checkpoint": true,
    "require_startup_verification": true,
    "require_fresh_checkpoint_at_startup": true,
    "max_checkpoint_age_seconds": 3600,
    "max_verification_age_seconds": 900,
    "recovery_db": "/var/lib/cipherus/trust_state.sqlite3",
    "config_store_db": "/var/lib/cipherus/trust_config.sqlite3"
  },
  "scheduler": {
    "state_db": "/var/lib/cipherus/scheduler.sqlite3",
    "interval_seconds": 300,
    "retry_base_seconds": 5,
    "retry_max_seconds": 300,
    "lock_lease_seconds": 120,
    "max_checkpoint_age_seconds": 3600,
    "max_time_since_publication_seconds": 3600,
    "max_verification_age_seconds": 900,
    "max_consecutive_publication_failures": 3
  },
  "status_file": "/var/lib/cipherus/monitor/status.json"
}
```

Environment-based profile config is also supported (`SecurityProfileConfig.from_env`):
`CIPHERUS_SECURITY_PROFILE=development|security_hardened`, `CIPHERUS_APPLICATION_ID`,
`CIPHERUS_NETWORK`, `CIPHERUS_ANCHOR_ID`, `CIPHERUS_REQUIRE_INDEPENDENT_ANCHOR`,
`CIPHERUS_REQUIRE_IMMUTABLE_STORAGE`, `CIPHERUS_REQUIRE_RETENTION_VERIFIED`,
`CIPHERUS_REQUIRE_STARTUP_CHECKPOINT`, `CIPHERUS_REQUIRE_STARTUP_VERIFICATION`,
`CIPHERUS_REQUIRE_FRESH_STARTUP`, `CIPHERUS_MAX_CHECKPOINT_AGE_SECONDS`,
`CIPHERUS_MAX_VERIFICATION_AGE_SECONDS`, `CIPHERUS_TRUST_RECOVERY_DB`, `CIPHERUS_TRUST_CONFIG_DB`,
`CIPHERUS_TRUST_STATUS_FILE`, `CIPHERUS_EXTERNAL_ADMIN_ATTESTATION`. Unknown/invalid values raise
`invalid_security_profile`. Secrets are never accepted in JSON config; provider token comes from
`--token-file`/`token_file` or env `CIPHERUS_TRUST_ANCHOR_TOKEN`, anchor signing seed from
`CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE` (owner-only, never logged).

Startup validation (hardened): provider configured/available; independent + immutable + retention
verified per policy (local/fake rejected); existing valid non-stale checkpoint chain with latest as head
and no conflicts; recovery/trust-state store required and in NORMAL/RECOVERED; local state paths required
and startup `evaluate_trust` + record verification must be `TRUSTED`; config store integrity valid and not
downgraded. Any failure rejects startup; there is no fallback to development/local-only mode.

Development profile is explicit: `profile="development"`; health reports
`development_local_only_degraded_trust`, `independent_administration_established=false`, and legacy
constructors without a gate remain usable only there.

## 4. TrustGate enforcement model

- When a hardened runtime is active in the process, every critical service constructor must receive the
  **runtime-owned** `TrustGate`; missing (`hardened_trust_gate_required`) or foreign
  (`hardened_untrusted_gate`) gates fail closed. Objects created before activation or with `.trust_gate`
  removed later fail at each protected operation.
- Protected operations: `approval.create`, `approval.sign`, `payment.approve`, `payment.execute`,
  `policy.add`, `key.admin`, `key.sign`, `key.rotate`, `key.revoke`, `key.assign`, `trust.configure`.
  Direct approval creation/signing, managed approval creation, PaymentOrchestrator approve/execute/retry,
  PolicyStore add_policy, KeyManagementService admin/sign and TrustConfigStore changes all consult the
  runtime guard. Scheduler and RecoveryAuthorizationService instances must be owned by the active
  hardened runtime (`hardened_scheduler_untrusted`, `hardened_recovery_service_untrusted`).
- Critical operations require trust state `NORMAL` and fresh checkpoint state; otherwise blocked with
  `operation_blocked_by_trust_state` or `trust_checkpoint_stale`. Read-only inspection/audit and
  reconciliation of already-broadcast payments remain allowed. Ambiguous broadcast states are never
  automatically rebroadcast or auto-resolved.
- Compose services after `start_security_runtime(..., activate=True)` (or `build_runtime_from_config`)
  and pass `runtime.gate` to stores/orchestrator/KMS; scheduler binds runtime gate freshness check.

## 5. Authenticated recovery authorization model

1. Trust failure (`ROLLBACK_DETECTED`, `CHECKPOINT_MISMATCH`, `VERIFICATION_FAILED`,
   `STALE_LOCAL_STATE`, record `record_integrity_failure`) → `QUARANTINED`; `ANCHOR_UNAVAILABLE` →
   `TRUST_VERIFICATION_REQUIRED` (`TrustStateManager.record_trust_failure` / `trust status --enforce`).
2. Recovery requires signed administrator requests verified against KMS registry: registered ACTIVE
   administrator identity + currently ACTIVE key with `administrator` role now and at signing time.
   Statement fields: operation (`RECOVERY_BEGIN/COMPLETE/RESUME/DEGRADE`), UUID request id, 32-byte nonce,
   actor, incident ref, reason, checkpoint id, expected sequence, affected records, created/expired times
   (≤24h). Quorum defaults: BEGIN=1, COMPLETE=2 distinct admins, RESUME=1, DEGRADE=1. Actor must be an
   approver. Approvals are re-verified at execution (revoked admin/key invalidates).
3. Replay/conflict protection: append-only requests/approvals/executions with unique request/identity/
   signature constraints; same request id with different content rejected; executed request replay
   rejected. Selected checkpoint is verified at the trust-anchor provider with matching sequence/app/
   network; completion requires `verification_outcome="TRUSTED"` (optional local evaluation check).
4. In hardened mode the trust state manager requires an internal authorization token and direct
   `begin_recovery/complete_recovery/resume/degrade` calls fail (`authenticated_recovery_required`).
5. CLI workflow (admin KMS key/passphrase via env/hidden prompt; no secrets as args):
   - `trust recovery request ... --out request.json --submit --recovery-db ...` (signs request as an admin)
   - `trust recovery approval --statement-file request.json --actor <second-admin> --key-id ... --out approval.json --submit --recovery-db ...`
   - `trust recovery submit --recovery-db ... --key-db ... --request-id <id> --execute --anchor-dir ...` (or approval files)
   - `trust recovery completion --recovery-db ... --key-db ... --request-id <id> --verification-outcome TRUSTED --anchor-dir ...`
   - `trust recovery status --recovery-db ... --key-db ...`
   `request`/`approval` signing uses `_kms_passphrase()` (env `CIPHERUS_KMS_PASSPHRASE` or hidden
   prompt); state-changing commands only accept signed approvals.
6. Operator must preserve compromised DB/anchor copies as forensic evidence; recovery never rewrites
   historical financial rows or auto-resolves ambiguous payments.

## 6. Scheduler deployment

- Run as a supervised long-lived process per trust domain using `CheckpointScheduler.serve()`/
  `start_background()` and `stop()` on shutdown (graceful stop event). CLI single cycle:
  `scheduler run-once --scheduler-config config.json`; status:
  `scheduler status --scheduler-config config.json` or `trust scheduler-status`.
- Multiple scheduler processes may share the same scheduler state DB; SQLite lease lock ensures only one
  publishes at a time; others skip with `overlapping_execution_locked`. Local file provider separately
  serializes checkpoint publication; remote provider rejects conflicting sequences with
  `conflicting_checkpoint` and scheduler re-verifies provider chain instead of forking.
- Scheduler verifies provider health/chain/conflicts/local records/trusted state before publishing;
  refuses to publish during quarantine/recovery-required, record tampering, rollback/mismatch or provider
  regression/replacement/conflict; detects provider older/replaced checkpoint vs last verified sequence.
- Failures persist consecutive failure count, error code/message and next retry with bounded exponential
  backoff (`min(base*2^(n-1), max)`). Success resets counters. Backoff window skips attempts.
- Freshness limits: max checkpoint age, max time since publication, max verification age, max consecutive
  failures. When stale, health reports degraded with reasons/incidents and `TrustGate` blocks critical
  operations (`trust_checkpoint_stale`). Scheduler republish restores freshness once healthy. Without a
  scheduler, hardened runtime freshness expires at `max_verification_age_seconds` until `verify_now` is
  called (e.g., explicit periodic job/CLI/status-driven verification).

## 7. Monitoring and alerting

- `scheduler.monitor_health()` / `trust scheduler-status` / `scheduler status`: provider type/identity/
  availability/independent/immutable/rollback/retention, latest local and remotely confirmed checkpoint,
  sequence consistency, last successful publication/verification timestamps, checkpoint/verification age,
  consecutive failures/last error/next retry, TrustGate/trust state, recovery state, freshness,
  unresolved trust incidents. `secrets_included=false`.
- Optional `status_file` written atomically after each cycle/failure for external collectors.
- `hardened-diagnostics --runtime-config config.json` validates startup and prints health; nonzero exit on
  failure. `provider health` reports provider availability/identity/capabilities without claiming
  deployment. `trust incidents` lists trust-state/provider/freshness incidents.
- Alert on: `unresolved_trust_incidents` non-empty, freshness degraded, provider unavailable, consecutive
  failures ≥ configured threshold, checkpoint age/verification age over limits, trust state not NORMAL,
  `external_anchor_deployed=false` in any environment claimed to be independently anchored.

## 8. Backup and restore procedures

- Back up SQLite DBs using SQLite backup/consistent snapshot while scheduler/payments are quiescent or
  with WAL-safe backup tooling; include policy, payments, invoice, fraud, KMS DB + encrypted key files +
  provider metadata, trust state/auth DB, scheduler DB, trust config DB, and the trust anchor directory
  EXCEPT the dev signing key should not be the sole copy for independent anchoring.
- For independent deployments, the trusted checkpoint chain must live in an independently administered
  immutable store with retention/versioning verified; local copies are cache/recovery aids only.
- Restore is not automatic: after restoring backups, compare local state with latest trusted checkpoint
  (`trust verify`/`evaluate_trust`), verify record integrity (`trust verify-records` / `integrity verify`),
  verify checkpoint chain; if rollback/mismatch/tamper is detected the system stays/enters quarantine and
  the authenticated recovery procedure above is required. Restoring an old DB while a newer trusted
  checkpoint exists yields `ROLLBACK_DETECTED`/`STALE_LOCAL_STATE`; restoring both DB and local anchor
  directory is the documented local-provider limitation.
- Never edit payment/reservation/journal rows or rewrite historical evidence to make checks pass.

## 9. Operational incident runbook

1. **Detect:** monitoring/freshness/status/scheduler failure or testnet/ops alert.
2. **Preserve evidence:** copy DBs (including journals), anchor directory/checkpoint chain, scheduler
   state DB, recovery/auth DB, KMS files/metadata, logs; do not overwrite/repair in place.
3. **Contain:** ensure hardened runtime quarantines (`trust status --enforce` or
   `manager.record_trust_failure`); TrustGate blocks approvals/execution/policy/key/config changes;
   use read-only inspection/reconciliation for in-flight broadcasts; never auto-rebroadcast ambiguous
   transactions.
4. **Diagnose:** check `trust recovery status`, `trust incidents`, `provider health`,
   `scheduler status`, `trust verify-records`, `integrity verify`, provider chain health, admin/key
   registry status.
5. **Plan recovery:** choose independently trusted checkpoint id/sequence and backup/restore or repair
   path; obtain incident reference/reason; ensure required administrator(s) and keys are active; use
   signed requests/quorum (2 admins for RECOVERY_COMPLETE).
6. **Execute recovery:** begin → restore consistent state → verify local trust/records/chain TRUSTED →
   complete with TRUSTED outcome → resume NORMAL; verify recovery/auth execution logs.
7. **Post-incident:** create new checkpoint, run full integrity verification, rotate compromised admin
   keys/passphrases/provider tokens externally, review why divergence occurred; do not delete incident
   evidence.
8. **Ambiguous payment:** reconcile via wallet history; only if no matching transaction and intent valid,
   an operator-reviewed retry (`retry_after_review`, non-empty note) may rebroadcast; never automatic.
   Recovery does not change payment outcomes.

## 10. External provider deployment requirements (NOT DEPLOYED here)

To claim an independent external anchor is deployed, all must hold and be evidenced:

1. Independently administered storage/service in a separate account/trust domain with credentials not
   accessible to the CIPHERUS host/database attacker; provider identity pinned by operator
   (`provider_id`, `application_id`, `network`, `anchor_id`, pinned Ed25519 public key).
2. Immutability actually enforced and verified (e.g., object lock/retention compliance mode, immutable
   versioning, WORM/transparency log), with configuration evidence (`retention_verified=true` only after
   verifying actual bucket/service configuration, not a default assumption).
3. Authenticated HTTPS endpoint implementing the `/v1/anchor`, `/v1/health`, `/v1/checkpoints...`
   protocol with server-enforced monotonic sequence/previous-hash conflict rejection and durable
   storage; bearer token protected as a secret; TLS verification enabled.
4. Anchor signing key held in an appropriate controlled signer (remote/HSM preferred; local seed via env
   key file is only for controlled/test deployment and must be protected).
5. Independent external verification of checkpoint chain/head and monitoring/alerting; operational
   backup/retention and incident procedures tested.
6. Only after deployment + successful external verification may dashboards/reports claim
   `external_anchor_deployed=true`; this repository reports false by default and does not verify
   independence automatically from provider self-reported metadata.

## 11. Remaining limitations

- Independent external anchor and hardware-backed KMS are not deployed/verified.
- Live testnet fault injection was not run in M009 (local zecd unavailable; deterministic scenarios pass).
- Local provider same-trust-domain rollback limitation remains.
- Hardened enforcement is per-process; processes not started via hardened runtime are development/legacy.
- PaymentStore/low-level store DML and direct SQLite/filesystem access are outside application gate;
  integrity journal/checkpoint detection applies unless attacker recomputes local hashes and DB+anchor are
  both compromised.
- No external alerting integration/supervisor service; monitoring is structured health/status output.
- Recovery quorum is configured 1-2 admins (no hardware attestation/m-of-n threshold beyond distinct
  KMS-registered admin identities); CLI signing uses local software KMS provider.
- Freshness without scheduler relies on explicit verification refreshing `last_verified_at`.
- No production readiness or third-party audit claim.
