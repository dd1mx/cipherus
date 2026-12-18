# Trust Failure and Recovery Procedures (Milestone 008)

## 1. Trust states

`cipherus/trust_recovery.py` persists trust state in SQLite (`TrustStateManager`) and enforces operation
permissions through `TrustGate`.

| State | Meaning | Read-only audit / inspection | New payments (approve/execute) | Policy changes | Key admin / signing | Recovery actions |
| --- | --- | --- | --- | --- | --- | --- |
| `NORMAL` | Trust state verified/allowed | YES | YES | YES | YES | — |
| `DEGRADED` | Operator-declared degraded mode | YES | NO | NO | NO | `begin_recovery` |
| `TRUST_VERIFICATION_REQUIRED` | Anchor unavailable / trust could not be verified | YES | NO | NO | NO | `begin_recovery` |
| `QUARANTINED` | Rollback, checkpoint mismatch, record integrity failure or verification failure detected | YES | NO | NO | NO | `begin_recovery` |
| `RECOVERY_PENDING` | Authorized recovery in progress against a referenced trusted checkpoint | YES | NO | NO | NO | `complete_recovery` (only if verification outcome is `TRUSTED`) |
| `RECOVERED` | Recovery verified; explicit resume pending | YES | NO | NO | NO | `resume` |

`read`, `audit`, `trust.verify`, `recovery.status` and `payment.reconcile` (reconciling an already
broadcast payment so an in-flight transaction is not stranded) remain allowed in every state. In `NORMAL`
all operations are allowed. The authoritative table is `trust_recovery.STATE_OPERATION_POLICY` and
`_ALLOWED_BY_STATE`.

Wiring:

- `PaymentOrchestrator(..., trust_gate=gate)` — approvals/execute/retry blocked when not allowed;
  `reconcile` remains allowed.
- `PolicyStore(..., trust_gate=gate)` — `add_policy` blocked when not allowed.
- `KeyManagementService(..., trust_gate=gate)` — admin mutations and `sign_with_key` blocked when not
  allowed.
- CLI/daemon callers must call `TrustStateManager.record_trust_failure(outcome, message)` (or
  `trust status --enforce`) when verification is not `TRUSTED`.

## 2. Trust failure triggers and automatic state changes

`record_trust_failure(outcome, message, now=None)` is serialized under `BEGIN IMMEDIATE` and never
downgrades `QUARANTINED`/`RECOVERY_PENDING` to a weaker state:

| Verification outcome | Resulting state |
| --- | --- |
| `ANCHOR_UNAVAILABLE` | `TRUST_VERIFICATION_REQUIRED` |
| `STALE_LOCAL_STATE` | `QUARANTINED` |
| `ROLLBACK_DETECTED` | `QUARANTINED` |
| `CHECKPOINT_MISMATCH` | `QUARANTINED` |
| `VERIFICATION_FAILED` | `QUARANTINED` |
| `TRUSTED` | No automatic state change; a quarantined state is not auto-cleared |

Every automatic or manual transition appends an event to `trust_recovery_events` with: timestamp, actor
(`system:trust-check` or authorized admin), non-empty reason, previous state, new state, checkpoint
reference, affected record/store names, previous event hash, event hash (domain
`CIPHERUS-TRUST-RECOVERY-V1\n`). Triggers reject UPDATE/DELETE on the event log. `verify_events()` checks
sequence, hash links and event hashes. Recovery never deletes or rewrites original financial rows,
journals, KMS audit events, checkpoints or prior recovery events.

## 3. Operator procedure — detection and quarantine

1. Run verification: `python -m cipherus trust status --anchor-dir ... --policy-db ... --payments-db ...
   --key-db ... [--invoice-db ... --fraud-db ...] [--enforce]` and/or
   `python -m cipherus trust verify-records ...`, `integrity verify --store ... --db ...`.
2. If outcome is not `TRUSTED`, stop new payment approvals, policy changes and key administration. Use
   `--enforce` (or the embedding service) so the state becomes `QUARANTINED` or
   `TRUST_VERIFICATION_REQUIRED` and `TrustGate` blocks those operations.
3. Preserve forensic evidence: copy (do not overwrite) the affected SQLite databases, `-wal`/`-shm` files
   if present, anchor directory, KMS key directory/metadata, application logs and recovery DB. Keep
   original files in place or in a quarantine evidence folder; do not "fix" rows in place.
4. Read-only audit inspection remains available in every state; existing payment reconciliation remains
   allowed to settle an already-broadcast payment.

## 4. Authorized recovery procedure

Recovery is **explicit and auditable**; no automatic repair exists for ambiguous financial outcomes.

1. **Identify the trusted checkpoint reference.** Determine the last known-good trusted checkpoint
   (`checkpoint_id`, `sequence`) using `trust inspect <id>` / `trust verify-chain` and an out-of-band
   record of the trusted checkpoint. Never trust a checkpoint that only exists in the potentially
   compromised local anchor directory without verifying it through an independent channel/public key.
   With the local development provider, an attacker who controls both DB and anchor directory is a
   documented limitation; recovery to an independently known checkpoint still requires the operator's
   external knowledge/backup.
2. **Begin recovery as an authorized administrator** (allowed identities are configured on
   `TrustStateManager`, default `admin-primary`; CLI `--admin` for status/recovery helpers must be
   backed by the operator's real admin authentication in production):
   - `manager.begin_recovery(actor, reason, checkpoint_id=..., checkpoint_sequence=...,
     affected_records=[...], now=...)`
   - Required: actor ∈ allowed admins, non-empty reason, checkpoint_id (24-hex-prefixed `cp_...`),
     optional positive sequence; current state must be `DEGRADED`, `TRUST_VERIFICATION_REQUIRED` or
     `QUARANTINED`.
   - Result: `RECOVERY_PENDING`, critical operations remain blocked.
3. **Restore consistent state from a verified backup**, or otherwise repair the divergence outside the
   live store (e.g., restore earlier accepted database snapshots that correspond to the trusted
   checkpoint; do not hand-edit rows unless following a documented incident-specific forensic plan).
   Keep the compromised/quarantined copies as evidence.
4. **Re-verify** against the trusted checkpoint and verify record integrity and checkpoint chain:
   `evaluate_trust(...)` should return `TRUSTED`; `verify_local_records(...)` valid; anchor chain valid.
   If verification is not `TRUSTED`, recovery cannot complete; investigate and repeat from step 1/3.
5. **Complete recovery:** `manager.complete_recovery(actor, reason, verification_outcome="TRUSTED",
   checkpoint_id=..., checkpoint_sequence=..., affected_records=[...], now=...)` → `RECOVERED`.
   Completion is refused for any outcome other than `TRUSTED`.
6. **Resume normal operation:** `manager.resume(actor, reason, now=...)` → `NORMAL`. Only now does
   `TrustGate` allow new payment approvals/execution, policy changes and key operations.
7. **Confirm audit trail:** `manager.verify_events()` valid, events contain actor, reason, affected
   records, checkpoint reference, previous/new state. Preserve the recovery DB as incident evidence.
8. **Post-incident:** create a new checkpoint after new legitimate activity; if the old checkpoint chain
   is suspect, rotate anchor signing keys/admin credentials according to incident policy; review why
   the local state diverged (backup restore bug, disk corruption, malicious access).

## 5. Ambiguous financial outcomes

- Never auto-repair, auto-fail or auto-rebroadcast an ambiguous payment (`broadcast_unknown` /
  `broadcasting`). Follow the payment reconciliation procedure: reconcile via wallet history; an
  operator-reviewed retry (`retry_after_review`) requires a non-empty note and only re-broadcasts when
  reconciliation found no matching transaction and the intent is still valid. Recovery of trust state
  does not itself change any payment outcome.
- If database restoration reverts a payment that was actually broadcast, do not blindly resend after
  recovery: reconcile against wallet history (txid/memo/amount/address/time) before any retry.

## 6. CLI helpers

- `trust status [--enforce]` — evaluate trust state; `--enforce` records failure (quarantine/verification
  required) and persists trusted checkpoint high-water marks when `TRUSTED`.
- `trust create-checkpoint` — verifies local records then publishes next monotonic checkpoint.
- `trust verify-checkpoint <id>`, `trust verify-chain`, `trust verify-records`, `trust inspect <id>`.
- `integrity verify --store <...> --db <...>`, `integrity inspect <record_id> --store ... --db ...`.
- `infrastructure-demo` demonstrates quarantine and explicit recovery on isolated temporary data.
- Recovery state transition helpers are currently Python API (`TrustStateManager`) used by tests/demo;
  production operator CLI wrappers for `begin/complete/resume` are intentionally not added as unauthenticated
  shortcuts—embedding services must authenticate the administrator identity before calling them.

## 7. Tested recovery paths

- `tests/infrastructure/test_financial_recovery.py`: state policy matrix, authorization/reason/checkpoint
  checks, invalid transitions/completion only on TRUSTED, append-only tamper-evident event log,
  orchestrator/policy/KMS gate behavior in quarantine, end-to-end rollback → quarantine → restore cp2
  backups → verify → complete → resume → new payment succeeds.
- `tests/infrastructure/test_rollback_detection.py`: tampered/recomputed hashes, individual/whole DB
  rollback, policy/audit rollback, stale/foreign/wrong-network checkpoints, local-anchor same-trust-domain
  limitation.
- `tests/security/test_recovery.py` (M007): existing payment/invoice/fraud/KMS restart and crash recovery
  remains intact.
- `infrastructure-demo`: 14 explicit steps including quarantine, blocked approval, authorized recovery and
  final integrity verification.


## 8. M009 addendum ? authenticated recovery authorization

Direct manager recovery calls are no longer sufficient in hardened mode. `cipherus/recovery_auth.py` requires canonical signed administrator statements verified against the KMS registry (registered ACTIVE administrator identity, currently ACTIVE key belonging to that identity, administrator role now and at signing time). Statement binds operation, UUID request id, 32-byte nonce, actor, incident reference, reason, checkpoint id, expected sequence, affected records, creation/expiry. Default quorum: BEGIN=1, COMPLETE=2 distinct admins, RESUME=1, DEGRADE=1. Actor must be an approver; approvals are re-verified at execution (revoked admin/key invalidates). Requests/approvals/executions are append-only with replay/conflict protection and hash-chained execution evidence. Selected checkpoint is verified at the trust-anchor provider; completion requires outcome TRUSTED. Hardened runtime enables a manager authorization token so direct `begin_recovery/complete_recovery/resume/degrade` calls fail (`authenticated_recovery_required`). CLI workflow (`trust recovery request/approval/submit/completion/status`) and full operational incident runbook are in `docs/OPERATIONS_RUNBOOK_M009.md` and `docs/SECURITY_AUDIT_M009.md`. Recovery never rewrites historical financial records or auto-resolves ambiguous payments.


## 9. M010 addendum - backup/restore, interrupted recovery exercise and live testnet evidence

- Backup/restore validation (`docs/RESTORE_AND_ROLLBACK_M010.md`) preserves recovery state and unresolved broadcasts; restoring an old backup fails hardened startup closed and requires containment/quarantine then authenticated recovery. Never overwrite current DBs or rewrite historical rows automatically.
- A 10-step rollback exercise (disposable data + loopback anchor stub, explicitly SIMULATED) was completed: restore old backup -> hardened startup fails closed -> external checkpoint comparison detects old state -> quarantine -> payment execution blocked -> BEGIN with 1 admin -> simulated interruption/restart -> operator restores latest consistent DBs while retaining recovery evidence -> two-admin COMPLETE with TRUSTED -> RESUME -> normal operations. See `evidence/rollback-exercise-m010.json` and `docs/RESTORE_AND_ROLLBACK_M010.md`.
- Controlled live testnet resilience exercise recorded in `evidence/live-testnet-resilience-m010.json`: real testnet wallet ambiguity/process-restart scenarios preserved the no-automatic-rebroadcast invariant; anchor/restore/recovery live-equivalent scenarios use loopback anchor stub/temporary state and are labeled live-wallet-with-simulated-anchor or deterministic simulation. No live funds on mainnet; no wallet secrets in evidence.
- Recovery operational steps remain in `docs/OPERATIONS_RUNBOOK_M009.md`; deployment/alerting/supervisor/backup operations are in `docs/OPERATIONS_RUNBOOK_M010.md`. No external anchor/alerting/hardware KMS is claimed deployed/implemented.
