# External Trust Anchor Architecture (Milestone 008)

## 1. Why a local database cannot verify itself

Milestone 007 documented that local hash chains and SQLite triggers cannot independently prevent:

- complete database replacement;
- restoring an older database or older policy state;
- deleting/truncating recent audit events;
- recomputing local hashes and hash chains after modifying records;
- replacing locally stored checkpoints.

A trusted checkpoint stored outside the local database trust domain closes these gaps **only if it is
independently administered or otherwise cannot be rolled back by the same attacker**. Milestone 008
implements the provider-independent architecture, signed monotonic checkpoint format, verification
outcomes, rollback detection and recovery model. A **local development provider** is implemented for
deterministic tests/demos. An independently administered external provider is **NOT DEPLOYED** in this
milestone (no external service/credentials were available, and an unverified integration was not faked).

## 2. Explicitly distinct security levels

These levels are not equivalent and must not be conflated in documentation or operations:

1. **Local hash integrity** — canonical content/envelope hashes and per-record/journal hash chains inside
   a SQLite DB (`record_integrity.py`). Detects accidental/in-place edits and missing journal events if
   the attacker does not recompute all local hashes.
2. **Local append-only storage** — SQLite triggers rejecting UPDATE/DELETE on journal/audit/assessment
   tables plus atomic transactions. Protects against ordinary application bugs and simple SQL writes,
   not an attacker who can drop/replace triggers or rewrite the database file.
3. **External checkpoint anchoring** — signed monotonic checkpoints stored via a `TrustAnchorProvider`
   outside the database. With an *independently administered* provider, detects rollback/replacement/
   recomputation. With the **local development provider** in this milestone, checkpoints and the dev
   signing key sit on the same host: it gives format/chain/verification mechanics and catches local DB
   rollback relative to the anchor directory, but **does not independently protect against an attacker
   who can roll back/replace both the database and the anchor directory**.
4. **Independently administered immutable storage** — e.g. object storage with retention/versioning in a
   separate account/trust domain, transparency log, or remote service with independent credentials.
   Provider interface is ready; **not implemented/deployed**.
5. **Hardware-backed trust services** — remote signer/HSM/TPM-backed checkpoint signing with hardware
   isolation/attestation. **Not implemented; no hardware security is claimed or simulated.**

## 3. Components

| Module | Responsibility |
| --- | --- |
| `cipherus/trust_checkpoint.py` | Canonical checkpoint schema, hash/domain separation, Ed25519 signing/verification, chain verification |
| `cipherus/trust_anchor_provider.py` | Abstract provider interface (`publish_checkpoint`, `retrieve_checkpoint`, `get_latest_checkpoint`, `list_checkpoints`, `verify_checkpoint`, `get_capabilities`) and capability metadata |
| `cipherus/local_anchor_provider.py` | Local development file provider; explicitly reports `independent_trust_anchor=false`, `immutable_storage=false`, `rollback_protected=false` |
| `cipherus/trust_anchor.py` | Local state snapshot collection, comparison against trusted checkpoint, explicit outcomes, record-verification helper |
| `cipherus/trust_recovery.py` | Persistent trust states, fail-closed `TrustGate`, auditable recovery log |
| `cipherus/infrastructure_lab.py` | Offline 14-step demo (`infrastructure-demo`) |
| CLI `trust ...`, `integrity ...`, `infrastructure-info` | Operator inspection/checkpoint/verification commands with clear local-provider labelling |

## 4. Checkpoint format

Schema version: `cipherus-trust-checkpoint-v1`. Canonical compact sorted-key JSON, no floats. Fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | `cipherus-trust-checkpoint-v1` |
| `checkpoint_id` | Immutable id `cp_<first 24 hex of checkpoint_hash>` |
| `sequence` | Positive monotonic integer starting at 1 |
| `application_id` | Binds checkpoint to application (default `cipherus`) |
| `network` | Binds checkpoint to environment/network (`zcash-testnet`; testnet/mainnet never interchangeable) |
| `anchor_id` | Identifier of the anchor/provider configuration |
| `created_at` | Non-negative Unix timestamp; must not go backwards along the chain |
| `audit_event_count`, `audit_head_hash` | High-water mark + head hash of KMS audit hash chain |
| `treasury_policy_id`, `treasury_policy_version`, `treasury_policy_hash` | Active Treasury Policy high-water mark (or all null when no policy exists) |
| `journal_heads` | Map `{store_name: {"count": N, "head_hash": H}}` for record-integrity journals (policy, payments, invoice, fraud) |
| `previous_checkpoint_hash` | Zero hash for sequence 1; otherwise previous `checkpoint_hash` |
| `checkpoint_hash` | `SHA-256("CIPHERUS-TRUST-CHECKPOINT-V1\n" || canonical_json(body_without_hash_and_authentication))` |
| `authentication` | `{"algorithm":"Ed25519","public_key":"<unpadded base64url>","signature":"<unpadded base64url>"}`; signature is Ed25519 over `"CIPHERUS-TRUST-CHECKPOINT-SIG-V1\n" || checkpoint_hash` |

Checkpoints contain **only hashes, counts, version numbers and identifiers**. They must not contain
private keys, wallet credentials, seed phrases, spending/viewing keys, raw invoices, payment memos or
customer information. Verification rejects unexpected fields and malformed metadata.

## 5. Provider interface and capabilities

`TrustAnchorProvider` methods:

- `publish_checkpoint(fields)` — assigns next monotonic sequence/previous hash, signs, stores immutably; rejects reserved fields and identity mismatches.
- `retrieve_checkpoint(checkpoint_id)` — immutable checkpoint lookup.
- `get_latest_checkpoint()` — latest pointer target.
- `list_checkpoints()` — full chain (for chain verification).
- `verify_checkpoint(checkpoint, public_key_b64=..., expected_application_id=..., expected_network=...)`.
- `get_capabilities()` → `AnchorCapabilities` (`provider_type`, `independent_trust_anchor`, `immutable_storage`, `rollback_protected`, `supports_remote_attestation`, `supports_append_only_chain`, notes).
- `anchor_public_key_b64` property.

### Local development provider

`LocalAnchorProvider(directory, application_id, network, anchor_id, private_key=None, clock=None)`:

- Stores `anchor.json` metadata, `dev_anchor_key.json` (development Ed25519 signing key when no key is
  supplied; clearly labelled warning; owner-only where supported), `checkpoints/cp_*.json`, `latest.json`.
- Enforces a process/thread + file lock for serialized publication; immutable exclusive checkpoint file
  creation; atomic pointer replacement; timestamp/sequence monotonicity; self-verification before publish.
- Rejects reopening the same directory with different `application_id`/`network`/`anchor_id` or a
  different signing key (no silent new chain/key).
- Capabilities explicitly report `provider_type=local_development_file_store`,
  `independent_trust_anchor=false`, `immutable_storage=false`, `rollback_protected=false`.

**Limitation test:** `test_local_anchor_cannot_detect_rollback_when_database_and_anchor_are_both_restored`
demonstrates that restoring both DB copies and the old anchor directory yields `TRUSTED` under the local
provider. This is why independent rollback protection is marked **NOT DEPLOYED** until an external
provider is integrated and independently administered.

### Future provider readiness

- Remote signing / HSM-backed service: implement provider publish/verify using the hardware-backed key;
  checkpoint format and CIPHERUS comparison logic stay unchanged.
- Independently controlled object storage with retention/WORM: store each immutable checkpoint file by
  `checkpoint_id`; maintain an independently controlled latest/sequence source or read the provider's
  retained chain; verification key pinned outside the local host.
- Transparency log: publish checkpoint hash/record; retrieve inclusion proof; verify against log key.
- Requirements for any future provider: no silent key/chain reset, monotonic sequence, verifiable
  signature/hash, identity/network binding, independent administration, availability failure treated as
  `ANCHOR_UNAVAILABLE` (fail closed).

## 6. Evaluation, outcomes and comparison rules

`collect_local_state(policy_db=..., key_db=..., store_paths=...)` gathers:

- KMS audit count/head (opens `KeyStore`, which also verifies schema triggers);
- active Treasury Policy id/version/hash from `PolicyStore`;
- `journal_head()` for each configured store DB;
- a read-only prefix resolver (`audit_hash_at(count)`, `journal_hash_at(store, seq)`) used to compare
  local history at the checkpointed high-water marks.

`evaluate_trust(snapshot, provider, expected_application_id, expected_network, public_key_b64=None,
last_seen_checkpoint_id=None, last_seen_checkpoint_sequence=None)` returns `TrustEvaluation(outcome,
valid, message, errors, checkpoint_id/sequence/hash, local_state, uncheckpointed)`.

| Outcome | Meaning | Examples |
| --- | --- | --- |
| `TRUSTED` | Local state is consistent with the latest trusted checkpoint; local may be ahead with uncheckpointed events (a new checkpoint is advised) | Exact match, or local audit/journal prefix at checkpoint count equals checkpoint head and local has only new appended events |
| `STALE_LOCAL_STATE` | Local state is behind only in financial record journals (audit and policy high-water marks still match) | Restored older payments DB only |
| `ROLLBACK_DETECTED` | Local audit chain count and/or policy version is older than trusted checkpoint; or latest checkpoint sequence regressed below remembered high-water mark | Restored old DB/KMS/policy snapshot; old checkpoint substituted after cp2 was observed |
| `CHECKPOINT_MISMATCH` | Local history diverges at/after checkpointed counts, policy hash mismatches at same version, wrong app/network, unanchored local journal store, or a different checkpoint at the remembered sequence | Recomputed local journal hashes after tamper; checkpoint from another application/network; replaced checkpoint at same sequence |
| `ANCHOR_UNAVAILABLE` | No provider or no checkpoint exists yet / provider unreachable | Fresh anchor directory, provider None, missing pointer handled as unavailable/corrupt depending on error |
| `VERIFICATION_FAILED` | Checkpoint/provisioning data fails format, hash, signature, key pinning or corruption checks | Bit-flipped checkpoint field, bad signature, wrong public key, corrupt anchor metadata/file |

Comparison details: if local is ahead in audit count, the resolver checks the local audit hash at the
checkpoint count equals the checkpoint head; same for each journal store's `journal_hash_at_seq`. Policy
rollback is detected by version behind checkpoint; same-version hash mismatch is `CHECKPOINT_MISMATCH`.
Evaluation does not automatically repair or rewrite local data.

## 7. Lifecycle

- **Initial checkpoint**: provider has no latest checkpoint → publish sequence 1 with zero previous hash.
  `evaluate_trust` before any checkpoint returns `ANCHOR_UNAVAILABLE`; a trusted chain is never silently
  re-initialized when an existing checkpoint is expected/missing.
- **Periodic/explicit checkpoint**: `create-checkpoint` CLI verifies local record integrity first; tampered
  local state is refused; valid local state publishes next monotonic checkpoint.
- **Verification**: `trust verify-checkpoint`, `trust verify-chain`, `trust status`, `trust inspect`.
- **Detecting older local state / unexpected audit head changes / policy rollback / checkpoint replacement**
  as per outcome table. CLI `trust status` records observed trusted checkpoint high-water marks in the
  trust-state store so a later latest-pointer regression/replacement is detectable.
- **Anchor unavailable / verification failure**: caller should call `TrustStateManager.record_trust_failure`
  (CLI `trust status --enforce`) → `TRUST_VERIFICATION_REQUIRED` or `QUARANTINED`; see
  `docs/RECOVERY_PROCEDURES.md`.

## 8. Integration and fail-closed behavior

- `PaymentOrchestrator(..., trust_gate=gate)`: blocks `approve`/`approve_with_decision`/`execute`/
  `retry_after_review` unless state allows; reconciliation of an existing broadcast (`reconcile`) remains
  allowed so an existing transaction is not stranded.
- `PolicyStore(..., trust_gate=gate)`: blocks `add_policy` unless allowed.
- `KeyManagementService(..., trust_gate=gate)`: blocks admin mutations and `sign_with_key` unless allowed.
- Gate failures produce structured `operation_blocked_by_trust_state` errors; default (`trust_gate=None`)
  preserves existing behavior/tests. Embedders must wire the gate for fail-closed operation.
- Trust evaluation/checkpoint commands fail closed with nonzero exit codes on any non-`TRUSTED` outcome.

## 9. What is NOT DEPLOYED

- An independently administered external trust anchor provider (remote immutable storage, transparency
  log, remote/HSM signing). The interface and deterministic local provider are complete and tested;
  independent rollback protection is **NOT DEPLOYED**.
- External checkpoint monitoring/alerting and automatic periodic scheduler (checkpoints are explicit or
  caller-driven; no background daemon).
- External anchoring of anything beyond the listed audit/policy/journal heads (e.g. per-row content is
  represented only via journal heads).


## 10. M009 addendum (external trust infrastructure & operational hardening)

- `TrustAnchorProvider` now includes `get_latest_sequence()`, `verify_monotonic_progression()`, `detect_conflicts()`, `health()` / `ProviderHealth`, provider identity, and capability fields (`retention_verified`, `provider_identity`, `remote`). Defaults preserve M008 providers.
- Providers added: `DeterministicFakeAnchorProvider` (in-memory test double; explicitly NOT an anchor) and `HttpTrustAnchorProvider` (authenticated remote HTTP protocol with pinned identity/key, signed checkpoint validation, conflict handling, safe GET retries, ambiguous POST timeout handling). Remote provider is loopback-stub tested only; **no independently administered external anchor is deployed/verified** (`external_anchor_deployed=false`).
- Hardened profile (`security_runtime.py`) requires provider policy compliance (independent/immutable/retention verified), valid non-stale monotonic chain/head, startup local verification TRUSTED, persistent recovery store and no downgraded config; startup fails closed otherwise. Owned TrustGate is mandatory in constructors and at protected operations while hardened runtime is active.
- `CheckpointScheduler` adds periodic/explicit publication+verification, persisted state, lease-lock overlap protection, bounded exponential backoff, freshness policy, structured health/incidents and graceful shutdown. TrustGate freshness checks block critical operations when stale.
- Recovery is authenticated/replay-protected (`recovery_auth.py`) and detailed in `docs/SECURITY_AUDIT_M009.md` / `docs/OPERATIONS_RUNBOOK_M009.md`. External deployment requirements and remaining limitations are documented there.


## 11. M010 addendum - independent verification, deployment status & backup rollback

- `cipherus/independent_verifier.py` + `scripts/independent_verify.py` + `trust independent-verify` provide read-only pinned verification of remote or offline checkpoint history (no application DB/runtime, no publish permission), distinguishing valid remote chain, valid offline local-trust-only bundle, provider unavailable, incomplete history, rollback, invalid signature, identity/network mismatch, conflict, broken chain and stale checkpoint with exit codes 0/2/3/4/5/6/7/8.
- Deployment automation (`scripts/external_anchor_preflight.py`, `scripts/external_anchor_publish.py`, secret-free examples, checklist in `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md`) is implemented, but **no independent external anchor is deployed/externally verified** (`external_anchor_deployed=false`; no independent account/credentials/paid authorization). Loopback tests remain local test doubles only. Deployment report requires hardened non-loopback provider + operator attestation + successful pinned independent verification before reporting true.
- Backup/restore validation (`cipherus/backup_restore.py`) compares restored journal heads/records/recovery/payment/reservation state with the external anchor and never auto-resumes; 10-step rollback exercise completed only with disposable data + loopback anchor stub (SIMULATED) - see `docs/RESTORE_AND_ROLLBACK_M010.md`.
