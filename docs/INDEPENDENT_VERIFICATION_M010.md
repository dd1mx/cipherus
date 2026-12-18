# CIPHERUS M010 — Independent Checkpoint Verification

## 1. Purpose

`cipherus/independent_verifier.py`, `scripts/independent_verify.py` and the CLI command `cipherus trust independent-verify` verify signed checkpoint history without opening CIPHERUS application databases, without starting the hardened runtime, and without any ability to publish or modify checkpoints.

It answers: *does the pinned remote provider serve a complete, valid, monotonic, conflict-free, non-rolled-back checkpoint chain signed by the pinned key for the pinned application/network/anchor?* It also verifies offline exported bundles, clearly labelled as local trust only.

## 2. Trust root and pinned configuration

The verifier never trusts values returned by the remote provider as trust roots. Required pinned JSON config (`PinnedVerifierConfig`):

| Field | Meaning |
| --- | --- |
| `provider_url` | HTTPS base URL (HTTP allowed only for loopback tests) |
| `provider_id` | Expected remote provider identity |
| `expected_public_key_b64` | Pinned Ed25519 public key (base64url, 32 bytes) |
| `application_id` | Expected application id (e.g. `cipherus`) |
| `network` | Expected network (`zcash-testnet`) |
| `anchor_id` | Expected anchor id |
| `token_file` or `token_env` | Read bearer token from owner-only file or environment variable (never inline/in logs) |
| `timeout_seconds`, `max_retries`, `retry_backoff_seconds` | Bounded read-only GET retries with backoff |
| `require_https` | Default true; loopback HTTP exception only for tests |
| `max_checkpoint_age_seconds` | Optional staleness policy for latest checkpoint |
| `max_clock_skew_seconds` | Allowed future timestamp skew (default 300) |
| `expected_min_sequence` | Optional pinned minimum chain head sequence |
| `pinned_state_file` | Optional JSON high-water state: `last_verified_sequence`, `last_verified_checkpoint_id`, `last_verified_checkpoint_hash` |

Unknown config fields, missing required fields, invalid types/URLs and insecure non-loopback HTTP fail with `INVALID_VERIFIER_CONFIG` (exit 8). Secrets are not included in output (`pinned_config` shows `token_configured` only).

## 3. Remote verification procedure

`verify_remote()` performs read-only requests only:

1. `GET /v1/health` — timeout/unreachable/auth failure/unhealthy/5xx after bounded retries → `REMOTE_PROVIDER_UNAVAILABLE` (never success).
2. `GET /v1/anchor` — provider identity, public key, application, network, anchor id must exactly match pinned config; otherwise `PROVIDER_IDENTITY_MISMATCH` (exit 6) or `WRONG_NETWORK_OR_APPLICATION` for checkpoint content.
3. `GET /v1/checkpoints` — full history list (must be present).
4. `GET /v1/checkpoints/latest` (`404` allowed only to classify empty/missing history).
5. Verify every checkpoint with the pinned public key and pinned application/network using `verify_checkpoint` (canonical hash/id, structure, Ed25519 signature, bindings).
6. Detect duplicate/conflicting sequences (same sequence, different checkpoint id/hash) → `CHECKPOINT_CONFLICT` (exit 5).
7. Detect incomplete history: empty list, first sequence not 1, or any gap → `INCOMPLETE_HISTORY` (exit 3).
8. Verify zero previous hash for sequence 1, contiguous sequence and previous-hash links, non-decreasing timestamps → `BROKEN_CHAIN` (exit 5).
9. Verify `latest` is the verified chain head and present in history; missing/mismatched latest is not success (`INCOMPLETE_HISTORY`/`BROKEN_CHAIN`).
10. Rollback/replacement against pinned high-water/minimum: head below pinned minimum/high-water, previously verified sequence missing from history → `ROLLBACK_DETECTED` (exit 4); same previously verified sequence but different id/hash → `CHECKPOINT_CONFLICT`.
11. Optional staleness policy: age above maximum or timestamp beyond future skew → `STALE_CHECKPOINT` (exit 7).
12. Only then `VALID_INDEPENDENTLY_RETRIEVED_CHAIN` (exit 0).

A missing provider/empty history/partial list is never reported as valid.

## 4. Offline bundle mode

`export_bundle(checkpoints, latest=...)` creates `cipherus-checkpoint-bundle-v1` JSON (public checkpoint data only). `verify_offline_bundle()` performs the same signature/identity/sequence/conflict/link/high-water/staleness checks without network access and returns:

- `VALID_OFFLINE_BUNDLE_CHAIN_LOCAL_TRUST_ONLY` (exit 0) — explicitly **not** independent remote retrieval (`valid_local_chain=true`, `valid_independently_retrieved_chain=false`).
- `INVALID_BUNDLE` (exit 8) for malformed bundle.

## 5. Outcome and exit-code table

| Outcome | Exit code | Meaning |
| --- | ---: | --- |
| `VALID_INDEPENDENTLY_RETRIEVED_CHAIN` | 0 | Valid chain freshly retrieved from the pinned remote provider |
| `VALID_OFFLINE_BUNDLE_CHAIN_LOCAL_TRUST_ONLY` | 0 | Valid offline bundle against pinned key/identity; local trust only |
| `REMOTE_PROVIDER_UNAVAILABLE` | 2 | Timeout/unreachable/auth/HTTP failure/unhealthy; never success |
| `INCOMPLETE_HISTORY` | 3 | Empty history, missing earlier checkpoints, sequence gap, missing latest |
| `ROLLBACK_DETECTED` | 4 | Head older than pinned high-water/minimum, or pinned sequence missing |
| `INVALID_SIGNATURE` | 5 | Wrong signer key or invalid Ed25519 signature |
| `BROKEN_CHAIN` | 5 | Broken previous-hash link, timestamp regression, structure/hash error |
| `CHECKPOINT_CONFLICT` | 5 | Conflicting duplicate sequence or replacement at previously verified sequence |
| `PROVIDER_IDENTITY_MISMATCH` | 6 | Provider/app/network/anchor/public-key pin mismatch |
| `WRONG_NETWORK_OR_APPLICATION` | 6 | Checkpoint content not matching pinned app/network |
| `STALE_CHECKPOINT` | 7 | Latest checkpoint older than verifier freshness policy or future timestamp beyond skew |
| `INVALID_BUNDLE` / `INVALID_VERIFIER_CONFIG` | 8 | Malformed bundle or invalid verifier config |

Output is structured JSON with `ok`, `outcome`, `exit_code`, `mode` (`remote`/`offline`), `valid_local_chain`, `valid_independently_retrieved_chain`, `message`, `pinned_config`, `checkpoint_count`, `latest_confirmed_checkpoint`, checkpoint summaries, errors, details and `secrets_included=false`.

## 6. Usage

```powershell
# Remote read-only verification
.\.venv\Scripts\python.exe scripts\independent_verify.py --config docs\examples\independent-verifier-m010.example.json

# CLI equivalent (same module)
.\.venv\Scripts\python.exe -m cipherus trust independent-verify --config <pinned.json> --pinned-state <highwater.json> --now 1800000100

# Offline bundle verification (no network)
.\.venv\Scripts\python.exe -m cipherus trust independent-verify --config <pinned.json> --bundle <bundle.json>

# Deployment readiness preflight (read-only; never claims deployed)
.\.venv\Scripts\python.exe scripts\external_anchor_preflight.py --verifier-config <pinned.json>
```

High-water state example (updated by the independent operator after a successful verification, not by the provider):

```json
{"last_verified_sequence": 12, "last_verified_checkpoint_id": "cp_...", "last_verified_checkpoint_hash": "..."}
```

## 7. What was actually verified in M010

`evidence/independent-verification-m010.json` records local/loopback tests only:

- `VALID_INDEPENDENTLY_RETRIEVED_CHAIN` against a **loopback HTTP stub** (local test double; not an independent external deployment).
- `VALID_OFFLINE_BUNDLE_CHAIN_LOCAL_TRUST_ONLY` after stopping the stub, with the two modes distinguished.
- `REMOTE_PROVIDER_UNAVAILABLE` (exit 2) when the stub is stopped — not treated as success.
- Unit/integration tests cover valid chain, invalid signature, wrong network, identity/key mismatch, missing checkpoint/history gap, conflicting sequence, broken hash link, timestamp regression, rollback/replacement against pinned state, stale checkpoint, unavailable provider, offline bundle and CLI exit codes (`tests/infrastructure/test_independent_verifier.py`).

No real remote provider was available; `external_anchor_deployed=false`, and no real external verification is claimed. The verifier is ready to run unchanged once a real provider/config/read token exists.
