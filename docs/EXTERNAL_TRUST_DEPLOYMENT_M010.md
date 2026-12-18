# CIPHERUS M010 — External Trust Deployment Record & Operator Checklist

## 1. Deployment status (honest)

| Item | Status |
| --- | --- |
| Real independently administered external trust anchor | **NOT DEPLOYED** |
| `external_anchor_deployed` | **`false`** |
| Real external verification | **NOT PERFORMED** |
| Loopback HTTP provider tests | Implemented and passing (local test double only) |
| Remote HTTP provider client (`HttpTrustAnchorProvider`) | Implemented and loopback-tested |
| Deployment/preflight/publication automation | Implemented (not deployed) |
| Independent verifier | Implemented and locally tested (loopback + offline bundle) |
| Hardware-backed KMS / HSM | **NOT IMPLEMENTED / NOT CLAIMED** |

Evidence: `evidence/external-anchor-m010.json`.
This file is a deployment **readiness and status** record. It deliberately does **not** contain a provider name, account id, checkpoint or verification result for a real external deployment because no such deployment exists.

## 2. Infrastructure discovery (2026-12-15)

Checked environment variable names only (values never printed), installed tools, and local services:

- No AWS/Azure/GCP/cloud/S3/MinIO/B2/Wasabi/DigitalOcean credentials or CLI/SDK configuration were present.
- `aws`, `az`, `gcloud`, `rclone`, `minio`, `docker` were not installed. No external notification webhook/SMTP credentials were present.
- Available infrastructure: local Windows host + WSL2 Ubuntu, local `zecd 0.12.0-rc2` testnet wallets on loopback RPC (ports 18232/18233), local files/SQLite.
- No paid infrastructure was authorized or purchased.
- A local file provider (`LocalAnchorProvider`), a loopback HTTP stub, or a local self-hosted process on the same host/trust domain is **not** an independently administered external anchor and was not represented as one.

## 3. Candidate evaluation

| Candidate | Independent admin control | Auth/API | Versioning | Enforced retention/immutability | Auditability | Cost | Deployment complexity | M010 decision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AWS S3 Object Lock (compliance mode) + versioning in separate account | Yes if separate account/organization | IAM/SigV4 | Yes | Yes, when Object Lock compliance mode configured | CloudTrail/access logs | Paid (not authorized) | Moderate–high (lock, IAM split, bucket policy) | Not deployed: no credentials/account/authorization |
| Google Cloud Storage Bucket Lock + versioning | Yes if separate project | IAM/service account | Yes | Yes, when retention policy locked | Cloud Audit Logs | Paid | Moderate | Not deployed: no credentials/account/authorization |
| Azure Blob immutable storage (time-based retention/legal hold) + versioning | Yes if separate tenant/subscription | Entra ID/SAS | Yes | Yes, when policy locked | Azure Monitor/storage logs | Paid | Moderate–high | Not deployed: no credentials/account/authorization |
| Backblaze B2 / Wasabi S3-compatible Object Lock | Yes if separate account | S3-compatible keys | Yes | Provider/configuration dependent | Provider logs | Paid | Moderate | Not deployed: no credentials/account/authorization |
| Self-hosted MinIO/S3-compatible with Object Lock | Only with genuinely separate host/administrator/credentials | S3 keys | Yes | Yes if correctly configured and administered separately | Server logs | No license, needs separate host/infra | High | Not deployed: no independent host/credentials |
| Transparency log (Trillian/Rekor-style) | Yes with independent operator | Service auth | Append-only log | Depends on operator policy | Inclusion/consistency proofs | Infrastructure | High | Not deployed/not implemented |
| Local files / loopback stub | **No** — same trust domain/test double | n/a / test token | Local files/in-memory | **No** enforced external immutability | Local logs only | Free | Low | Local development/tests only; never claimed independent |

**Recommended future provider:** S3-compatible object storage with Object Lock in compliance mode + versioning in an independently administered account/project, fronted by the authenticated `/v1` anchor API (or an equivalent thin service) with server-side monotonic/previous-hash enforcement, pinned Ed25519 public key, and independent read credentials. Actual selection must happen only after inspecting/creating that infrastructure with the account owner.

## 4. Why deployment did not occur

1. No independent account, storage service, endpoint, signing service, or credentials were available in this environment.
2. No paid infrastructure could be created without explicit authorization.
3. Deploying a loopback/local server in this repository would not satisfy independent administrative control, enforced immutability/retention, or independent rollback protection; doing so would create misleading deployment evidence.
4. Therefore the honest status is `external_anchor_deployed=false`; M010 is **PARTIALLY COMPLETE**, not COMPLETE.

## 5. Trust-domain and administrative separation requirements

A real deployment must document and verify:

| Responsibility | Required separation/control |
| --- | --- |
| Application database/stores | Controlled by CIPHERUS application operators/host administrators |
| External anchor storage/service | Controlled by a different administrator/account/trust domain; application host compromise must not grant delete/replace/retention-change rights |
| Publish checkpoint | Write credential/token held by the application or scheduler, scoped to append/create only; cannot delete/overwrite history or change retention |
| Read/verify checkpoints | Read-only credential held by independent verifier/auditors; no publish permission |
| Modify retention/immutability | Separate storage administrator; compliance-mode lock/legal hold prevents even account admins from deleting/replacing until retention expires (verify actual provider semantics) |
| Delete/replace remote objects | Must be impossible/controlled under retention policy; any attempt logged and independently auditable |
| Administrative compromise detection | Independent audit logs/alerts, separation of duties, access reviews, retention configuration evidence, external chain-head pinning |

## 6. Provider protocol and pinning

The deployed service must implement the M009/M010 protocol (JSON over HTTPS; plain HTTP only for loopback tests):

- `GET /v1/anchor` — provider metadata: `provider_type`, `provider_identity`, `application_id`, `network`, `anchor_id`, `public_key`, capability booleans including `independent_trust_anchor`, `immutable_storage`, `retention_verified`, `rollback_protected`, optional `retention_mode`.
- `GET /v1/health` — availability (`200` healthy; `503`/unhealthy not treated as success).
- `GET /v1/checkpoints/latest` — latest signed checkpoint (`404` if none).
- `GET /v1/checkpoints/{id}` — immutable checkpoint by id (`404` if absent).
- `GET /v1/checkpoints` — complete ordered history for chain verification.
- `POST /v1/checkpoints` — append next monotonic signed checkpoint; `201` created; `409` on sequence/previous-hash conflict or duplicate id; server must reject invalid signatures, identity/network mismatch, sequence gaps and conflicting histories.

Client behavior (`cipherus/remote_anchor_provider.py`):

- Bearer token read from env/file (`token`/`token_file`), never logged or included in errors, status or evidence.
- Pinned verification key, provider id, application, network and anchor id. Remote metadata is checked against pins; remote self-report is never the trust root.
- Every retrieved checkpoint is structurally hash/signature verified before acceptance.
- Monotonic sequence and `previous_checkpoint_hash` enforced; `409` treated as conflict or exact duplicate.
- Idempotent `GET` retries with bounded backoff; `POST` timeout returns `provider_publish_ambiguous` and is **never blindly retried**.
- `provider_publish_ambiguous`/conflict requires re-reading provider state and reconciling, never forking history.

Hardened policy additionally requires (by default) `require_independent_anchor`, `require_immutable_storage`, `require_retention_verified`. Provider-reported booleans are necessary but **not sufficient** proof of real independence; the operator must supply and verify external evidence.

## 7. Publication procedure (implemented via automation)

For each checkpoint:

1. Collect local state and verify local record integrity.
2. Build canonical signed checkpoint (`cipherus-trust-checkpoint-v1`) using the configured signing identity (seed from `CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE`, never from config/output; production should use HSM/remote signer).
3. Publish to remote provider (`POST /v1/checkpoints`).
4. Read back the published object from the remote provider.
5. Verify signature, hash/id, application/network/anchor binding, sequence and previous-checkpoint hash.
6. Verify remote copy matches the intended checkpoint (the provider response is not sufficient proof).
7. Run the independent pinned verifier to retrieve the entire chain and verify it.
8. Record public-only publication/verification evidence (no secrets).

Automation:

```powershell
# Read-only readiness check (pinned identity, auth, health, chain). Never deploys/claims deployment.
.\.venv\Scripts\python.exe scripts\external_anchor_preflight.py --verifier-config <pinned-verifier.json>

# Publish one signed checkpoint through the configured HTTP provider and verify read-back.
$env:CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE = "C:\secure\cipherus\anchor-signing-seed.hex"  # owner-only, never logged
.\.venv\Scripts\python.exe scripts\external_anchor_publish.py --runtime-config <runtime.json>

# Independent read-only verification (separate utility, no application DB/runtime required).
.\.venv\Scripts\python.exe scripts\independent_verify.py --config <pinned-verifier.json>
```

`external_anchor_publish.py` refuses local integrity failures, requires HTTP provider type, reads the token/signing seed out-of-band, and reports `external_anchor_deployed=false` even after publication because publication alone does not prove independent deployment. Provider configuration examples: `docs/examples/hardened-runtime-m010.example.json`, `docs/examples/independent-verifier-m010.example.json`.

## 8. External deployment evidence requirements

When a real deployment occurs, replace/append a new evidence file (do not rewrite this status retroactively; create a new dated evidence file or follow the M010 schema with real fields) containing:

- provider name, account/deployment identifier (no secrets), provider identity;
- pinned public key, application/network/anchor identity;
- actual retention/immutability configuration and supporting evidence (lock mode, versioning, policy, screenshot/API/audit references);
- independent administrator/trust-domain ownership evidence (accounts/roles, write vs read separation);
- checkpoint id, sequence, hash, signature verification result, publication timestamp;
- independent retrieval and independent verification results (including chain count/head and verifier outcome);
- deployment status and verification timestamp.

Only then may a report claim `external_anchor_deployed=true` and independent external verification. Never include tokens, private keys, wallet seeds, RPC passwords, viewing keys or sensitive wallet data.

## 9. Operator checklist before claiming deployment

- [ ] Independent account/project/tenant and administrator identified; trust-domain separation documented.
- [ ] Storage immutability/retention actually configured and verified (e.g. object lock compliance mode + versioning + legal hold); account admin cannot delete/replace objects early.
- [ ] Write and read credentials separated; write token cannot delete/overwrite history or change retention; read token cannot publish.
- [ ] HTTPS endpoint with valid TLS, authentication, server-side signature/identity/sequence/conflict enforcement, durable storage.
- [ ] Signing key held in controlled signer (HSM/remote signer preferred; local seed file only if protected for controlled deployment).
- [ ] Pinned verifier config prepared with public key, provider/app/network/anchor identities, read-only token; config/secret files owner-only and outside backups/logs.
- [ ] Preflight passes; initial/next checkpoint published; read-back/independent verification returns `VALID_INDEPENDENTLY_RETRIEVED_CHAIN`.
- [ ] Hardened deployment config enables independent/immutable/retention requirements and deployment report shows `external_anchor_deployed=true` only with real external evidence.
- [ ] Operational monitoring/alerting configured and tested; independent verifier scheduled outside the primary app.
- [ ] Backup/restore/rollback drill repeated against this real provider; incident runbook updated.
- [ ] Evidence file created/updated with real results; secrets scan clean.

Until every item is satisfied and evidenced, keep `external_anchor_deployed=false` and milestone status PARTIALLY COMPLETE.
