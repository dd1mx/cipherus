# CIPHERUS Threat Model (Milestone 007)

Status: implemented engineering threat model for the local, offline-first codebase in this repository.
Assurance level: internal design review plus deterministic automated security/fault-injection tests.
It is **not** an independent third-party penetration test and **not** a hardware/HSM security evaluation.

## 1. Purpose and scope

CIPHERUS is a Zcash **testnet** technical feasibility spike that implements an offline-first treasury
payment pipeline: signed Payment Intents, a deterministic Treasury Policy Engine, signed/multi-party
approvals, invoice intelligence, AI fraud intelligence trained on synthetic data, a local software key
management system (KMS), and a payment orchestrator with reconciliation.

This threat model covers the implemented code and its local persistence:

- Payment Intent creation/verification and replay store.
- Treasury Policy Engine, policy version hash chain, decisions and budget reservations.
- Approval statements (v1/v2), managed approvals backed by the local KMS.
- Invoice ingestion/parsing/verification/duplicate detection/risk assessment/store.
- Fraud feature extraction, model artifact loading, fusion and fraud store.
- Local software KMS: encrypted key envelopes, identities, roles, rotation/revocation, audit chain.
- Payment state machine, wallet adapter invocation/reconciliation, SQLite stores and CLI surfaces.

Out of scope / untested: Zcash mainnet, real funds, cloud/Modal deployments, networked multi-host
deployments, real HSM/external KMS providers, independent penetration testing, hardware side channels,
and operating-system hardening assurance (for example Windows ACL verification).

## 2. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Treasury funds / authorization to spend | Unauthorized or duplicate broadcast spends real value | Payment records, policy decisions, wallet adapter call |
| Treasury Policy and decisions | Defines limits, required roles, expiry; forged policy bypasses controls | `treasury_policies`, `policy_decisions`, `budget_reservations` SQLite tables |
| Approver private keys and passphrase | Forgery of approvals and arbitrary signing | Encrypted per-key envelope files outside SQLite; passphrase in operator secret source/process memory |
| Identity/role registry and key lifecycle state | Determines who may approve/sign now | `identities`, `keys`, `role_assignments`, `key_rotations` tables |
| KMS audit chain | Accountability and tamper evidence for key operations | `key_audit_events` table + external checkpoint |
| Invoice evidence and risk results | Wrong payment destination/amount or duplicate payment | Invoice SQLite store, normalized/verification records |
| Fraud model artifact and assessments | Model tampering can hide fraud indicators; synthetic-only model | Model artifact/metadata files, fraud SQLite store |
| Secret material | Passphrase, private key seeds, ciphertext/key handles | Provider metadata/envelopes, process memory, operator environment |
| Availability / integrity of local stores | Corruption or crash must not silently double-pay or lose audit evidence | SQLite databases, key files, temporary files |

## 3. Actors and attacker capabilities

| Actor | Capabilities assumed | Examples |
| --- | --- | --- |
| External document attacker | Supplies crafted invoices (JSON/text/PDF/PNG/JPEG), signatures, addresses, huge or deeply nested inputs | Malformed JSON, duplicate keys, forged signature, prompt-injection text, mainnet/transparent recipient |
| Malicious or compromised approver/operator | Has a legitimate key or admin session; tries to bypass thresholds, reuse approvals, act outside role, or self-authorize | Replay approval across intents, duplicate approver identity, approve a BLOCK decision, non-admin key revocation |
| Local attacker with file/SQLite write access | Can edit or replace files on the host as the operator, drop triggers, truncate tables, plant artifacts | Tampered key envelope, substituted model artifact, dropped append-only trigger, truncated audit tail |
| Faulty or malicious wallet/backend | Returns delays, timeouts, malformed txids, wrong transaction status, inconsistent history | Ambiguous broadcast, status mismatch, non-integer confirmations, adapter crashes |
| Concurrency / crash fault | Multiple callers race at thread or process level; process dies mid-transaction or after claim | Budget race, simultaneous execute, crash after broadcast claim, kill during SQLite write |
| Accidental operator/configuration error | Wrong passphrase, wrong policy/limits, legacy mode configured incorrectly | Misconfiguration, lost key file, expired intent |

The local OS user/administrator is inside the trust boundary for many guarantees: an attacker who can
rewrite arbitrary SQLite rows can change business data that is not hash-chained (see residual risks).

## 4. Entry points and attack surfaces

- CLI commands (`demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo`,
  `keys ...`, `invoice ...`, `fraud ...`, `policy ...`, `pay ...`).
- Invoice ingestion (`ingest_bytes`, `ingest_path`) and parsing JSON/text/PDF/images.
- Signed Payment Intent JSON and approval statement JSON.
- KMS provider files (`provider.json`, encrypted `*.key.json`) and KMS SQLite database.
- Policy/fraud/invoice/payment SQLite databases and key metadata.
- Fraud model directory (`latest.json`, `<version>.meta.json`, artifact JSON).
- Wallet adapter boundary (`send_shielded`, `transaction_status`, `list_transactions`) and history/status data.
- Environment variable / interactive prompt for the KMS passphrase.

## 5. Trust boundaries

1. **Operator process vs local filesystem.** Encrypted envelopes are protected with scrypt + AES-256-GCM;
   SQLite schema triggers/indexes protect append-only/singleton invariants. The passphrase and decrypted
   private key exist in process memory during use. Host-level disk/memory access is outside the model.
2. **CIPHERUS vs wallet/zecd.** The wallet is an external dependency. CIPHERUS validates returned txids and
   confirmation data, never auto-resends after an ambiguous outcome, and reconciles against history.
3. **CIPHERUS vs external key provider.** The current provider is local software encryption
   (`software_encrypted_local`, `hardware_backed=false`). It is **not** an HSM and provides no hardware
   isolation or attestation. A real HSM/external KMS is a future provider integration and untested.
4. **Local database vs trusted checkpoints.** Append-only/hash-chain controls and canonical policy hashes
   detect many tampering paths, but an attacker who can rewrite the whole database can also recompute an
   unaudited hash chain. Truncation/replacement is only detectable against an external checkpoint.
5. **Invoice document vs system instructions.** Document text (including prompt-injection-like content or
   HTML/scripts) is treated only as data; structured fields and deterministic verification drive decisions.
6. **AI fraud model vs deterministic controls.** The model is trained on synthetic data; a missing,
   corrupted, or tampered model fails safe to review/unavailable and can never lower a deterministic
   block/mismatch or produce an AI-only ALLOW.

## 6. Threat scenarios and controls

| ID | Threat | Impact | Implemented controls | Verified by | Residual / notes |
| --- | --- | --- | --- | --- | --- |
| T-01 | Broadcast executed twice or after ambiguous failure | Double spend | Atomic `broadcast` claim; statuses `broadcast_unknown`/`broadcasting` never auto-resend; reconciliation + reviewed retry; unique txid | `tests/test_payments.py`, `tests/security/test_payment_faults.py`, `test_concurrency.py` | Wallet/backend remains trusted not to broadcast outside recorded call |
| T-02 | Malformed txid/status confirms wrong transaction | False confirmation / fund loss | Canonical 64-hex txid validation; status txid must match record; integer confirmations; block hash validated | `test_payment_faults.py` (`test_malformed_wallet_txid...`, `test_inconsistent_confirmation...`) | Requires wallet to report honest txid; wrong-but-valid txid could still be returned by malicious wallet |
| T-03 | Budget limit bypass via concurrent evaluation | Overspend | SQLite `BEGIN IMMEDIATE`; reservation rows; unique constraints; process/thread race tests | `test_concurrency.py`, `tests/test_policy.py` | Single-host SQLite locking; no distributed deployment |
| T-04 | Policy/approval bypass | Unauthorized payment | Decision binding, expiry/supersede checks, threshold/role/decision-domain signatures, BLOCK cannot approve | `tests/security/test_policy_bypass.py`, `tests/test_policy.py`, `tests/test_approvals.py` | Legacy mode is opt-in when `policy_engine`/`key_management` are omitted; embedders must configure managed/policy mode |
| T-05 | Revoked/suspended/expired/retired key or role still signs | Unauthorized approval | Per-sign authorization in one `BEGIN IMMEDIATE` transaction; current key/identity/role checks; atomic revocation race tests | `tests/security/test_key_attacks.py`, `test_concurrency.py`, `tests/test_key_*.py` | Local DB DML tampering (e.g. changing stored status/public key) is not hash-protected |
| T-06 | Encrypted key envelope tampering/swapping | Key substitution | AES-256-GCM with AAD binding format/provider/key id/algorithm/public key/timestamp; public key re-derived from decrypted seed | `test_key_attacks.py`, `tests/test_key_provider.py`, `tests/test_key_security.py` | Passphrase strength and host memory/process security are operator assumptions |
| T-07 | Forged/tampered invoice or injection text | Pay wrong address/amount | Ed25519 JSON signature over canonical payload; deterministic parser/verification; trusted key pinning; HTML/instruction text not executed; mismatches BLOCK | `test_invoice_adversarial.py`, `tests/test_invoice_*.py` | Unsigned/untrusted-issuer invoices produce WARNING + risk flags, not always BLOCK; payment still requires Treasury Policy Engine |
| T-08 | Malformed/huge/deeply nested documents crash pipeline | DoS / undefined state | Explicit size/page/format limits; duplicate-key/NaN rejection; `RecursionError` mapped to `invalid_json`; PDF encryption/no-OCR handling | `test_invoice_adversarial.py`, `tests/test_invoice_ingestion.py`, `tests/test_invoice_parser.py` | Local resource exhaustion beyond configured limits is not fully modelled |
| T-09 | Model artifact tampering/corruption | Hidden fraud; unsafe allow | Artifact + metadata SHA-256 verification; schema/version/backend checks; unavailable model → REVIEW; fusion cannot lower deterministic block | `test_fraud_adversarial.py`, `tests/test_fraud_*.py` | Attacker who can rewrite both artifact and metadata consistently can choose any model; local DB/file write trust boundary |
| T-10 | Audit log truncation/reordering/re-hash | Lost accountability | Append-only triggers; hash chain with domain separation; checkpoint verification (`expected_head`, `expected_count`) | `test_sqlite_integrity.py`, `test_key_attacks.py`, `test_security_demo.py` | Without external checkpoint anchoring, full replacement/recomputed chain is indistinguishable locally |
| T-11 | Schema downgrade (dropped trigger/unique index) | Remove invariants | Startup `verify_schema_objects` + `expected_table_columns` on policy/fraud/key stores; replaced DDL fails closed | `test_sqlite_integrity.py` | Only triggers/unique indexes/table columns listed in each `_SCHEMA` are checked; DML rows not integrity-tagged |
| T-12 | Secret leakage via files/errors/logs/CLI | Key compromise | Passphrase only from env/hidden prompt; no `--passphrase`; no secret columns; errors sanitized; canary scans | `test_secret_leakage.py`, `tests/test_key_security.py`, `test_security_demo.py` | Process memory, OS crash dumps/swap, and shell environment visibility are outside the model |
| T-13 | Crash / disk-full / corruption during write | Partial state, double-pay risk | SQLite transactions rollback; fail-closed on corruption/disk-full; restart reconciliation matrix | `test_sqlite_integrity.py`, `test_recovery.py` | Filesystem/disk hardware durability guarantees are assumed |
| T-14 | Legacy v1/v2 approval or ephemeral key accepted in managed mode | Bypass identity/role registry | Managed path rejects unregistered keys and unbound legacy approvals; no silent fallback | `test_policy_bypass.py`, `tests/test_key_approvals.py` | Legacy approval mode remains available only when explicitly configured without KMS/policy engine |

## 7. Assumptions and untested areas

- Local single-host operation with a trusted Python runtime, `cryptography` library, and SQLite.
- Host filesystem permissions/ACLs and process isolation are assumed; Windows ACL verification is not
  implemented or tested (POSIX mode checks exist and are skipped where not applicable on Windows).
- Passphrase entropy, secure storage of the passphrase source, and operator endpoint security are assumed.
- The wallet/zecd backend is assumed to execute/return transactions honestly except for the injected
  failures/malformed responses tested here.
- No external anchor/checkpoint service is implemented for audit chains or database freshness.
- Real HSM/external KMS, network/multi-host deployment, cloud/Modal, mainnet, and third-party penetration
  testing were not executed.
- Fraud detection quality is evaluated only on synthetic data and is not a claim of real-world accuracy.

## 8. Severity scale used in the M007 audit

- **CRITICAL**: direct unauthorized movement of funds or universal trust bypass without preconditions.
- **HIGH**: practical bypass of authorization/approval integrity or secret disclosure under realistic local access.
- **MEDIUM**: integrity/state confusion or fail-open behavior requiring a faulty adapter, local file/DB write,
  or malformed input; could lead to wrong payment state if unaddressed.
- **LOW**: crash/availability/robustness issue with limited direct financial impact.
- **INFO / residual**: design boundary or untested external dependency documented for operators.
