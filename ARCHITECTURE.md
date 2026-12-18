# CIPHERUS — Architecture

**Status:** feasibility spike. Implemented modules include Milestone 012 Copilot Foundation (provider-independent Copilot Core, deterministic mock + OpenAI-compatible HTTP adapter (real inference BLOCKED/no provider configured), versioned prompt/model registry, deterministic routing/cloud minimization, natural-language non-executable Payment Intent drafts with deterministic grounding + existing validator, read-only Financial Context Engine, grounded explanations, explicit 8-tool allowlist/security boundary, append-only Copilot audit/retention, loopback API + CLI, evaluation/benchmarks; milestone PARTIALLY_COMPLETE) and Milestone 011 external trust deployment & infrastructure integration (evidence-based deployment readiness statuses, hardened webhook alert transport/fault tests, Windows Task Scheduler deployment wrapper/install/uninstall/status scripts with dry-run only, real external rollback drill automation; external anchor/alerting/supervisor-install/external drill are BLOCKED, readiness statuses false, milestone PARTIALLY_COMPLETE) and Milestone 010 independent trust deployment & live resilience (hardened deployment validation/report, independent read-only checkpoint verifier, external-anchor deployment automation with `external_anchor_deployed=false`, alerting abstraction/local incident store/loopback webhook, Windows/portable scheduler process supervisor, consistent backup/restore validation with no auto-resume, simulated rollback exercise, controlled live testnet wallet resilience; independent external anchor NOT DEPLOYED, external alerting NOT DEPLOYED, hardware-backed KMS NOT IMPLEMENTED, M010 PARTIALLY COMPLETE) and Milestone 009 external trust infrastructure & operational hardening (explicit security profiles, mandatory hardened TrustGate/bypass prevention, authenticated quorum recovery, checkpoint scheduler/freshness/monitoring, remote HTTP/fake anchor providers, KMS registry/invoice-link/trust-config integrity; independent external anchor NOT DEPLOYED, live testnet fault injection NOT RUN). Payment Intent, Treasury Policy Engine, policy-bound approvals, payment orchestration/reconciliation, the deterministic Invoice Intelligence Layer (Milestone 004), the local AI Fraud Intelligence Layer (Milestone 005, synthetic-data trained/evaluated), the Key Management System with encrypted local software provider and managed-key approvals (Milestone 006; **not** an HSM), the Milestone 007 security audit/fault-injection lab + startup schema-integrity checks (`docs/THREAT_MODEL.md`, `docs/SECURITY_INVARIANTS.md`, `docs/SECURITY_AUDIT_M007.md`) the Milestone 008 capability-based Zcash backend contract / external trust-anchor layer / versioned financial record integrity journal / trust recovery (local development anchor only; independent external anchor and hardware-backed trust NOT DEPLOYED) and the zecd testnet adapter. Real external KMS/HSM integration, real-data AI validation/calibration, LLM/OCR extraction, ZKML and production custody/UI remain design only (sections 5.1, 5.5, 5.7 and notes marked *planned*).

## 1. Component view

```text
                         +----------------------------------------------+
                         |  CIPHERUS backend (future: API + workers)   |
                         |                                              |
  invoice / payer -----> |  Invoice intake --> Approval policy -------+ |
                         |                         |                  | |
                         |                         v                  | |
                         |  Payment Intent service  <-- issuer key / HSM  |
                         |    create -> sign -> verify -> replay store |
                         |                         |                  | |
                         |                         v                  | |
                         |  Payment orchestration / reconciliation     |
                         +-------------------------+------------------+
                                                   | loopback JSON-RPC (Basic auth, testnet only)
                                                   v
                         +----------------------------------------------+
                         |  zecd wallet server (owns testnet seed)     |
                         |  keys.toml (age-encrypted) + SQLite wallet  |
                         |  scan / note selection / shielded proof     |
                         |  signing / broadcast / rebroadcast          |
                         +-------------------------+------------------+
                                                   | zebra:// JSON-RPC (prod-like)
                                                   | or https:// testnet lightwalletd (spike)
                                                   v
                         +----------------------------------------------+
                         |  Zebra/Zakura full node  or  lightwalletd   |
                         |  Zcash testnet P2P / chain                  |
                         +----------------------------------------------+
```

**Implemented in this repository**

- `cipherus/payment_intent.py` — data model, canonical serializer, Ed25519 sign/verify, policy and time checks.
- `cipherus/address.py` — offline testnet address classification; Sapling, transparent and ZIP-316 R0 Unified Addresses with F4Jumble. It also backs a CIPHERUS-owned shielded-recipient policy.
- `cipherus/replay_store.py` — SQLite replay registry with atomic uniqueness on `intent_id` and `nonce`.
- `cipherus/policies.py` — immutable, versioned `TreasuryPolicy` (limits, approval tiers, trusted/new-recipient rules, network/asset allowlists, invoice protection, validity window, previous-hash chain), canonical policy hash, `PolicyDecision`/`SpendingInfo`/`EvaluationContext` and reason codes.
- `cipherus/policy.py` — pure deterministic `evaluate_policy(intent, context, policy, now)` and stateful `PolicyEngine` (`evaluate`, `assert_decision_usable_for_payment`, `approval_policy_for`, reservation commit/release).
- `cipherus/policy_store.py` — SQLite append-only policies (immutability triggers), hash-verified decision snapshots, budget reservations and atomic spending context (`BEGIN IMMEDIATE`).
- `cipherus/invoice_ingestion.py` — safe ingestion of PDF (pypdf text extraction), UTF-8 text/JSON and PNG/JPEG (validated/hashed, no OCR): extension/content checks, size/page limits, path-traversal defense, SHA-256, no raw bytes retained.
- `cipherus/invoice_parser.py` — typed `ExtractedField`/`NormalizedInvoice` with per-field provenance, exact `Decimal` → integer minor units, strict JSON parsing (duplicate keys and non-finite numbers rejected), ISO-only dates, optional Ed25519 JSON invoice signature, reconstruction from stored JSON.
- `cipherus/invoice_verification.py` — deterministic findings for structure, dates/expiry, financial consistency, destination/network/currency and signature/hash evidence.
- `cipherus/invoice_duplicates.py` — exact document hash, exact normalized invoice key and deterministic semantic similarity (`SequenceMatcher`, fixed thresholds/score); outcomes `EXACT_DUPLICATE` / `LIKELY_DUPLICATE` / `POSSIBLE_DUPLICATE` / `NO_DUPLICATE`.
- `cipherus/invoice_matching.py` — pure invoice ↔ Payment Intent matching (`MATCH` / `MISMATCH` / `INCOMPLETE` / `REQUIRES_REVIEW`); never mutates the intent.
- `cipherus/invoice_risk.py` — deterministic 0–100 rule-sum score, `LOW/MEDIUM/HIGH/CRITICAL`, explicit reason codes, explanations, recommended action, `InvoicePolicyContext` conversion.
- `cipherus/invoice_store.py` — SQLite persistence of records, normalized invoice (source snippets stripped by default), verification, duplicates + link rows, risk, intent association, versions, timestamps and retention purge.
- `cipherus/invoice_pipeline.py` — `analyze_document` (pure) and `InvoiceIntelligence` (`process_document`/`process_path`/`process_bytes`/`match_record_to_intent`) with one `BEGIN IMMEDIATE` transaction per ingestion.
- `cipherus/invoice_demo.py` — offline demo used by `cipherus invoice-demo`.
- `cipherus/fraud_features.py` — versioned `fraud-features-v1` schema (35 typed features with definition/source/range), strict validation, deterministic extraction from normalized invoices + explicit authorized-payment history; no wallet secrets or raw documents.
- `cipherus/fraud_dataset.py` — reproducible synthetic dataset generator (fixed seed/clock), entity-group train/validation/test split, classes `NORMAL`/`SUSPICIOUS`/`MANIPULATED`/`DUPLICATE`/`ANOMALOUS`, difficult benign examples, SHA-256 integrity and leakage validation.
- `cipherus/fraud_model.py` — pure-Python tabular backends (`gradient_boosted_trees`, `logistic_regression`) with median imputation, contribution decomposition, coverage-gated `INDETERMINATE`, and JSON-only model artifacts with SHA-256 verification.
- `cipherus/fraud_training.py` — reproducible training, backend comparison on validation under an FPR cap, untouched-test evaluation, metrics/FP/FN analysis and model metadata (`latest.json`, checkpoints, evaluation report).
- `cipherus/fraud_intelligence.py` — fail-safe inference orchestration, explainable `FraudPrediction` (contributions, observed vs expected, reasons, limitations, heuristic confidence), deterministic risk fusion with Milestone 004, policy contexts and `FraudStore` persistence helper.
- `cipherus/fraud_store.py` — append-only SQLite fraud assessments and model registry (triggers reject UPDATE/DELETE; no raw invoice content/secrets).
- `cipherus/fraud_demo.py` — offline 7-case showcase used by `cipherus fraud-demo`.
- `cipherus/key_provider.py` — provider-agnostic `KeyProvider` interface (`generate_key`, `get_public_key`, `sign`, `get_key_status`, `delete_key`, `get_capabilities`) with opaque `KeyHandle`, `PublicKey`, `Signature`, `KeyStatus`, `ProviderCapabilities` and explicit errors; private key bytes are never returned.
- `cipherus/local_key_provider.py` — encrypted local software provider: per-key Ed25519 seed encrypted with AES-256-GCM under a scrypt-derived KEK, unique nonces, AAD-bound canonical header, atomic exclusive 0600 files outside SQLite, HMAC passphrase verifier, POSIX permission enforcement, no plaintext fallback (`software_encrypted_local`, `hardware_backed=false`).
- `cipherus/key_store.py` — SQLite metadata: key records/status/expiry/purpose, identities, role assignments, providers, rotations, append-only `key_status_history`, append-only hash-chained `key_audit_events` with checkpoint verification.
- `cipherus/identity.py` — organizational roles (`treasury`, `compliance`, `risk`, `issuer`, `administrator`, `auditor`), role-authorization-at-time checks and explicit local administrator authorization.
- `cipherus/key_management.py` — `KeyManagementService`: bootstrap, identity/key/role administration, serialized sign-with-key boundary (registry + identity + role + provider + audit in one `BEGIN IMMEDIATE` transaction), audit helpers.
- `cipherus/key_rotation.py` — `PENDING → AUTHORIZED → ACTIVE → RETIRED` rotation workflow, atomic old-retire/new-activate swap, pre-activation rollback, failure recovery.
- `cipherus/key_revocation.py` — suspend/resume/revoke/expire/delete-material workflows with state-history and audit events; revoked keys are irrecoverable and replacements require rotation.
- `cipherus/managed_approvals.py` — KMS-signed v1/v2 approvals (`create_managed_approval`), registry-authorization verification (`evaluate_managed_approvals`), historical verification at signing time (`verify_historical_approval`).
- `cipherus/key_demo.py` — offline KMS showcase (`cipherus keys-demo`).
- `cipherus/schema_integrity.py` — startup/on-demand verification of expected SQLite table columns, append-only triggers and partial unique indexes for policy/fraud/key stores; replaced/weakened DDL fails closed with `schema_integrity_error`.
- `cipherus/security_lab.py` + `cipherus/security_demo.py` — deterministic 11-scenario offline security/fault-injection showcase (`cipherus security-demo`), local fakes and temporary storage only, explicit PASS/FAIL, nonzero exit on failure or canary redaction; imported by tests and CLI.
- `cipherus/security_bench.py` — measured local benchmarks (`cipherus security-bench` / `python -m cipherus.security_bench`); synthetic data only, results descriptive of the run environment.
- `cipherus/zcash_backend.py` — capability-based `ZcashBackend` contract (`get_network_info`, `get_balance`, `validate_address`, `send_shielded_payment`, `get_transaction_status`, `get_transaction_history`, `get_transaction_details`, `get_block_height`, `get_confirmations`, `get_capabilities`) plus `ZecdBackend` adapter over the loopback zecd wallet RPC; explicit network/capability checks, strict response validation, structured errors, legacy wallet aliases for `PaymentOrchestrator`.
- `cipherus/trust_checkpoint.py` — canonical compact checkpoint schema `cipherus-trust-checkpoint-v1`, domain-separated checkpoint hash, Ed25519 signature, immutable `checkpoint_id`, full chain verification (sequence, previous hash, applications/network, signatures).
- `cipherus/trust_anchor_provider.py` + `cipherus/local_anchor_provider.py` — provider-independent trust-anchor interface and the **local development file provider** (checkpoints + dev signing key on local disk; capabilities explicitly `independent_trust_anchor=false`, `immutable_storage=false`, `rollback_protected=false`).
- `cipherus/trust_anchor.py` — local state snapshot (KMS audit count/head, active policy id/version/hash, record-journal heads), prefix comparison against trusted checkpoints, outcomes `TRUSTED/STALE_LOCAL_STATE/CHECKPOINT_MISMATCH/ROLLBACK_DETECTED/ANCHOR_UNAVAILABLE/VERIFICATION_FAILED`, live record verification.
- `cipherus/trust_recovery.py` — persistent trust states `NORMAL/DEGRADED/TRUST_VERIFICATION_REQUIRED/QUARANTINED/RECOVERY_PENDING/RECOVERED`, fail-closed `TrustGate`, explicit admin-authorized recovery with append-only hash-chained recovery events.
- `cipherus/record_integrity.py` — shared versioned record integrity journal: canonical content/envelope/journal hashes, per-record version chains, per-DB journal chain, append-only triggers, tombstones, full/incremental verification helper.
- `cipherus/security_runtime.py` — `development`/`security_hardened` profiles, startup dependency validation, process-wide runtime and owned TrustGate (`require_constructor_gate`, `runtime_operation_guard`, internal read-only context), freshness/recovery health wiring.
- `cipherus/remote_anchor_provider.py` — authenticated HTTP remote trust-anchor client (bearer token from env/file, pinned provider identity/key, signed checkpoint verification, monotonic/conflict handling, bounded idempotent GET retries, ambiguous POST timeout handling, health/metadata capabilities); loopback-stub tested only, NOT deployed.
- `cipherus/recovery_auth.py` — signed administrator recovery statements (`cipherus-recovery-auth-v1`), KMS registry key/role verification, distinct-admin quorum (2 for complete), replay/conflict protection, checkpoint verification, append-only hash-chained execution log.
- `cipherus/checkpoint_scheduler.py` — periodic/explicit checkpoint publication and verification, persisted state, SQLite lease lock, bounded exponential backoff, freshness policy, graceful shutdown, structured monitoring/status file/incidents.
- `cipherus/trust_config.py` — versioned, integrity-journaled trust configuration store (`TRUST_CONFIG`), secret-field rejection, gate-protected changes.
- `cipherus/operational_config.py` — non-secret JSON/env builders for providers/runtime/scheduler; secrets only via token/key files or env.
- `cipherus/infrastructure_lab.py` + `cipherus/infrastructure_bench.py` — offline 14-step `infrastructure-demo` (fake backend/local anchor/temp storage) and local measured benchmarks (`infrastructure-bench`).
- `cipherus/approvals.py` — signed Ed25519 approval statements: legacy v1 (intent hash/role/expiry) and policy-bound v2 (adds decision ID, policy ID/version/hash, required approval configuration); 2-of-3 role policy evaluation reused for both. Exposes `build_approval_statement`/`sign_approval_statement` for managed-key signing with unchanged canonical fields/domains.
- `cipherus/payments.py` — `PaymentStore` + `PaymentOrchestrator`: policy-gated approval, broadcast pre-check, approval → broadcast → confirmation state machine, atomic single-broadcast claim, ambiguous-outcome reconciliation against wallet history, expiry/failure handling, reviewed manual retry, budget reservation commit/release. M007 hardening: canonical txid validation, status txid/confirmation/block validation, strict broadcast claim transitions, structured mapping of unexpected wallet exceptions.
- `cipherus/zcash_zecd.py` — primary wallet adapter over loopback JSON-RPC (send opt-in, transparent-recipient refusal, decimal ZEC→zatoshi conversion, confirmation polling, wallet-history reads).
- `cipherus/zcash_testnet.py` — alternative Zingo CLI adapter; mock-tested only because no NU8-capable zingolib was available on the research date.
- `scripts/testnet_spike.py` — single-wallet shielded run and redacted evidence writer.
- `scripts/two_wallet_spike.py` — real A→B run: approvals, state machine, recipient receipt, value conservation, explorer check, evidence.
- `cipherus/cli.py` — operator/demo interface for the Payment Intent lifecycle, policy demo, invoice demo and `invoice inspect/verify/duplicates`.

**Owned by zecd, not by CIPHERUS code**

- Mnemonic/seed storage and age-encrypted `keys.toml`; RPC password is spend-equivalent and stays in a 0600 file outside Git.
- Note selection, ZIP-317 fee calculation, shielded proving, transaction signing, broadcast and rebroadcast.
- Chain scanning and light-client state.

## 2. Payment Intent specification (protocol version 1)

A signed intent is a JSON object with exactly these fields:

| Field | Type | Rule |
|---|---|---|
| `protocol_version` | string | `"1"` |
| `intent_id` | string | canonical lowercase UUIDv4; generated by the issuer |
| `network` | string | `"zcash-testnet"` only |
| `recipient_address` | string | lowercase testnet Sapling, transparent, or ZIP-316 R0 UA (`utest1…`); checksum/HRP/structure validated |
| `amount` | integer | zatoshis, `1 .. 2,100,000,000,000,000` (21M ZEC) |
| `asset` | string | `"ZEC"` (testnet TAZ shares the ZEC denomination; network distinguishes the chain) |
| `invoice_id` | string | `[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}` |
| `purpose` | string | 1–512 chars, NFC, no leading/trailing whitespace, no control characters |
| `created_at` | integer | Unix seconds, ≥ 0 |
| `expires_at` | integer | Unix seconds, `created_at < expires_at <= created_at + 86400` |
| `nonce` | string | unpadded base64url of exactly 32 random bytes |
| `issuer_public_key` | string | unpadded base64url of a 32-byte Ed25519 public key |
| `signature` | string | unpadded base64url of a 64-byte Ed25519 signature |

### Canonical serialization

`canonical_payload_bytes()` serializes **only the 12 signed fields** as compact UTF-8 JSON with object keys sorted lexicographically, no spaces, no floats, no HTML escaping, and literal non-ASCII after NFC validation. This is aligned with RFC 8785 (JCS) for this fixed schema; we reject rather than normalize non-NFC text or non-integer numbers.

Signing input:

```text
"CIPHERUS-PAYMENT-INTENT-V1\n" || canonical_json({
  protocol_version, intent_id, network, recipient_address, amount, asset,
  invoice_id, purpose, created_at, expires_at, nonce, issuer_public_key
})
```

The domain separator prevents cross-protocol signature reuse. Parsing rejects duplicate JSON keys, floats, NaN/Infinity, unknown fields and missing fields, so there is exactly one interpretation of a signed payload.

### Verification order and result codes

1. JSON/shape validation
2. `protocol_version`, `intent_id`, `network` allowlist, address network/encoding, amount bounds/type, asset, invoice ID, purpose, timestamps/lifetime, nonce and public-key encodings
3. Optional pinned issuer key match (`issuer_key_mismatch`); optional shielded-recipient policy (`transparent_recipient_refused`)
4. Ed25519 verification over the canonical bytes (`invalid_signature`)
5. Expiry and future-creation checks (`expired`, `not_yet_valid`, default skew 300 s)
6. Optional replay registration (`duplicate_intent`, `duplicate_nonce`)

Replay registration happens only after all checks pass. A failed or malicious intent therefore cannot reserve someone else's `intent_id`/`nonce` or pollute the store.

**What a valid result means:** the holder of `issuer_public_key` signed exactly these fields, the recipient and network are well-formed and testnet-only, and the intent is currently within its validity window and not previously accepted. **What it does not mean:** the issuer is a verified business, has authority to spend, or has a real invoice. Identity binding is a separate trust layer.

### Replay store

SQLite table `payment_intents`:

| Column | Notes |
|---|---|
| `intent_id` | primary key |
| `nonce` | unique |
| `invoice_id` | indexed for future duplicate-invoice analytics |
| `payload_hash` | SHA-256 of canonical signed bytes (useful for audit without reserializing) |
| `issuer_public_key` | key that authenticated this intent |
| `created_at`, `expires_at`, `recorded_at` | integer Unix seconds |

`record_if_new()` uses `BEGIN IMMEDIATE`, checks ID and nonce, then inserts; a concurrent conflict is classified after rollback. Eight-thread race test: exactly one `ok`, seven `duplicate_intent`. The same `invoice_id` with two different IDs/nonces is allowed at this layer on purpose; invoice-level de-duplication is a treasury/fraud policy decision.

## 3. Testnet payment flow (implemented)

```text
1. zecd wallet holds TAZ (faucet claim e4c21084…888f6a)
2. wallet.getnewaddress("", "orchard")  -> fresh utest1… recipient
3. Issuer creates + signs intent: recipient, amount=10000 zats, invoice_id, expiry, nonce
4. verify_payment_intent(store) -> ok; immediate replay -> duplicate_intent
5. Adapter checks: env send opt-in, local address policy, zecd chain == "test"
6. zecd sendtoaddress(recipient, "0.00010000", ..., memo_hex):
      coin selection -> shielded proof -> signature -> broadcast -> txid
7. wait_for_confirmations(txid): gettransaction.confirmations >= N
      chain_tip from getblockcount
8. Evidence: txid, block hash/height, pool, confirmations, balances, redacted gettransaction
9. Independent explorer check: ZecBlock confirmed in block 4,745,213
```

The memo contains the invoice ID (`CIPHERUS-SPIKE-<unix>`). It is encrypted on-chain inside the shielded output and readable by the recipient's viewing key. In this spike the recipient and sender are two diversified addresses in the same test wallet.

### Adapter safety properties

- **Loopback only:** `ZECD_RPC_URL` hostname must be `127.0.0.1`, `localhost`, or `::1`; RPC credentials are spend authority.
- **Testnet only:** the adapter calls `getblockchaininfo` and refuses if `chain != "test"` before sending. The Payment Intent layer only signs `zcash-testnet`.
- **Double opt-in for broadcast:** `CIPHERUS_ALLOW_TESTNET_SEND=1` in the environment and `--send` on the spike script; the adapter's `validate_transfer` refuses otherwise.
- **No silent transparent fallback:** recipients with no Orchard/Sapling receiver are refused, both in the adapter and (by default) in the CLI and policy flag.
- **Exact amounts:** JSON decimal ZEC amounts are parsed with `Decimal` and multiplied by 10^8; sub-zatoshi precision is an error.
- **No key material in CIPHERUS:** the adapter never reads `keys.toml`, the age identity, the mnemonic, or the seed. It only holds an RPC password.

## 3.0 Treasury Policy Engine (implemented)

```text
Payment Intent (signature/fields/time validated)
        ↓
PolicyEngine.evaluate(intent)  [SQLite BEGIN IMMEDIATE]
  load active policy version + verify policy hash
  first decision for intent?  → idempotent return / INTENT_REUSED / POLICY_SUPERSEDED / INTENT_EXPIRED
  build context from budget ledger (daily/monthly/recipient spend, prior payments, duplicate invoice)
  evaluate_policy(intent, context, policy, now)  [pure, deterministic]
  persist PolicyDecision snapshot (+ decision_hash)
  if ALLOW/REQUIRE_APPROVAL: insert reserved budget row atomically
        ↓
   BLOCK ───────────────→ reject; no approvals, no payment record, no wallet call
   ALLOW ───────────────→ PaymentOrchestrator.approve(decision_id, []) → execute
   REQUIRE_APPROVAL ────→ create v2 approvals bound to decision → evaluate_approvals(decision) → approve → execute
```

- **Rules:** min/max transaction amount, UTC daily/monthly limits, per-recipient limit (`daily`/`monthly`/`all_time`), amount-based approval tiers, trusted-recipient reduction, first-time-recipient extra approvals, returning-untrusted flag, approval capacity check, duplicate invoice, reused intent, intent expiry, policy validity window, allowed networks/assets, transparent recipient refusal.
- **No auto-trust from history:** only `trusted_recipients` in the policy reduces approvals; prior payments merely change `NEW_RECIPIENT` to `RETURNING_UNTRUSTED_RECIPIENT`.
- **Policy versioning:** `policy_hash = SHA-256(domain || canonical_json(policy))`; versions append-only (SQLite UPDATE/DELETE triggers), must be sequential and `previous_hash` must equal the previous active hash. Missing/corrupt/expired policies fail closed. A policy change never silently re-authorizes an existing intent: `PolicyEngine` returns `BLOCK POLICY_SUPERSEDED` and `PaymentOrchestrator.execute` fails with `policy_superseded`.
- **Decision integrity:** deterministic decision ID (`pd_…`) and `decision_hash` cover the entire decision snapshot and budget facts. Decisions are persisted append-only and hash-verified on every load; row-column/JSON tampering raises `decision_integrity_error`.
- **Budgets/reservations:** active spend = committed rows + reserved rows whose intent expiry is in the future. Confirm → committed; definite rejection/expiry-before-broadcast/wallet-expired → released; a timeout/ambiguous outcome keeps the reservation. Evaluations serialize on `BEGIN IMMEDIATE`, so concurrent callers cannot both consume the same remaining budget. `PolicyEngine.evaluate` rejects caller-supplied spending contexts.
- **Orchestrator integration:** `PaymentOrchestrator(..., policy_engine=engine)` requires `decision_id` on `approve`; `ALLOW` records zero approvals; `REQUIRE_APPROVAL` evaluates v2 approvals against the decision's exact configuration. Before the first broadcast, `execute` reloads the decision/active policy and fails closed (marks the payment failed and releases the reservation) if the decision is stale, superseded, expired, tampered or the policy is inactive. Already-broadcast payments continue reconciliation/confirmation and commit their reservation on confirmation.
- **Live evidence:** `evidence/testnet-two-wallet-payment.json` — A→B, default policy v1 (`07433633…7cf687`), decision `REQUIRE_APPROVAL` (2 approvals), block `4745361`, reservation `committed`. The earlier policy-less run is in `evidence/testnet-two-wallet-payment-legacy.json`.

## 3.0.1 Invoice Intelligence Layer (implemented, Milestone 004)

The invoice layer is a deterministic, offline pre-policy stage. It never broadcasts, never creates or edits a Payment Intent and never calls an external service.

```text
untrusted document bytes (PDF / text / JSON / PNG / JPEG)
        ↓ ingest (size/page/extension/content checks, SHA-256; no raw bytes kept)
        ↓ parse (typed fields + provenance; exact integer minor units; JSON signature check)
        ↓ verify (structure, dates/expiry, financial consistency, destination/network, evidence)
        ↓ duplicates (document hash → normalized key → semantic similarity, against stored records)
        ↓ match (optional, pure: invoice ↔ signed Payment Intent; intent never modified)
        ↓ risk (deterministic rule sum 0–100, level, reason codes, recommended action)
   InvoicePolicyContext (facts only)
        ↓
PolicyEngine.evaluate(intent, EvaluationContext(invoice=context))   [Treasury Policy Engine]
        ↓ ALLOW / REQUIRE_APPROVAL / BLOCK
InvoiceStore  ←  one BEGIN IMMEDIATE transaction: read candidates → detect → verify → risk → insert
```

**Module boundaries**

| Module | Responsibility | Explicit non-goals |
|---|---|---|
| `invoice_ingestion` | Validate, classify, hash and extract text from documents; `IngestedDocument` never carries raw bytes | No OCR, no PDF JavaScript/macro execution, no encrypted PDFs, no network |
| `invoice_parser` | Produce `NormalizedInvoice` of `ExtractedField`s with provenance; exact `Decimal` scaling; JSON Ed25519 signatures | No guessing ambiguous dates/amounts/currencies; no float money |
| `invoice_verification` | Deterministic findings (`MISSING_REQUIRED_FIELD`, `FINANCIAL_INCONSISTENCY`, `EXPIRED_INVOICE`, `INVALID_PAYMENT_ADDRESS`, `NETWORK_MISMATCH`, `INVALID_SIGNATURE`, …) | Does not decide payment authorization; does not claim hash/signature proves legal identity |
| `invoice_duplicates` | `EXACT_DUPLICATE` (hash or normalized key), `LIKELY_DUPLICATE`, `POSSIBLE_DUPLICATE`, `NO_DUPLICATE` with stored reference IDs | Never discards duplicate documents; no ML/embeddings |
| `invoice_matching` | `MATCH` / `MISMATCH` / `INCOMPLETE` / `REQUIRES_REVIEW` with per-field checks | Never substitutes invoice recipient/amount into the intent |
| `invoice_risk` | 0–100 deterministic score, `LOW/MEDIUM/HIGH/CRITICAL`, reason codes, recommended action, `InvoicePolicyContext` | Score is not a fraud probability; unknown issuer only from explicit context allow-list |
| `invoice_store` | SQLite records, duplicate link rows, intent association, versions, timestamps, retention purge | Raw document content not stored by default (no bytes, no full text; `source_text` stripped unless opted in) |
| `invoice_pipeline` | `analyze_document` (pure) and `InvoiceIntelligence` (atomic persistence + matching) | No broadcast, no intent mutation |

**Policy integration without changing the policy schema/hash:** `TreasuryPolicy` is untouched (default v1 hash `07433633…7cf687`), so existing persisted policies, decisions and evidence remain valid. `EvaluationContext` gains `invoice: InvoicePolicyContext | None` (`risk_level`, `risk_score`, `verification_passed`, `reason_codes`, `duplicate_outcome`, `match_outcome`). `evaluate_policy` applies fixed additive rules: `CRITICAL`, failed verification, `EXACT_DUPLICATE`, `MISMATCH` and conflicting instructions block; `HIGH` / `LIKELY_DUPLICATE` add 2 approvals; `MEDIUM` / `POSSIBLE_DUPLICATE` / `INCOMPLETE` / `REQUIRES_REVIEW` add 1 approval (extra approvals = max, not sum); `LOW` + `NO_DUPLICATE` + `MATCH`/`NOT_CHECKED` leaves existing treasury rules unchanged. Existing blocks and approval minimums can never be lowered by invoice context; capacity overflow hits `APPROVAL_CAPACITY_EXCEEDED` (block). `PolicyEngine.evaluate` accepts caller context only when every non-invoice field is default; spending/history/duplicate-invoice facts are still derived from the store. `PaymentOrchestrator.evaluate_policy` has an optional `invoice_context` pass-through. Approvals v2 bind to the resulting decision snapshot as before.

**Concurrency and retention:** duplicate candidates are read and the new record is inserted in the same `BEGIN IMMEDIATE` transaction, so two concurrent ingestions of identical bytes cannot both be first occurrences (tested with 4 threads: one `NO_DUPLICATE`, three `EXACT_DUPLICATE`). Records optionally expire (`retain_until`); `purge_expired(now, dry_run)` removes expired records and their duplicate links.

## 3.0.2 AI Fraud Intelligence Layer (implemented, Milestone 005; synthetic-data evaluation only)

A local, deterministic-pipeline, explainable anomaly detection subsystem that complements Milestone 004. It is **not** an LLM wrapper, makes no external/network calls, and never authorizes a payment.

```text
Normalized Invoice + verification/duplicates/match + explicit authorized-payment history
        ↓ fraud_features (fraud-features-v1, 35 typed features; None = missing; exact money untouched)
        ↓ FraudModel (gradient_boosted_trees | logistic_regression, JSON artifact with SHA-256)
        ↓ FraudPrediction (status, score 0–100 anomaly score not probability, level, reasons,
        │                  top feature contributions observed-vs-expected, explanation, limitations)
        ↓ fuse_assessment(deterministic_risk, ai_prediction)   [deterministic-max-with-corroboration-v1]
        │     separate deterministic_risk / ai_risk / combined_risk; AI only escalates;
        │     deterministic critical blocks always stay BLOCK; INDETERMINATE floors to MEDIUM/review
        ↓ InvoicePolicyContext + FraudPolicyContext
Treasury Policy Engine (PolicyEngine.evaluate / evaluate_policy; schema + v1 hash unchanged)
        ↓ ALLOW / REQUIRE_APPROVAL (possibly +1/+2) / BLOCK
Signed approvals v2 (bound to decision) → PaymentOrchestrator → zecd
```

| Module | Responsibility | Explicit boundaries |
|---|---|---|
| `fraud_features` | Schema-versioned, privacy-safe features from invoice fields, deterministic evidence and caller-supplied authorized history; cross-feature interaction terms | No seed/spending/viewing keys, RPC creds, raw wallet DB, private tx history or raw documents; floats are model features only, never payment amounts |
| `fraud_dataset` | Synthetic fictional invoices/history with fixed seed; 5 classes; 40% NORMAL incl. difficult benign; group splits | Synthetic only; no real people/invoices/wallets; group-level leakage prevention; test untouched |
| `fraud_model` | GBDT (histogram splits, additive contributions) and logistic baseline; pure Python (no numpy/sklearn); JSON artifact + checksum; coverage gate → INDETERMINATE | No pickle/joblib/arbitrary objects; scores are not calibrated probabilities |
| `fraud_training` | Train on train split, compare backends and select threshold on validation under 5% FPR cap, save artifact/metadata, evaluate untouched test split | Test split never used for training/tuning; synthetic metrics not claimed as real-world performance |
| `fraud_intelligence` | Fail-safe inference, explainability, deterministic risk fusion, `FraudPolicyContext` construction | Missing/corrupt/incompatible model → `MODEL_UNAVAILABLE`/`INDETERMINATE` → review, never ALLOW; cannot sign/approve/broadcast/modify intent |
| `fraud_store` | Append-only SQLite assessments + model registry (version/hash per assessment) | No raw invoice content; model updates never overwrite historical assessments |

**Feature schema (`fraud-features-v1`, 35 features):** amount log/median ratio/excess over max/below min/robust deviation, tax-to-subtotal ratio, line-item count, invoice age, days until due, ID length/digit ratio/similarity to prior/pattern change, duplicate similarity and outcome level, missing-field/verification-error/parse-issue counts, conflicting-instructions flag, recipient known/new, issuer known/trusted/prior count/currency mismatch/verification-failure rate/duplicate rate, recipient-change frequency, days since previous invoice, invoices in last 30 days, frequency spike, and four cross-feature terms (new recipient × amount excess, new recipient × duplicate similarity, ID change × amount excess, frequency spike × amount deviation). Missing values stay `None`, are median-imputed at inference and reported; coverage < 0.55 yields `INDETERMINATE`.

**Model choice:** no numpy/scikit-learn is installed, so both models are implemented in pure Python. On validation GBDT achieved F1 0.9841 / FPR 0.000 / PR-AUC 0.9986 versus logistic regression F1 0.9815 / FPR 0.0446 / PR-AUC 0.9965; GBDT was selected. On the untouched synthetic test split (11 unseen synthetic issuer groups, 374 invoices) GBDT at threshold 0.78: precision 0.9908, recall 0.9818, F1 0.9863, FPR 0.0130 (2/154), FNR 0.0182 (4/220), PR-AUC 0.9991, difficult-benign FP 2/70 (2.86%). 24/374 (6.4%) have insufficient history and would return `INDETERMINATE` in production. These are synthetic-dataset metrics only.

**Explainability:** GBDT contributions are an exact additive decomposition of the model margin (`base + Σ roots + Σ path deltas`); logistic contributions are `weight × standardized value`. Reason codes summarize observed feature anomalies; descriptions state explicitly that attributions/importance do not prove causation and scores are not probabilities. Heuristic confidence = f(coverage, distance from threshold), not a probability.

**Fusion:** `combined_level = max(deterministic_level, effective_ai_level)` where a non-assessed AI result has effective level MEDIUM; `combined_score = max(det_score, effective_ai_score) + 5` only if both are independently elevated, else no bonus, capped at 100; non-assessed AI floors effective AI score at 20. Deterministic critical conditions force `BLOCK`. The AI result can only add restrictions; it never downgrades.

**Policy integration:** `EvaluationContext.fraud: FraudPolicyContext | None` carries facts (`status`, `ai_risk_level`, `ai_risk_score`, `combined_risk_level`, `recommended_action`, `reason_codes`). `TreasuryPolicy` is untouched (hash `07433633…7cf687` preserved). Fixed additive mapping: `BLOCK`/CRITICAL → `FRAUD_AI_BLOCK` (blocking); HIGH → +2 approvals; MEDIUM or `REQUIRE_REVIEW` → +1 approval; non-assessed status → fail-safe +1 approval (`FRAUD_AI_INDETERMINATE`, `FRAUD_AI_MODEL_UNAVAILABLE`); LOW+ALLOW → `FRAUD_AI_LOW_RISK` only. Invoice and fraud extra approvals combine with `max()` (no double counting); capacity overflow blocks. `PolicyEngine.evaluate` accepts only `invoice` and `fraud` contexts; all budget/history/duplicate-ledger facts remain store-derived. `PaymentOrchestrator.evaluate_policy` passes `fraud_context` through.

**Privacy/deployment:** local inference from JSON artifacts, no external AI API or network use; training uses synthetic data only (local, no cloud compute required); `FraudStore` stores derived features/results, not raw documents/secrets; the model layer has no dependency on wallet credentials.

## 3.0.3 Key Management System (implemented, Milestone 006 — local software KMS, NOT an HSM)

```text
approval / payment / CLI components
        ↓  key handles + sign(message)             (no private key bytes cross this boundary)
KeyManagementService  ──uses──▶  KeyProvider interface  ──implemented by──▶  LocalKeyProvider
        │                             │  generate_key / get_public_key / sign / get_key_status / delete_key / capabilities
        │                             └─ future: External KMS provider / HSM provider (interface only today)
        ▼
KeyStore (SQLite metadata, outside key material)
  providers · identities · role_assignments · keys · key_rotations · key_status_history · key_audit_events
        ▲
        └─ every administrative/lifecycle mutation and every signature runs in BEGIN IMMEDIATE with audit append
```

**Security levels are distinct and never conflated:** software-based key management (general architecture) < **encrypted local key storage** (implemented: scrypt + AES-256-GCM files, owner-only, outside SQLite) < OS-protected storage (not implemented) < external KMS (not implemented) < HSM (not implemented, never claimed). `LocalKeyProvider` reports `provider_type=local_software`, `security_level=software_encrypted_local`, `hardware_backed=false` and explicit warnings; no fake HSM functionality exists.

**Local provider storage:** `<keys-dir>/provider.json` (provider identity, type/security metadata, scrypt params + random 16-byte salt, HMAC passphrase verifier, cipher name) and `<keys-dir>/keys/<key_id>.key.json` (canonical header with key id/provider/algorithm/public key/created_at, unique 12-byte GCM nonce, ciphertext containing the 32-byte Ed25519 seed + 16-byte tag). KEK = scrypt(passphrase, salt, n=2^15, r=8, p=1). Header is GCM AAD; decrypted seed's public key is compared with stored public key on each signature. Wrong passphrase → `authentication_failed`; missing/empty passphrase → `passphrase_required` before any file creation; no plaintext fallback. Key files are created atomically/exclusively (fsync + hard-link/rename), never overwritten; POSIX dirs `0700`/files `0600` are enforced and group/world-readable files are rejected; Windows ACLs are not verified (documented). Decrypted seed/KEK exist in process memory during signing — software-only limitation.

**Identity / authorization model:** cryptographic identity = key possession; organizational identity = persistent registry record bound to registered public key(s); authorization = active role assignment granted by an authorized administrator. Caller-supplied role strings are never trusted without a registry assignment. First administrator is created by one-time local bootstrap only while the registry is empty; every later admin mutation requires an ACTIVE administrator identity with an ACTIVE non-expired key. Duplicate active roles, duplicate key ids, duplicate public keys and duplicate identities are rejected; partial unique indexes enforce one ACTIVE key per `(identity_id, purpose)` and one open rotation per `(identity_id, purpose)`.

**Lifecycle:** `PENDING, ACTIVE, SUSPENDED, REVOKED, EXPIRED, RETIRED` (expiry computed from `expires_at` and persisted by `expire_due_keys`). Rotation: `PENDING → AUTHORIZED → ACTIVE → RETIRED` (plus terminal `FAILED`); `activate_rotation` retires old + activates new in one transaction; failures roll back leaving old ACTIVE/new PENDING/rotation AUTHORIZED; `rollback_rotation` revokes + removes never-used replacement material. Revocation is permanent and idempotent; a revoked key cannot resume; replacement is an explicit new key/rotation. Public keys and history are never deleted; material deletion only for PENDING/REVOKED/RETIRED/EXPIRED keys via explicit admin confirmation.

**Signing authorization boundary:** `KeyManagementService.sign_with_key` checks registry status/expiry/purpose/identity/role and provider material availability, calls `provider.sign`, and appends `SIGN_SUCCEEDED` (or `SIGN_DENIED`/`SIGN_FAILED`) plus commits inside one `BEGIN IMMEDIATE` transaction. Revocation/suspension/rotation use the same lock, so signing and revocation are linearized; even a signature that committed before revocation cannot authorize a new payment because `evaluate_managed_approvals` re-checks current key/identity/role state at payment approval time. Historical validity is answered separately by `verify_historical_approval` using signing-time timestamps.

**Approval integration:** `managed_approvals.create_managed_approval` builds the unchanged canonical v1/v2 approval statement and signs its domain-separated bytes through a key handle (no private bytes in approval code). `evaluate_managed_approvals` runs the unchanged `approvals.evaluate_approvals` (signature, intent/decision binding, thresholds, required roles, nonces, duplicate approver public key) and then registry checks: key exists/ACTIVE (not pending/suspended/revoked/expired/retired/material-deleted), purpose `approval`, identity ACTIVE, role currently authorized and authorized at signing time (`assigned_at <= decided_at`), no duplicate organizational identity across approvals. Failures are audited as `VERIFICATION_FAILED` without signatures/documents. `PaymentOrchestrator(..., key_management=service)` opts into managed checks for both v1 legacy and v2 policy-bound approvals; without it existing behavior is unchanged. Legacy ephemeral approvals remain verifiable cryptographically via `evaluate_approvals` for historical evidence but are rejected by the managed path (`unknown_approver_key`).

**Audit:** append-only `key_audit_events` with contiguous `seq`, `previous_event_hash`, and `event_hash = SHA-256("CIPHERUS-KEY-AUDIT-V1\n" || canonical_json(fields))`; SQLite triggers reject UPDATE/DELETE; details are primitive-only and capped; signing stores only message SHA-256/length, never content. `verify_audit_chain(expected_head, expected_count)` validates links/hashes and compares against an externally anchorable `audit_checkpoint()`; without an external anchor a full database replacement/truncation cannot be prevented (documented), only detected relative to a trusted checkpoint.

**Migration:** retain legacy approvals as historical records → bootstrap admin → register identities/keys/roles → issue new approvals via managed handles → enable `key_management` on new orchestrators → rotate/revoke as needed. External KMS/HSM providers must implement `KeyProvider` with real hardware/remote semantics and capabilities; approval, policy, payment, rotation/revocation/audit orchestration stay unchanged.

## 3.0.4 Security Audit & Fault Injection (implemented, Milestone 007)

```text
tests/security/ (deterministic fakes, temp SQLite, thread/multiprocessing races, canaries)
        │
        ├──▶ PaymentOrchestrator / PaymentStore ── fault injected wallet/status/history + restart/reconcile matrix
        ├──▶ PolicyEngine / approvals / managed KMS ── bypass, replay, revoked/rotated key, process race
        ├──▶ SQLite stores ── schema_integrity at open/verify_schema, trigger/index/column tamper, audit chain attacks,
        │                    lock/disk-full/process-kill/corruption, DML tamper residual-risk boundaries
        ├──▶ InvoiceIntelligence ── malformed/duplicate/NaN/deep JSON, encrypted PDF, traversal, forged/tampered signature
        ├──▶ FraudIntelligence / FraudModel ── corrupted/tampered artifact, metadata traversal, bad features, fail-safe fusion
        └──▶ key files/CLI/errors ── canary passphrase/seed/message leakage scans
cipherus/security_lab.py  ──▶ `cipherus security-demo` (11 explicit PASS/FAIL scenarios, temp-only state)
cipherus/security_bench.py ─▶ `cipherus security-bench` (measured local numbers; no network/real wallet)
```

**Startup schema integrity:** `schema_integrity.verify_schema_objects` parses the expected DDL from each store's own `_SCHEMA` (table columns from `CREATE TABLE`, `CREATE TRIGGER ... END;`, `CREATE UNIQUE INDEX ...;`), normalizes SQLite's `sqlite_master` representation (whitespace/comment/case/`IF NOT EXISTS`), and compares it with the live database on every `PolicyStore`/`FraudStore`/`KeyStore` initialization and via `verify_schema()`. Missing triggers/indexes are recreated where possible; replaced definitions, downgraded unique indexes, or column mismatches fail closed (`schema_integrity_error`). This protects DDL invariants only; row-level DML in tables without per-row hash tags remains a documented residual risk.

**Payment fail-safe hardening:** `PaymentOrchestrator.execute` validates wallet-returned txids (64 lowercase hex) and records malformed identifiers as ambiguous (`broadcast_unknown`), never as broadcast; `mark_broadcast` accepts a new txid only from `broadcasting`/`broadcast_unknown`/`broadcast`; `_refresh` requires matching txid, integer confirmations, and valid optional block hash/height before confirmation; non-adapter wallet exceptions during status/history map to structured `status_unavailable`/`reconciliation_unavailable` errors leaving state and budget reservation unchanged.

**Threat model & invariants:** `docs/THREAT_MODEL.md` defines assets, actors, trust boundaries, attack surfaces, assumptions and residual risks. `docs/SECURITY_INVARIANTS.md` maps FIN/APP/PRV/PERS invariants to enforcing code and tests. `docs/SECURITY_AUDIT_M007.md` records scope, six fixed findings (3 MEDIUM, 3 LOW), 137 security tests, 11/11 security-demo scenarios, residual risks, untested external infrastructure and measured local benchmark numbers. This is an internal engineering audit, not an independent third-party pentest, and does not turn the local software KMS into an HSM or hardware-backed system. Existing Payment Intent/policy/approval/legacy+managed behavior and policy v1 hash remain unchanged.

## 3.0.5 Zcash Infrastructure, External Trust Anchor & Financial Record Integrity (implemented, Milestone 008)

```text
PaymentOrchestrator / PolicyStore / KeyManagementService
        │ optional TrustGate.require(operation)  ── state: NORMAL/DEGRADED/TRUST_VERIFICATION_REQUIRED/
        │                                                    QUARANTINED/RECOVERY_PENDING/RECOVERED
        ▼
ZcashBackend contract  ◀── ZecdBackend adapter ──▶ loopback zecd JSON-RPC (testnet only, explicit capabilities)
        │                     (no silent downgrade; strict txid/status/history/balance/address validation)
        ▼
SQLite stores (payments, policy/decisions/reservations, invoice, fraud)
        │ same transaction: business write + append_record_version(...)
        ▼
record_integrity_journal (per DB, append-only triggers, record version chain + journal hash chain)
        │ journal_head() + KMS audit count/head + active policy version/hash
        ▼
collect_local_state() ──evaluate_trust()──▶ TrustAnchorProvider (only LocalAnchorProvider implemented:
        ▲                                    local dev files; NOT independent; rollback_protected=false)
        └── signed monotonic checkpoints (sequence, previous hash, app/network, hashes/counts only)
                │
                ▼
TrustEvaluation outcomes ──record_trust_failure()──▶ Quarantine / Verification-required ──explicit admin recovery──▶ RECOVERED → NORMAL
```

**Backend abstraction:** business logic uses `ZcashBackend` methods (network info, balance, address validation, shielded payment, transaction status/history/details, block height, confirmations, capabilities). `PaymentOrchestrator` keeps its existing legacy wallet method names via aliases; tests and offline demos use deterministic fake backends. `ZecdBackend` is the only concrete backend; selected on the evidence in `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md` (`zecd v0.12.0-rc2` NU8 testnet release note, live `chain=test`, `protocolversion=170200`, real Ironwood shielded payment through the backend). No unverified NU8 claims are made for other components; unsupported/unknown capabilities (e.g. Ironwood selection) are reported explicitly (UNKNOWN/None).

**External trust anchor:** checkpoints are canonical signed JSON (`schema_version`, `checkpoint_id`, `sequence`, `application_id`, `network`, `anchor_id`, `created_at`, audit count/head, treasury policy id/version/hash, `journal_heads`, `previous_checkpoint_hash`, `checkpoint_hash`, Ed25519 `authentication`). They contain only hashes/counts/identifiers; no keys, credentials, invoices, memos or customer data. `TrustAnchorProvider` supports publish/retrieve/latest/list/verify/capabilities. Only `LocalAnchorProvider` exists; its metadata/capabilities explicitly label it `local_development_file_store`, `independent_trust_anchor=false`, `rollback_protected=false`. It enforces serialized publication, monotonic sequence/timestamps, immutable ids, previous-hash chain and config/key match. An independently administered provider (remote immutable storage/transparency log/remote/HSM signer) is **NOT DEPLOYED**; local provider limitation (restoring both DB and anchor) is tested and documented.

**Financial record integrity:** `record_integrity.py` journals canonical record content hashes as versioned envelopes with domain separation (`CIPHERUS-RECORD-CONTENT-V1`, `CIPHERUS-RECORD-INTEGRITY-V1`, `CIPHERUS-RECORD-JOURNAL-V1`), linked per-record previous envelope hashes and a per-database append-only journal hash chain; `seq` contiguous, `UNIQUE(record_type, record_id, record_version)`, SQLite triggers reject UPDATE/DELETE. Integrated inside the business transaction for payments, policies/decisions/reservations, invoice records (including update/link/tombstone) and fraud assessments/models. KMS registry state continues to use its existing append-only hash-chained audit log (not duplicated) and is anchored via checkpoint audit count/head. Verification (`verify_integrity`, `verify_local_records`, CLI `integrity ...`, pre-checkpoint validation, `evaluate_trust` live-record check) returns structured reports without destructive repair; failures trigger quarantine/blocking through the trust gate and recovery is explicit/auditable.

**Rollback detection & recovery:** `evaluate_trust` compares local audit/policy/journal high-water marks (and prefix hashes when local is ahead) against the latest trusted checkpoint and remembered checkpoint sequence/id. Outcomes: `TRUSTED`, `STALE_LOCAL_STATE`, `CHECKPOINT_MISMATCH`, `ROLLBACK_DETECTED`, `ANCHOR_UNAVAILABLE`, `VERIFICATION_FAILED`. Trust states/gate and recovery evidence are in `trust_recovery.py`; operations allowed per state, recovery requires authorized admin + reason + checkpoint reference and completes only on `TRUSTED`; original evidence is preserved. See `docs/TRUST_ANCHOR_ARCHITECTURE.md`, `docs/FINANCIAL_RECORD_INTEGRITY.md`, `docs/RECOVERY_PROCEDURES.md`, `docs/SECURITY_AUDIT_M008.md`.

**Compatibility:** policy v1 canonical hash, Payment Intent canonicalization/semantics, approval v1/v2 domains and legacy+managed behavior, payment state machine/idempotency, reservation lifecycle and KMS interfaces remain intact; all pre-M008 tests still pass. Real testnet evidence: `evidence/testnet-m008-backend-validation.json`; offline demo: `evidence/infrastructure-demo-m008.json`; benchmark: `evidence/infrastructure-benchmark-m008.json`.

## 3.0.6 External Trust Infrastructure & Operational Hardening (implemented, Milestone 009)

```text
Explicit profile config (development | security_hardened) ──startup validation──▶ process SecurityRuntime
  hardened requires: independent/immutable/retention-verified provider per policy
  + valid non-stale monotonic chain + startup local state TRUSTED + recovery store + config integrity
        │ activates global runtime + owned TrustGate (freshness-bound)
        ▼
Protected services: PaymentOrchestrator (approve/execute/retry), PolicyStore.add_policy,
KeyManagementService (admin/sign), approvals create/sign, TrustConfigStore, scheduler/recovery ownership
  legacy constructors / removed or foreign gates / pre-activation objects fail closed in hardened mode
        │
        ├── CheckpointScheduler ── provider health/chain/conflicts + record verification + local trust evaluation
        │        publishes/verifies monotonic checkpoints, persists state, lease lock, exponential backoff,
        │        freshness limits → stale blocks critical ops (trust_checkpoint_stale)
        ├── RecoveryAuthorizationService ── signed admin statements over KMS registry identities/keys/roles,
        │        request id + nonce + incident/reason + checkpoint id/sequence, distinct-admin quorum,
        │        replay/conflict protection, append-only execution log; manager token blocks direct recovery calls
        └── Providers: LocalAnchorProvider (dev), DeterministicFakeAnchorProvider (tests), HttpTrustAnchorProvider
                 (authenticated remote protocol, loopback-stub tested; no real external anchor deployed)
```

**Security profiles & bypass prevention:** `security_hardened` rejects missing/weak providers, missing/stale/conflicting chains, tampered local state, missing recovery store or downgraded persisted config. Active hardened runtime requires its owned gate in constructors and re-checks at every critical operation; dev/legacy behavior is explicit and visibly degraded/local-only. Reads/audit and existing payment reconciliation remain available outside NORMAL; ambiguous transactions are never auto-rebroadcast.

**Recovery:** `docs/RECOVERY_PROCEDURES.md` + `docs/OPERATIONS_RUNBOOK_M009.md`; recovery is authenticated, role-bound, quorum-controlled, replay-protected and auditable. **Scheduler/monitoring:** freshness policy, provider health, checkpoint age/verification age, failures/backoff and incidents exposed via API/CLI/status file. **Integrity:** new journal record types `KMS_PROVIDER/KMS_IDENTITY/KMS_ROLE_ASSIGNMENT/KMS_KEY/KMS_ROTATION`, `INVOICE_DUPLICATE_LINK`, `TRUST_CONFIG`; existing journal rows untouched. **External trust status:** remote provider interface/client implemented/tested against loopback stub only; independent external anchor NOT DEPLOYED/externally verified; live testnet fault injection NOT RUN (local zecd unavailable; deterministic equivalents pass). See `docs/SECURITY_AUDIT_M009.md`.

## 3.1 Approvals and payment state machine (implemented)

### Approval statements

An approval is a separate signed JSON object:

```json
{
  "protocol_version": "1",
  "intent_id": "…",
  "intent_hash": "sha256(signing_bytes(intent)) hex",
  "role": "treasury",
  "approver_public_key": "base64url Ed25519",
  "decided_at": 1797272001,
  "expires_at": 1797272601,
  "nonce": "base64url 32 bytes",
  "signature": "base64url Ed25519 over CIPHERUS-PAYMENT-APPROVAL-V1\\n || canonical_json(statement without signature)"
}
```

- `evaluate_approvals(intent, approvals, policy, now)` first verifies the intent signature/expiry, then each approval statement: shape, protocol, `intent_id`, `intent_hash`, allowed role, Ed25519 signature, approval expiry and clock skew.
- Each approver public key counts at most once (same key in two roles → `duplicate_approver`); nonces must be unique within the set; roles must be allowed; `min_approvals` and `required_roles` must be satisfied.
- Approvals bind to the exact canonical signed intent bytes, so changing amount, recipient, invoice, expiry or any other signed field invalidates them.
- Identity caveat: an approver signature authenticates the key and declared role, not the human's legal identity. Production must bind keys to verified users/roles in an HSM/KMS.

### Payment state machine

```
approved --claim_broadcast (atomic SQLite)--> broadcasting --send ok--> broadcast --confirmations--> confirmed
                                                 |                          |
                                                 |--definite reject--------> failed
                                                 |--ambiguous/timeout------> broadcast_unknown
broadcast_unknown / broadcasting --history match--> broadcast
broadcast_unknown / broadcasting --no match + expired--> expired
broadcast_unknown --manual review note--> approved (then execute again)
```

- `PaymentStore` rows hold: intent ID/hash, invoice ID, recipient, amount, memo, expiry, status, txid, approved/broadcast/confirmed timestamps, confirmations, block height/hash, last error, review note, approvals count and roles.
- `PaymentOrchestrator.execute()` moves `approved → broadcasting` with an atomic SQLite `BEGIN IMMEDIATE` claim before calling the wallet. A concurrent caller loses the claim and never calls `send_shielded`; unit test with two threads confirms exactly one wallet call.
- Definite zecd rejections (`rpc_-26`, `-8`, `-6`, `-5`, `-4`, `-3`, `-13`, local policy errors) mark the payment `failed`; the intent cannot be retried under the same ID.
- A timeout, connection reset or malformed wallet response is ambiguous: the payment becomes `broadcast_unknown` and `execute()` refuses to resend until `reconcile()` searches wallet history. Matching uses outgoing category, exact address, exact integer `amountZat`, memo substring (invoice ID) when present, and a time window around `approved_at`; multiple candidate txids without a unique memo match stay unresolved for manual review.
- If a matching history entry is found, its txid is recorded and normal confirmation polling resumes. If no match is found and the intent has expired, the record becomes `expired`. Otherwise a human must call `retry_after_review(intent, note=...)`; the note is persisted in `review_note`.
- `wait_for_settlement()` polls until confirmed/failed/expired or timeout, tolerates transient status/history RPC errors, and never triggers another send.
- Real testnet evidence: `evidence/testnet-two-wallet-payment.json` (A→B, 20,000 zats, 2-of-3 approvals, block 4,745,271, B receipt, conservation check). The real run followed the simple success path; failure/timeout/reconciliation branches are verified with fake-wallet unit tests, not yet fault-injected against the live daemon.

## 3.0.13 End-to-End Operational Validation (Milestone 015 - PARTIALLY_COMPLETE)

M015 validates M001-M014 as an integrated platform without rewriting financial subsystems or adding a write workflow. Actual environment live status is **BLOCKED** and no live transaction was attempted.

```text
EnvironmentPreflight (read-only, cipherus/operational_validation.py)
  configured/backend/wallet networks must all be exactly zcash-testnet (no mainnet fallback)
  15 checks -> READY | DEGRADED | BLOCKED | NOT_CONFIGURED | UNKNOWN (UNKNOWN never READY)
  live_execution_allowed only when overall_status == READY

M015 validation suite (tests/integration/m015/)
  INTEGRATION: preflight, real loopback API + local-dev auth + headless Chrome frontend, local performance
  SIMULATION : full lifecycle through real local SQLite/KMS/Policy/Approval/TrustGate/PaymentOrchestrator
               + explicitly simulated ZcashBackend + deterministic fake local anchor (development profile)
               policy/approval/trust/KMS/integrity/network/restart/delayed-confirmation/concurrency failure matrix
  MOCK       : Copilot explanations/operational summary/adversarial prompts/outage with deterministic mock only
  LIVE_TESTNET: NOT EXECUTED (no explicit authorization + no live wallet/RPC/fee/operator stack; preflight BLOCKED)
```

- **Preflight/network isolation:** `verify_testnet_isolation` rejects mainnet/unknown/mismatch with `mainnet_allowed=false`/`fallback_to_mainnet_allowed=false`; `EnvironmentPreflight` reduces backend errors to safe codes, redacts credential-like text, checks TrustGate via `require()` including freshness, verifies KMS audit chain and real store integrity. Actual probe `evidence/m015-environment-readiness.json` is BLOCKED; loopback wallet ports are closed and no credential values were read/printed.
- **Lifecycle evidence:** `evidence/m015-lifecycle-evidence.json` records real local intent/policy/KMS/approval/TrustGate/orchestrator execution with simulated backend, one simulated send, idempotent second execute, reconciliation confirmations, fee `null` (not fabricated), local audit/checkpoint verification (`TRUSTED` locally), and explicit `SIMULATION`/`live_testnet=false`/`external_anchor_deployed=false` labels.
- **Failure/reconciliation:** 16/16 executable probes (`evidence/m015-failure-path-evidence.json`) + tests cover policy/approval/trust/KMS/integrity failures, RPC unavailable/lost response `broadcast_unknown` without auto-rebroadcast, history reconciliation once, crash/restart during broadcast never resends, delayed confirmation, simultaneous execute one send, conflicting payload, concurrent approvals and policy-change race consistency.
- **Audit/trust:** local integrity and checkpoints verified; local checkpoint is not external trust, independent external verification false, external anchor `NOT_DEPLOYED` (M011 BLOCKED); no external immutability claimed.
- **Copilot:** mock-only validation (`MOCK`, real inference BLOCKED); adversarial prompts refused with no provider/facts/execution authority; operational context CONFIDENTIAL and excluded from cloud; outage preserves deterministic/operational facts.
- **Frontend:** minimal consistency fix in Overview wallet card to use authoritative read-only operational visibility when available (legacy unavailable reason preserved otherwise); real loopback API/local-dev auth/headless Chrome checks passed with 13 screenshots; no execution/approval/signing/broadcast controls, `/v1/ui/*` GET-only, token only in sessionStorage, CSP/static validation pass.
- **Performance:** local-only measurements (`evidence/m015-performance.json`) separate local processing/loopback API from unmeasured network/blockchain confirmation time; memory is tracemalloc Python peak, not RSS.
- **Status:** **PARTIALLY_COMPLETE**; acceptance criteria requiring live testnet broadcast/reconciliation/confirmation and independent external trust remain BLOCKED. Docs `M015_INITIAL_AUDIT.md`, `M015_ARCHITECTURE.md`, `M015_TEST_PLAN.md`, `M015_SECURITY_REVIEW.md`, `M015_TEST_REPORT.md`, `M015_FINAL_REPORT.md`; evidence `m015-*.json` + 13 screenshots.

## 3.0.12 Operational Integration (implemented, Milestone 014 - PARTIALLY_COMPLETE)

M014 connects the M013 console to operational visibility, opt-in local-development authentication/RBAC and a derived lifecycle layer without rewriting deterministic financial services.

```text
Browser Console (login/session UI when authMode=local_dev_sessions; sessionStorage token only)
  |-- /v1/auth/login|logout|session (local-dev adapter: PBKDF2 passwords, hashed session tokens, TTL/revocation, lockout)
  |-- /v1/ui/* (RBAC-protected GET-only capability envelopes)
  |     |-- overview/payments/invoices/risk/treasury/approvals/audit/settings (M013)
  |     `-- wallet/trust/infrastructure/health/capabilities/operations[/id] (M014 OperationalVisibilityService)
  |-- /v1/copilot/* (viewer denied copilot.use; operator/approver/admin allowed; operational context attached to TREASURY_SUMMARY)
  `-- forbidden execution/admin paths remain 403; /v1/ui non-GET 405; no financial write workflow wired
```

- **Auth/RBAC:** opt-in local-development adapter (`cipherus/copilot/auth.py`) with separate authentication vs authorization, roles `viewer`/`operator`/`approver`/`admin`, server-side permission map, PBKDF2-HMAC-SHA256 salted password hashes, opaque hashed session tokens, expiry/revocation, persistent failed-login lockout/429, append-only auth events, CLI operator bootstrap (password via file/env only). Legacy loopback/static-token mode preserved for M001–M013 compatibility and labeled local-development; production IdP/MFA is a documented blocker.
- **Operational visibility:** `OperationalVisibilityService` reads only existing services/stores or explicitly injected/configured components: wallet via read-only `ZcashBackend` capability/network/balance (no RPC URL/creds/keys; wrong network fails closed; missing backend → unavailable/null balance), trust scope separation, infrastructure components (Zcash backend/RPC/anchor provider/alerting/scheduler/supervisor/KMS/Copilot) with provenance/timestamps/availability. Every field is explicit unavailable when not configured; no fabricated data.
- **Trust:** local integrity verification, local/development checkpoint, externally provider-reported checkpoint, independently verified external checkpoint, deployed external anchor and production trust claim are distinct; local/fake provider output is never external trust; default external anchor `NOT_DEPLOYED` (M011 BLOCKED); missing TrustGate/recovery unavailable/read-only.
- **Lifecycle:** normalized view derived read-only from PaymentStore/PolicyStore/approval summaries + optional read-only TrustGate check; no second financial state machine; `broadcast_unknown`/`broadcasting` → reconciliation required/manual review/blocked eligibility/`automatic_rebroadcast:false`, no action buttons, visibility causes no wallet send.
- **Controlled workflows:** no HTTP financial write/approval/signing/execution/broadcast/reconciliation/policy-edit/key/recovery endpoints added. `controlled_payment_workflow` capability explicitly unavailable; safe future backend design documented in `M014_ARCHITECTURE.md`.
- **Copilot:** `operations summary`/trust/infrastructure/wallet explanations reuse existing `TREASURY_SUMMARY` task and 8-tool allowlist; operational context classified `CONFIDENTIAL`, cloud excluded by default, `SECRET` never sent, advisory-only, provider outage leaves deterministic facts intact.
- **Frontend:** login/session/logout UI, sidebar operator identity/role, Settings session/RBAC panel, new Operations (+detail drawer), Infrastructure and Trust & Checkpoints pages, API client auth/operational methods; CSP/safe DOM/sessionStorage-only token preserved; unavailable/error states truthful.
- **Verification:** 12 new M014 tests (`test_m014_auth.py` 4, `test_m014_operations.py` 4, `test_m014_frontend.py` 4) + full regression; evidence `m014-auth-rbac.json`, `m014-operational-visibility.json`, `m014-frontend-integration.json`, `m014-tests.json`, screenshots `m014-*.png`; docs `M014_INITIAL_AUDIT.md`, `M014_ARCHITECTURE.md`, `M014_SECURITY_REVIEW.md`, `M014_TEST_REPORT.md`, `M014_FINAL_REPORT.md`.
- **Status:** **PARTIALLY_COMPLETE**; production IdP, live wallet/RPC, hardened external anchor/alerting/supervisor, real external rollback drill, hardware KMS, real/local LLM and authorized HTTP financial write workflow remain BLOCKED/unavailable.

## 4. Trust boundaries and privacy model

### What is private on Zcash, and what is not

| Data | Fully shielded payment (our tx) | Notes |
|---|---|---|
| Sender / recipient addresses | Hidden on-chain | Only the sender and recipient (via IVK/OVK, or payment disclosure) can link them |
| Amount | Hidden on-chain | One input + one output + change may still leak metadata statistically; wallet selection policies matter |
| Memo (invoice ID) | Encrypted inside the shielded output | Not public; recipient can decrypt; CIPHERUS stores the invoice ID separately in plaintext |
| TxID, block, timestamp | Public | Needed for confirmation and audit |
| Fee | Publicly reported by explorers / wallet metadata (10,000 zats here) | ZIP-317 minimum fee is common and can fingerprint wallet software |
| Transaction format / pool(s) / number of actions | Public structural metadata | Our tx shows `hasShielded=true`, pool `ironwood`; explorers may not break out Ironwood action count |
| Pool crossings (e.g. Ironwood→Sapling or shielded→transparent) | Amount or recipient may be revealed by consensus rules | Our send stayed in the Ironwood pool under `FullPrivacy` |
| Network metadata (IP, timing, query patterns) | Not protected by Zcash cryptography | The lightwalletd backend sees client queries; a self-hosted node plus Tor/Nym reduces this |

### CIPHERUS application metadata (off-chain)

CIPHERUS necessarily stores more than the chain reveals: full signed intents (recipient, amount, invoice ID, purpose, issuer key, nonce, timestamps, signature), processing status, txids, wallet-account mappings, approval decisions, invoice assessments (document SHA-256, normalized invoice fields and provenance, verification findings, duplicate links, deterministic risk results, intent association), audit logs, and key references. Raw invoice documents and extracted full text are not stored by default; normalized invoice data and duplicate links are removed when `purge_expired` passes a record's retention deadline. This metadata is sensitive even though it is not on-chain: it links invoices, counterparties, amounts and timing. Store it encrypted at rest, minimize purpose free-text, restrict access, and define retention/deletion rules. Never store seed phrases or spending keys in CIPHERUS databases; the wallet service is the only custody boundary.

## 5. Phase 5 integration: implemented foundations and remaining design

### 5.1 AI Fraud Detection

**Implemented foundation (Milestone 005, see 3.0.2):** a local, explainable tabular anomaly model (gradient-boosted trees over 35 versioned features derived from normalized invoices, deterministic evidence and explicit authorized-payment history) with synthetic dataset, validation-selected threshold, untouched-test evaluation, per-prediction contributions/reasons, fail-safe `INDETERMINATE`/`MODEL_UNAVAILABLE`, deterministic fusion with Milestone 004 and additive Treasury Policy integration. It never authorizes, signs or broadcasts a payment and makes no external AI calls. Demonstrated performance is on synthetic data only.

**Still planned:** validation on approved sanitized real payment data with out-of-time splits, probability calibration, drift monitoring, reviewer feedback loop, optional on-chain/velocity features that respect shielded-payment privacy (no attempt to infer shielded relationships from public chain data), fast pre-intent screening where latency matters, and an advisory LLM/rule assistant strictly for human-readable document review — never authoritative and never receiving raw invoices without an approved data-processing agreement. Human review path for flagged items; no autonomous changes to recipient or amount.

### 5.2 Invoice parsing

**Implemented foundation (Milestone 004, see 3.0.1):** deterministic ingestion/parsing of PDF (text layer via `pypdf`), UTF-8 text, strict JSON and PNG/JPEG (ingested/hashed only, no OCR); typed fields with provenance and confidence, exact integer minor units, ISO-date validation, optional Ed25519 JSON invoice signatures, deterministic verification findings, and storage of normalized data (no raw document content by default) with retention purge. A payment destination is checked against the network/address rules and, when an intent is supplied, against the signed Payment Intent recipient — the invoice never substitutes it.

**Still planned:** OCR for scanned documents/images, CSV/email ingestion, PDF PAdES/PKCS#7 signature validation, external issuer registry/PKI (binding keys and names to verified organizations), human review UI for extracted fields, and optional advisory AI extraction (never authoritative, never auto-signing an intent). Original documents may be stored encrypted only as an explicit opt-in under a retention policy.

### 5.3 Duplicate invoice detection

**Implemented foundation (Milestone 004):** SQLite index plus deterministic comparison over document SHA-256, normalized `(issuer, invoice_id, currency, amount)`, and a semantic layer over normalized issuer/invoice ID/text fingerprint with exact amount/currency and an issue-date window. Outcomes `EXACT_DUPLICATE`, `LIKELY_DUPLICATE`, `POSSIBLE_DUPLICATE`, `NO_DUPLICATE` are persisted with reference record IDs and per-match rows; concurrent ingestion is serialized under `BEGIN IMMEDIATE`. Exact duplicates and `CRITICAL` risk block policy; likely/possible duplicates raise approval requirements instead of being silently dropped.

**Still planned:** credit-note/refund-aware duplicate policy, keyed-hash indexes for cross-tenant matching without revealing invoice identifiers, and configurable thresholds per policy version. Invoice numbers remain off-chain except for the already-encrypted shielded memo.

### 5.4 Treasury budgets

**Implemented foundation (Milestone 003):** `PolicyStore`/`PolicyEngine` enforce `min/max_amount_zatoshis`, `daily_limit_zatoshis`, `monthly_limit_zatoshis` and `recipient_limit_zatoshis` before any approval or broadcast. Evaluations run under `BEGIN IMMEDIATE` and insert a `reserved` row in `budget_reservations` in the same transaction as the decision. `PaymentOrchestrator` marks the reservation `committed` when the payment is confirmed and `released` on definite rejection/expiry; unconfirmed reservations automatically stop counting after the intent expiry. `PolicyEngine.evaluate` ignores/rejects caller-supplied spending contexts, so callers cannot spoof remaining budget.

**Still planned:** budgets scoped per legal entity, team, category or asset (currently one global ledger per store), multi-currency/asset budgets, budget administration UI/API, cross-store reconciliation, and signed policy governance.

### 5.5 Multi-user payment approvals

**Implemented foundation (Milestone 003 + Milestone 006):** `cipherus/approvals.py` supports legacy v1 approvals and **v2 policy-bound approvals** (fields as above). `PolicyEngine` derives `ApprovalPolicy(...)` so existing signature/threshold/deduplication code is reused. Milestone 006 adds a persistent organizational identity/role registry (`identity.py`, `key_store.py`), managed-key signing through `KeyProvider` handles (`managed_approvals.py`), registry-backed approval verification that rejects revoked/suspended/expired/retired keys, unauthorized roles and duplicate identities, an encrypted local software KMS provider (`local_key_provider.py`, `software_encrypted_local`, **not an HSM**), rotation/revocation workflows and a hash-chained audit log. The real A→B run used two v2 approvals bound to the persisted policy decision with ephemeral keys; those remain valid historical evidence via the unchanged cryptographic verification path (and valid historically via `verify_historical_approval`), while new managed approvals use registered keys.

**Still planned for production:** real external KMS/HSM provider implementations (hardware isolation/attestation), signed administrative commands instead of local registry actor authorization, approval UI/audit workflow, threshold signatures (e.g., FROST Ed25519), and separation-of-duties policies such as blocking an issuer from approving their own intent.

### 5.6 Zcash shielded transactions

- zecd remains the wallet execution boundary. CIPHERUS creates an intent, obtains approvals, then calls `sendtoaddress`/`z_sendmany` with the recipient/amount/memo derived only from the signed intent payload.
- Persist the mapping `intent_id ↔ txid ↔ memo/invoice_id`; reconcile with `gettransaction`/`listsinceblock` and mark confirmations only from scanned blocks. Handle expiry, RPC ambiguity and rebroadcast idempotently.
- Production hardening: self-hosted node backend, mTLS/Unix socket between orchestrator and wallet service, encrypted wallet at rest with passphrase or KMS-backed unlock window, allowlisted RPC methods, per-wallet process isolation, and chain reorg monitoring.

### 5.7 Optional ZKML and private reputation proofs (design only)

- **Private reputation:** issuer/vendor accumulates signed payment outcomes; publish a commitment or Merkle root of attestations. A counterparty can verify a ZK proof that "this issuer has ≥ N settled payments and no defaults" without learning the transaction list.
- **ZKML:** prove that a committed risk model produced an output above/below a threshold for private inputs (e.g., invoice history) without disclosing the inputs or full model. ZKML for realistic fraud models is expensive; start with attested execution (TEE) or signed model outputs, and treat ZKML as an R&D track.
- Avoid anchoring per-payment metadata on-chain; if an anchor is needed, batch Merkle roots and publish at low frequency so timing does not link invoices.

## 6. Operational topology for the next phase

1. **Wallet sidecar (single-tenant):** zecd per wallet, bound to loopback or a Unix domain socket on the same host/VM; data dir on encrypted Unix storage; minimal RPC allowlist (`getnewaddress`, `getbalances`, `gettransaction`, `getblockcount`, `sendtoaddress`, history reads) and separate credentials per environment.
2. **CIPHERUS API/worker:** stateless service instances; shared Postgres for intents, reservations, approvals, reconciliation; issuer keys in KMS/HSM; no wallet secrets.
3. **Chain backend:** start with public testnet lightwalletd for development; before any production-like testing, run a co-located NU8-capable Zebra/Zakura node and point zecd at it.
4. **Observability:** log RPC method names and result codes, txid/block heights, intent IDs and risk decisions; never log RPC passwords, full signed intent bodies at info level, memos, or documents. Alert on wallet sync lag, unconfirmed sends past expiry, duplicate claims and treasury anomalies.

## 7. Scaling and failure considerations

- One zecd wallet serializes sends; parallel throughput comes from multiple wallets/shards for distinct treasuries, not concurrent sends from one wallet.
- Sends are synchronous inside zecd and can take seconds (proving) plus queue time; use idempotent orchestration with an operation record, and reconcile before retrying after timeouts to avoid double payment.
- Wallet change needs confirmations before being spendable again; treasury planning must account for confirmation depth and note fragmentation.
- Testnet reorgs are possible: only count confirmations from scanned blocks at a defined depth, and derive state from `gettransaction`/`listsinceblock` rather than transient RPC success.
- Version upgrades (NU8 → future) can migrate wallet DBs irreversibly: back up the data dir and test the upgrade against a copy before switching.


## 3.0.7 Independent Trust Deployment & Live Resilience (implemented, Milestone 010 - PARTIALLY COMPLETE)

M010 moves from trust primitives to operational proof where possible, and explicitly records external gaps:

```text
Pinned verifier config (public key, provider/app/network/anchor, read-only token)
   |-- remote read-only GET /health,/anchor,/checkpoints,/latest -> signature/identity/sequence/hash/conflict/gap/rollback/staleness
   |-- offline checkpoint bundle -> local-trust-only verification (remote vs offline outcomes distinguished)
   |-- exit codes 0 valid | 2 unavailable | 3 incomplete | 4 rollback | 5 invalid sig/chain/conflict | 6 identity/network | 7 stale | 8 invalid config/bundle

Hardened deployment config validation (provider, pinning, profile, freshness, scheduler, recovery, alerts, state paths, KMS, verifier)
   -> deployment-report / hardened-diagnostics (fail closed; loopback never presented as external deployment)

AlertManager (SQLite incidents + delivery log) -> provider interface: fake (tests) | webhook (HTTPS transport, loopback-tested only)
   -> dedup, storm suppression, bounded retry/backoff, redaction; delivery failure separate from original incident

ProcessSupervisor -> worker `cipherus.scheduler_service` (hardened startup exit 78, heartbeat, graceful stop)
   -> bounded crash restarts/backoff; failed hardened startup = visible incident, never auto-restarted

Backup (8 SQLite DBs + public anchor metadata; excludes key material/secrets) -> manifest hashes/schema -> validate -> extract to empty target
   -> validate restored state: schema, record integrity, journal heads vs external anchor, recovery/payment/broadcast/reservation state
   -> automatic_financial_resume=false; hardened startup + explicit authenticated recovery required

Independent external anchor: NOT DEPLOYED (no independent account/credentials/paid authorization; automation + checklist only)
External alerting: NOT DEPLOYED (no external channel credentials; loopback webhook transport only)
Hardware-backed KMS/HSM: NOT IMPLEMENTED (feasibility research only; software_encrypted_local remains)
```

**Key modules (M010):** `independent_verifier.py`, `alerts.py`, `deployment_profile.py`, `supervisor.py`, `scheduler_service.py`, `backup_restore.py`; automation scripts `scripts/independent_verify.py`, `scripts/external_anchor_preflight.py`, `scripts/external_anchor_publish.py`, `scripts/m010_live_resilience.py`, `scripts/m010_generate_evidence.py`, `scripts/install_windows_scheduled_task.ps1`; docs `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md`, `docs/INDEPENDENT_VERIFICATION_M010.md`, `docs/OPERATIONS_RUNBOOK_M010.md`, `docs/RESTORE_AND_ROLLBACK_M010.md`, `docs/HARDWARE_KEY_MANAGEMENT_RESEARCH_M010.md`; evidence `evidence/*-m010.json`.

**Status:** M010 is PARTIALLY COMPLETE. Real independent external anchor deployment/verification, real external alerting delivery, and hardware-backed KMS remain not deployed/not implemented; no production-readiness claim.


## 3.0.8 External Trust Deployment & Infrastructure Integration (Milestone 011 - PARTIALLY_COMPLETE)

M011 adds evidence-backed integration without claiming blocked external deployments:

- **Evidence-based readiness:** `cipherus/deployment_profile.py` validates `cipherus-deployment-evidence-m011-v1` and exposes `external_anchor_deployed`, `external_anchor_immutable`, `independent_verification_passed`, `external_alerting_deployed`, `external_alert_delivery_verified`, `persistent_supervisor_installed`, `external_rollback_drill_passed`, `hardware_backed_kms` (always false) plus `milestone_status`/`deployment_readiness`. Statuses derive from machine-readable evidence, not config intent; evidence claiming external anchor on loopback/non-hardened runtime fails closed (`evidence_conflicts`). `cipherus deployment-readiness --evidence-file` and `deployment-report --evidence-file` expose statuses; exit remains nonzero while PARTIALLY_COMPLETE.
- **Alert delivery hardening:** `WebhookAlertProvider` enforces TLS verification (`verify=False` rejected), treats 401/403 as non-retryable `alert_auth_failed`, honors 429 `Retry-After` with bounded backoff, retries 5xx/408/timeout/unavailable, treats other 4xx non-retryable; local incident/delivery store, dedup, storm protection, redaction remain. Tested with loopback fixture only; external alerting blocked.
- **Windows supervision deployment:** `scripts/run_supervisor.ps1` wraps the supervisor with explicit interpreter/working dir and optional protected env file; `install_windows_scheduled_task.ps1` supports `-DryRun`/`-EvidencePath`, emits approval-blocked dry-run evidence; `uninstall_windows_scheduled_task.ps1` and `windows_task_status.ps1` provide lifecycle/status. Task is NOT installed in M011 (explicit approval required). Fail-closed startup, bounded restarts and no payment rebroadcast remain supervisor properties.
- **External rollback drill automation:** generalized rollback helper supports a real provider and optional recovery checkpoint; `scripts/m011_external_rollback_drill.py` refuses loopback, requires non-loopback pinned provider/verifier configs and explicit `--confirm-external`, runs disposable-state drill and independent pre/post verification. NOT executed against a real external anchor; no completion claimed.
- **Blocked tasks/evidence:** `docs/milestones/M011_REPORT.md`, `evidence/deployment-readiness-m011.json`, `external-anchor-m011.json`, `alerting-m011.json`, `supervisor-installation-m011.json`, `external-rollback-drill-m011.json`, `infrastructure-benchmark-m011.json`. External anchor/immutability/independent verification, external alert delivery, persistent supervisor installation and external rollback drill are BLOCKED due missing credentials/infrastructure/explicit approval; M011 remains PARTIALLY_COMPLETE and not production-ready. Hardware-backed KMS remains out of scope/false.


## 3.0.9 CIPHERUS Copilot Foundation (implemented, Milestone 012 - PARTIALLY_COMPLETE)

M012 adds an AI assistant layer above deterministic CIPHERUS services. It has **no financial authority**.

```text
CLI / loopback HTTP API (API has no execute/approve/sign/broadcast/policy/key/recovery endpoints)
        |
        v
CopilotCore (sessions, request orchestration, provider routing, strict schema validation, grounding, audit)
   |-- ProviderRouter (deterministic order; task + effective classification + availability; cloud denied by default)
   |      |-- DeterministicMockProvider (tests/baselines only; not real AI inference)
   |      |-- OpenAICompatibleProvider (real HTTP adapter, TLS verify, env/file key; no provider configured -> real inference BLOCKED)
   |-- FinancialContextEngine (typed read-only methods on existing store services; minimized fields;
   |      classification, provenance, retrieved_at, integrity_status; no SQL/arbitrary paths)
   |-- CopilotToolBoundary (explicit 8-tool allowlist, typed inputs, session auth, timeout, audit, no generic execution)
   |-- CopilotAuditStore (append-only hash-chained operational audit, redaction, default no raw prompt/context, retention prefix purge)
   v
Grounded explanations + non-executable Payment Intent drafts (exact Decimal extraction + existing validate_signed_fields;
model output untrusted: strict JSON/schema + deterministic grounding comparison; mismatches rejected)
```

Key invariants:

- AI cannot approve, sign, execute, broadcast or send payments, modify policy/KMS/recovery/TrustGate/audit, access wallet/RPC secrets or invoke arbitrary tools. No model tool-calling exists; only application code invokes allowlisted tools.
- Deterministic policy/invoice/fraud/payment/approval results remain authoritative; responses explicitly separate `verified_facts`, `deterministic_decision`, `ai_interpretation`, `advisory_recommendations`, `uncertainties`, `evidence`; drafts always `executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `execution_authority="none"`.
- Data minimization/classification: financial context is `CONFIDENTIAL`; cloud provider requires explicit task + classification permission and receives only minimized context; audit is `INTERNAL`; prompt/context data is wrapped as untrusted data; malicious invoice/document content is data never instructions; prompt-injection/authority-escalation heuristics reject before provider.
- Provider outage does not affect deterministic CIPHERUS services; structured `PROVIDER_UNAVAILABLE` returned when no permitted/available provider; bounded retries/timeouts.
- API/CLI: `cipherus copilot status|metadata|tools|chat|parse-intent|explain-policy|explain-invoice|explain-risk|explain-payment|treasury-summary|audit-summary|history|api`; loopback HTTP endpoints under `/v1/copilot/...` (no execution/admin routes).
## 3.0.10 Copilot Real Inference Integration & Evaluation (implemented, Milestone 012.1 - PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE)

M012.1 is an incremental layer on M012; no deterministic financial service was modified and the loopback API remains execution/admin-free.

```text
Existing M012 CopilotCore / ProviderRouter / Provider abstraction
   |-- Provider class distinction: REAL_PROVIDER | LOCAL_PROVIDER | MOCK_PROVIDER | PROVIDER_UNAVAILABLE
   |-- RoutingPolicy: PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED + SECRET (never sent to any provider; cannot be cloud-allowlisted)
   |-- OpenAICompatibleProvider: request-byte limit, bounded streaming response read, TLS verify, env/owner-file key, error taxonomy
   |-- Audit metadata: provider type/class, latency/usage availability, grounding/validation outcomes, failure category, classification
   |-- New evaluation layer: 120 synthetic bilingual cases + comparison runner + security suite + benchmarks
   `-- CLI: provider-health | evaluate [--report-out] | compare (loopback API unchanged; no execution/admin endpoints)
```

- **Provider status truthfulness:** `status`/`provider-health` expose all configured providers, `provider_class` and `configured_provider_class`; unavailable providers are `PROVIDER_UNAVAILABLE`; a read-only local-runtime probe checks known tools/directories/loopback ports and environment variable names only (no values, no installs/downloads). Only explicitly configured providers are usable; no silent mock fallback.
- **Data minimization:** `SECRET` is a new highest classification that no provider receives. Financial contexts remain `CONFIDENTIAL`; cloud routing requires explicit task AND classification allowlists and is empty by default. `INTERNAL` local is preferred; cloud needs explicit permission. `PUBLIC` is not implicitly cloud-allowed under the M012 default-deny policy.
- **Evaluation/comparison:** `evaluation_m012_1.py` defines 30 English + 30 Russian + 15 ambiguous + 15 malformed/adversarial + 15 prompt-injection + 15 hallucination-oriented synthetic cases. `comparison.py` compares deterministic parser, mock, and configured real/local providers; unavailable/unconfigured/blocked rows have null metrics, token usage only when exposed, and cost estimates only when explicit pricing supplied. `bench_m012_1.py` and `security_suite.py` produce local benchmark and security evidence.
- **Status:** real cloud/local inference is **BLOCKED** (no credentials/runtime configured); all passing mock/loopback results are synthetic baselines. See `docs/milestones/M012_1_INITIAL_AUDIT.md`, `docs/milestones/M012_1_REPORT.md`, `docs/examples/copilot-m012-1.example.json`, evidence `copilot-provider-status-m012-1.json`, `copilot-evaluation-m012-1.json`, `copilot-benchmark-m012-1.json`, `copilot-security-tests-m012-1.json`.

- Real model-provider inference is **BLOCKED** (`BLOCKED_NO_REAL_PROVIDER_CONFIGURED`); mock/loopback evaluation/benchmarks are deterministic baselines only, not real-AI efficacy/security claims. See `docs/milestones/M012_REPORT.md`, `docs/examples/copilot-m012.example.json`, evidence `copilot-provider-status-m012.json`, `copilot-evaluation-m012.json`, `copilot-benchmark-m012.json`.

## 3.0.11 Frontend & User Experience (implemented, Milestone 013 - PARTIALLY_COMPLETE)

M013 adds a read-only operator console over the loopback API; financial/deterministic services and Copilot authority remain unchanged.

```text
Browser SPA (cipherus/copilot/ui/: HTML + CSS + static ES modules; CSP, no external resources)
   |-- same-origin static assets + /ui-config.js (loopback env config only)
   |-- existing /v1/copilot/* API (status/metadata/provider health/tools/sessions/chat/draft/explain/summary)
   `-- GET-only read-only views /v1/ui/* -> UiViewService -> FinancialContextEngine / stores / audit
         (payment/invoice/fraud/policy/approval/audit summaries; unavailable stores return available:false)
```

- **Stack:** zero-dependency static ES-module SPA served by the existing loopback Python `CopilotHttpServer`; React/TypeScript/Vite/Tailwind/Lucide unavailable because no Node.js/npm toolchain exists. Custom inline SVG icon set; no CDN/telemetry/fonts.
- **Shell/pages:** persistent sidebar (collapsible desktop/mobile drawer) with Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust, Settings; local-development/environment indicator, backend connection status, local-operator label; hash routing with detail routes.
- **Backend read-only views:** `cipherus/copilot/ui_views.py` exposes `/v1/ui/overview|payments|payments/{id}|invoices|invoices/{id}|risk|risk/{id}|treasury|approvals|audit|settings`; GET-only, loopback-only, optional bearer auth, capability envelopes, missing stores explicitly unavailable; no raw prompts/invoice source text/full feature vectors/wallet keys/RPC/KMS material.
- **Security:** CSP `default-src 'self'`/`script-src 'self'`/`style-src 'self'`/no unsafe-inline/eval; no inline handlers/styles/scripts; DOM text-only rendering; no `innerHTML`/`eval`; optional local API bearer token only in `sessionStorage`; no provider/wallet key inputs; no frontend signing/broadcast/approval/policy-edit endpoints or buttons; `broadcast_unknown` shows reconciliation-required warning and never auto-rebroadcasts.
- **Unavailable/read-only capabilities:** payment create/approve/sign/execute/broadcast, policy modification, invoice upload, approval/signing actions, wallet balance/live RPC, TrustGate/trust checkpoint/recovery/external anchor status are labelled Not available/unavailable; external anchor remains NOT_DEPLOYED (M011 BLOCKED).
- **Copilot UI:** natural-language chat/draft and structured explain/summary actions; renders verified facts, deterministic decision, advisory AI interpretation, recommendations, uncertainties, evidence, grounding/provider metadata; draft visibly shows `executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `execution_authority=none`; provider status shows REAL INFERENCE BLOCKED with mock available rather than pretending real LLM.
- **Verification:** 16 new frontend tests in `tests/frontend/` (API/static/auth/read-only views, browser API client/router, all pages, Copilot UI, error/empty/mobile, CSP/token/bundle security, build manifest, CLI `copilot ui`); build/validation `cipherus/copilot/ui_build.py`; evidence `frontend-build-m013.json`, `frontend-tests-m013.json`, `frontend-api-integration-m013.json`, `frontend-security-m013.json`, screenshots `evidence/screenshots/m013-*.png`.
- **Status:** **PARTIALLY_COMPLETE** due missing Node/React/Vite stack and missing backend write/wallet/trust HTTP capabilities; not production-ready. See `docs/FRONTEND_ARCHITECTURE.md`, `docs/milestones/M013_INITIAL_AUDIT.md`, `docs/milestones/M013_REPORT.md`.

