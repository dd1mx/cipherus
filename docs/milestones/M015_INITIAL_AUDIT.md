# CIPHERUS Milestone 015 — Initial Audit (End-to-End Operational Validation)

Date: 2026-12-17
Scope: read-only audit completed before any M015 code/evidence modification.
Baseline: M001–M014 implemented; M014 status `PARTIALLY_COMPLETE`.
Live transaction authorization: **NOT GRANTED for M015**. No wallet was started, no RPC send was attempted, and no transaction was broadcast during this audit.

## 1. Verification method

- Inspected repository tree, all milestone docs (M011, M012, M012.1, M013, M014), architecture/security/research docs, `.env.example`, `docs/examples`, scripts, tests, evidence files, and `docs/milestones/M014_INITIAL_AUDIT.md`.
- Inspected the actual implementation of: `payment_intent.py`, `policies.py`, `policy.py`, `policy_store.py`, `approvals.py`, `managed_approvals.py`, `key_management.py`, `key_store.py`, `local_key_provider.py`, `payments.py`, `zcash_backend.py`, `zcash_zecd.py`, `trust_anchor.py`, `trust_config.py`, `trust_recovery.py`, `trust_anchor_provider.py`, `local_anchor_provider.py`, `remote_anchor_provider.py`, `checkpoint_scheduler.py`, `security_runtime.py`, `operational_config.py`, `deployment_profile.py`, `alerts.py`, `supervisor.py`, `record_integrity.py`, `copilot/operational_visibility.py`, `copilot/auth.py`, `copilot/core.py`, `copilot/api.py`, `copilot/ui_views.py`, frontend JS, and relevant test fixtures.
- Runtime availability was checked without reading/printing credential values: no `zecd`, `zingo-cli`, `zcashd`, `node`, or `npm` on PATH; no TCP listeners on ports 18232/18233/8232/8233/18234/8787; `D:\zcash-toolchain\zecd` exists on disk but is not running; `.env` contains only variable names such as `ZECD_RPC_*` and `CIPHERUS_ALLOW_TESTNET_SEND` (values were not printed/read for this audit). `.state` contains only `evidence/`, `intents.sqlite3`, `payments.sqlite3`.
- Existing historical evidence was read from `evidence/` and explicitly treated as **historical**, not as proof that live infrastructure is running now.

## 2. Verified capabilities (implemented and testable)

### 2.1 Payment Intent and validation
- `payment_intent.create_payment_intent` creates Ed25519-signed intents with canonical fields, replay protection, expiry, integer zatoshis, asset/network validation (`zcash-testnet`, `ZEC` only), and recipient address classification.
- `validate_signed_fields` verifies signature/fields and rejects tampering, unsupported network/asset, expired intents, and non-testnet/transparent recipients.
- Issuer keys are supplied server-side; no issuer key is exposed in frontend/evidence.

### 2.2 Treasury Policy Engine and stores
- `PolicyStore` is SQLite-backed with schema/integrity checks, append-only versioning, policy hash chain, decisions, and budget reservations (`reserved`/`committed`/`released`).
- `PolicyEngine.evaluate` is deterministic and authoritative: `ALLOW` / `REQUIRE_APPROVAL` / `BLOCK`, budget/recipient-history/duplicate-invoice facts derived from the store, not caller-supplied. Optional invoice/fraud contexts can only add restrictions/approvals.
- `assert_decision_usable_for_payment` rejects block decisions, mismatches, superseded/expired policies, and expired/invalid decisions.
- Default v1 policy hash remains `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`.
- Supports `trust_gate` constructor/operation guard integration (`require_constructor_gate`/`runtime_operation_guard`).

### 2.3 Approvals, managed approvals and KMS
- `approvals.py` implements v1 and policy-bound v2 Ed25519 approvals; v2 statements bind `intent_id`, `intent_hash`, `policy_decision_id`, `policy_id`, `policy_version`, `policy_hash`, required/allowed approval configuration, role, approver key and validity window; verification rejects wrong intent/decision/policy/config/role, expired/duplicate/insufficient approvals.
- `managed_approvals.create_managed_approval` signs approval statements through `KeyManagementService` managed key handles; `evaluate_managed_approvals` verifies signatures plus current/at-signing identity/key status and active role assignment, records verification failures in KMS audit.
- `KeyManagementService` + `LocalKeyProvider` provide an encrypted local software KMS (`software_encrypted_local`, `hardware_backed=false`) with persisted keys, identity/roles, rotation/revocation/suspension/expiry, append-only audit chain, trust-gate guard and no private-key export.
- KMS is **not HSM/hardware-backed/external**; production hardware KMS remains out of scope/not implemented.

### 2.4 Payment Orchestrator and reconciliation
- `PaymentOrchestrator` has authoritative lifecycle: new broadcast only from `approved` after policy revalidation and active TrustGate guard (`payment.approve`, `payment.execute`), atomic `claim_broadcast`, wallet submission, canonical txid validation, `broadcast`/`broadcast_unknown`/`failed`/`expired`/`confirmed` transitions, policy reservation commit/release.
- `broadcast_unknown`/`broadcasting` never auto-resends; execution checks wallet history via `_reconcile_record` and raises `reconciliation_required`/`broadcast_in_progress_or_unknown` if unresolved. There is no automatic retry; `retry_after_review` requires a non-empty manual note after reconciliation and remains separately gated.
- `PaymentStore` has state-version integrity journal and rejects invalid/unclaimed transitions.
- `reconcile`, `wait_for_settlement`, history matching, confirmation/txid mismatch validation, and restart recovery are implemented and covered by existing tests.

### 2.5 Zcash backend / testnet isolation
- `ZcashBackend` capability contract (`get_capabilities`, `get_network_info`, `get_balance`, `validate_address`, `send_shielded_payment`, status/history/details/block height/confirmations) is explicit; unsupported capabilities fail with structured codes, no silent downgrade.
- `ZecdBackend` is testnet-only: rejects non-`zcash-testnet` capability network; `get_network_info` refuses `chain != "test"`; `send_shielded_payment` requires send/shielded capabilities, network check `zcash-testnet`, canonical 64-hex txid response, and explicit send opt-in in the underlying `ZecdTestnetWallet` (`CIPHERUS_ALLOW_TESTNET_SEND=1`).
- `ZecdTestnetWallet` restricts RPC URLs to loopback (`127.0.0.1`/`localhost`/`::1`), requires RPC password from env/file, refuses transparent sends, and never handles seed/spending/viewing keys.
- `fee_reporting=false` for zecd; adapter has no fee-estimate RPC. Existing live evidence shows wallet-determined testnet fee (10,000 zats), but no dynamic fee estimator is available.

### 2.6 Trust anchor, TrustGate, runtime, audit integrity
- Signed monotonic checkpoints (`trust_anchor.py`, `trust_checkpoint.py`), local development `LocalAnchorProvider`, deterministic fake provider, HTTP remote provider client, independent verifier, checkpoint scheduler and freshness checks exist.
- `TrustStateManager`/`TrustGate` enforce trust state and freshness; `SecurityRuntime` has explicit `development` (local-only/degraded) and `security_hardened` profiles. Hardened startup requires independent/immutable/retention-verified provider, valid fresh checkpoint chain, normal/recovered state, local-state consistency, and mandatory owned gate on protected constructors/operations; missing/weak dependencies fail closed with no silent downgrade.
- Local/fake anchor providers never claim independent external trust. **No independent external anchor is deployed**; M011 external anchor/alerting/persistent supervisor/real external rollback drill remain `BLOCKED` (`external_anchor_deployed=false`, `external_alerting_deployed=false`, `persistent_supervisor_installed=false`, `external_rollback_drill_passed=false`).
- Local audit/record integrity: PaymentStore/PolicyStore/KMS/invoice/fraud/trust stores expose `verify_integrity`; KMS audit and copilot audit use hash chains; task-level tests cover tampering/rollback detection with trusted checkpoints. Local integrity verification is distinct from independently verified external trust.

### 2.7 Operational visibility, auth/RBAC and Copilot (M014)
- `OperationalVisibilityService` exposes read-only wallet/trust/infrastructure/health/capabilities/operations views and derived lifecycle; no second financial state machine; missing components explicit unavailable; local/fake provider never external trust.
- `LocalDevAuthService` provides opt-in local-development operator sessions/PBKDF2 passwords/hashed opaque tokens/TTL/revocation/lockout/server-side RBAC; production OIDC/SAML/mTLS identity provider is **not configured** (local-dev adapter only).
- Copilot is advisory only: deterministic mock provider by default; operational context is `CONFIDENTIAL`, cloud excluded by default, `SECRET` never sent; prompt-injection/authority escalation rejected; provider outage leaves deterministic/verified facts intact; real/local LLM inference remains **BLOCKED** (M012.1).
- Loopback HTTP API/static UI exists; `/v1/ui/*` is GET-only. Controlled HTTP financial write workflow (create/approve/sign/execute/broadcast/reconcile/policy edit) remains **NOT IMPLEMENTED / UNAVAILABLE**. Frontend is read-only and must not be bypassed.

## 3. Existing live testnet evidence (historical, not current availability)

- `evidence/testnet-two-wallet-payment.json` (M003): two-wallet testnet payment with policy decisions and signatures; `network=zcash-testnet`, `ok=true`, amount 20,000 zats, fee 10,000 zats, txid `259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef`, confirmed block 4,745,361; explicit ephemeral approval keys, redacted evidence, no secrets.
- `evidence/testnet-m008-backend-validation.json` (M008): `ZecdBackend` + policy/approval orchestration live testnet shielded payment, 10,000 zats + 10,000 fee, txid `4980b679f83a5b99b9bca6c5fb1166e8203569b8fe8b70a450ac96315aa4fe86`, block 4,745,943, confirmed; no secrets in evidence.
- `evidence/testnet-shielded-payment.json` (early spike): txid `1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8`, confirmed block 4,745,213, independent explorer check.
- `evidence/live-testnet-resilience-m010.json` (M010): 10/10 scenarios passed (6 live-testnet-wallet plus 4 simulated); 4 live testnet payments in final run; ambiguous auto-rebroadcast count 0; explicit disclosure of earlier debugging transactions; `mainnet_used=false`, `secrets_included=false`, external anchor not deployed.
- These prove past adapter/orchestrator behavior against real testnet wallets, **not** that a live wallet is connected or that M015 live execution is currently authorized/possible.

## 4. Actual integration boundaries

- Deterministic financial services (`PaymentStore`, `PolicyStore`/`PolicyEngine`, `KeyManagementService`, `PaymentOrchestrator`) are real local Python/SQLite/Ed25519 services and are directly integrable in-process.
- `SecurityRuntime`/`TrustGate` are real local components; hardened profile requires an independently administered immutable provider, which is not available locally. A development-profile runtime/local provider can exercise real TrustGate/freshness/scheduler code locally but must be labeled local-only/degraded, never external trust.
- `ZcashBackend` is the boundary to real network/wallet; `ZecdBackend` is the only live adapter. In M015 tests/evidence, a `ZcashBackend` test double may exercise orchestration/reconciliation only and must be labeled `SIMULATION`/`MOCK`, never live.
- Copilot/API/frontend are real local services but use deterministic/mock provider; wallet visibility requires injected/configured backend, otherwise explicit unavailable.
- No HTTP financial workflow exists; M015 must not add fake execution/approval UI/endpoints. End-to-end lifecycle validation is through the existing Python backend service boundary in a dedicated integration suite, plus read-only HTTP/frontend validation.

## 5. Missing dependencies / blockers for live M015 end-to-end validation

1. **No explicit authorization for a new live testnet payment** (M015 instruction: require explicit operator approval; none granted in this session). Any live send is therefore `BLOCKED` by policy.
2. **No running wallet/RPC**: no loopback zecd RPC listeners on 18232/18233/8232/8233/18234; `zecd` not on PATH/running. No live wallet connectivity, sync state, balance, or broadcast can be verified now.
3. **No fee estimator**: `ZecdBackend` reports `fee_reporting=false`; no safe configured fee policy is present in M015 config (existing live evidence fee was wallet-determined). Live execution requires an authorized fee policy or estimator.
4. **No production identity provider/MFA**: only M014 local-development auth adapter; no authenticated operator session in the live environment for an authorized live operation.
5. **No independently administered external anchor**: M011 deployments remain BLOCKED; hardened profile cannot positively start without an external provider; local/fake checkpoints are not independent external trust.
6. **No controlled HTTP financial workflow**: wallet/issuer/KMS/TrustGate/orchestrator are not wired to HTTP API; frontend is read-only. M015 must report this limitation, not bypass it.
7. **No real/local LLM runtime**: Copilot validation can only claim deterministic mock/parser behavior; real AI validation is BLOCKED.
8. **No hardware-backed KMS/HSM**: local encrypted software KMS only (`hardware_backed=false`).
9. **No paid/external infrastructure or credentials** authorized/available; no mainnet allowed.

## 6. Security concerns to verify in M015

- Mainnet isolation must be positive and fail closed: config network, backend capabilities network, network info (`chain=test`) and wallet compatibility must all be `zcash-testnet`; unknown/None/mismatch/mainnet variants reject with no testnet/mainnet fallback.
- Preflight must never treat `UNKNOWN` as `READY`, must never leak RPC URLs/passwords/seed/private keys, and must report missing components explicitly (`NOT_CONFIGURED`/`BLOCKED`/`UNKNOWN`).
- Existing deterministic policy/approval/KMS/TrustGate/ambiguous-broadcast invariants must remain untouched; M015 should add validation/tests/evidence, not rewrite financial subsystems or add alternate paths.
- Any lifecycle evidence must exclude private/seed/spending/viewing keys, RPC credentials, KMS passphrases, and raw approval private material; approval public keys/identities/signature verification outcomes are sufficient.
- Local audit/checkpoint integrity must be described as local integrity; no claim of external immutability or independent external verification while external anchor is not deployed.
- Copilot adversarial prompts must be tested for refusal/no execution/no secrets/no fabricated states; mock-only limitation must be explicit.
- Frontend must display authoritative backend states (including explicit unavailable/simulated labels), no fabricated confirmations, no unauthorized actions, no browser signing/RPC/SQL, token only in sessionStorage, CSP/safe DOM preserved.

## 7. Conclusion: can the complete lifecycle be exercised safely?

- **Live end-to-end testnet lifecycle: NO / BLOCKED.** Preflight cannot positively verify wallet/RPC connectivity, sync, balance, fee policy, authorized operator, or explicit live authorization; no safe live run may start.
- **Deterministic full lifecycle through existing integrated services: YES.** M015 can safely exercise intent creation/signature validation, invoice/policy evaluation and binding, managed KMS approvals/signature verification, TrustGate authorization, idempotent execution through `PaymentOrchestrator`, reconciliation/confirmation via an explicitly labeled `ZcashBackend` test double, audit/checkpoint verification, failure matrix and concurrency, Copilot mock validation, and real loopback API/auth/frontend validation using temporary synthetic state. This must be labeled `SIMULATION`/`MOCK`/`INTEGRATION`, never `LIVE_TESTNET`.
- M015 therefore cannot honestly reach `COMPLETE` under the acceptance criteria requiring genuine live testnet broadcast/reconciliation/confirmation; expected final status is `PARTIALLY_COMPLETE` (or `BLOCKED` for the live component) with all deterministic/integration evidence complete and live testnet explicitly `BLOCKED`.

## 8. M015 implementation plan derived from audit

1. Add a small read-only preflight/network-isolation module (`cipherus/operational_validation.py`) classifying `READY/DEGRADED/BLOCKED/NOT_CONFIGURED/UNKNOWN` per check, requiring positive `zcash-testnet` for config/backend/wallet, rejecting mismatches/mainnet/unknown, and never exposing secrets. No financial subsystem rewrite.
2. Add dedicated `tests/integration/m015/` suite with execution-type markers covering preflight/network isolation, complete lifecycle via existing services, policy/approval/KMS/TrustGate/backend/reconciliation/audit integrity, failure matrix `broadcast_unknown`/restart/concurrency, Copilot mock adversarial validation, read-only API/frontend validation and performance measurement. Every test classified `INTEGRATION`/`SIMULATION`/`MOCK` (no `LIVE_TESTNET` test is executed).
3. Add reproducible evidence generator (`scripts/m015_generate_evidence.py`) producing machine-readable test manifest, environment readiness report (actual environment BLOCKED), lifecycle evidence, failure-path evidence, audit/trust verification evidence, performance report, frontend screenshots, and summary. All evidence uses temp synthetic state and injected doubles where needed; no secrets.
4. Run M015 focused tests, frontend/API tests, full M001–M015 regression, compileall, demos, secret scans, integrity/cleanup checks; preserve M001–M014 reports/evidence and append only M015 section to `evidence/test-results.txt`.
5. Write `M015_ARCHITECTURE.md`, `M015_TEST_PLAN.md`, `M015_TEST_REPORT.md`, `M015_SECURITY_REVIEW.md`, `M015_FINAL_REPORT.md`, additive README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH updates; report truthful `PARTIALLY_COMPLETE` status with live testnet BLOCKED and no unapproved transaction.
