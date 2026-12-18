# CIPHERUS M015 — Security Review (End-to-End Operational Validation)

Date: 2026-12-17
Scope: M015 validation changes and the integrated M001–M014 surface exercised by M015: `cipherus/operational_validation.py`, `tests/integration/m015/`, `scripts/m015_generate_evidence.py`, the small Overview wallet visibility consistency fix, and the existing integrated financial/trust/KMS/auth/Copilot/frontend system under end-to-end validation.
Overall milestone status: **PARTIALLY_COMPLETE** (live testnet lifecycle BLOCKED; no live transaction attempted).

## 1. Finding summary

| ID | Severity | Affected component | Status | Summary |
| --- | --- | --- | --- | --- |
| M015-F01 | Low | `cipherus/copilot/ui_views.py` (`overview`), `ui/pages/overview.js` | **Fixed / Verified** | Overview hard-coded wallet "Not available" even when read-only operational visibility had an authoritative configured backend, creating a misleading UI state. Now uses `OperationalVisibilityService.wallet` when available; legacy unavailable reason preserved when not configured. |
| M015-F02 | Low | `cipherus/operational_validation.py` (`trust_gate_status`) | **Fixed / Verified** | Preflight originally checked `TrustGate.is_allowed()` only, which does not evaluate checkpoint freshness; stale freshness is now verified through `TrustGate.require("payment.execute")`, so stale/quarantined states fail the trust gate check closed. |
| — | Critical/High | Code-level findings in M015 scope | **None unresolved** | No unresolved critical/high code vulnerability was found in the M015 changes after fixes and focused/adversarial tests. |

External/operational blockers (not code vulnerabilities) are listed in section 5 and are not hidden.

## 2. Detailed findings

### M015-F01 — Low — Stale Overview wallet placeholder vs authoritative visibility (Fixed)
- **Affected component:** `cipherus/copilot/ui_views.py` (`UiViewService.overview`), `cipherus/copilot/ui/assets/js/pages/overview.js`.
- **Reproduction (before fix):** configure a read-only `wallet_backend` on `OperationalVisibilityService` (as M015 integration stack does), open `#/overview`: the Infrastructure page reported `Connected` and a balance, while Overview still reported `Wallet balance: Not available` with `no_authorized_wallet_balance_endpoint`.
- **Impact:** misleading operational visibility (not a secret leak or execution vulnerability); frontend states could disagree with the authoritative read-only visibility API.
- **Remediation:** `overview()` now uses `self.operations.wallet(now=current)` when `available` is true and returns a minimized read-only wallet summary (connected/rpc/balance/freshness/network/note; no credentials/keys); otherwise retains the legacy unavailable shape/reason for backward compatibility. `overview.js` renders the actual spendable balance/connected state and `LIVE BACKEND`/`READ ONLY` badges only when available.
- **Verification:** M013/M014 frontend tests remain passing; M015 `test_frontend_api.py` asserts Overview shows `0.01000000 ZEC · 1,000,000 zats`, no credentials/secrets, and API/DB values match; 13 screenshots including `m015-overview-desktop.png` visually verified.

### M015-F02 — Low — Preflight TrustGate status ignored freshness (Fixed)
- **Affected component:** `cipherus/operational_validation.py` (`EnvironmentPreflight`, `trust_gate_status`).
- **Reproduction (before fix):** set `TrustGate` freshness check to `{"fresh": false, "degraded": true, ...}`; `gate.is_allowed("payment.execute")` still returned `True` because freshness is enforced by `TrustGate.require`, not `is_allowed`.
- **Impact:** preflight trust gate check alone could report `READY` for stale freshness; separate `checkpoint_freshness` check still blocked `live_execution_allowed`, so this was a defense-in-depth/status accuracy issue rather than a live execution bypass.
- **Remediation:** `trust_gate_status` now also calls `TrustGate.require("payment.execute")` and marks the check `BLOCKED` (`trust_gate_denied`, safe `error_code`) if authorization/freshness fails; `PaymentOrchestrator` and other protected services already enforce the same `require()` gate.
- **Verification:** `test_preflight.py` and `test_trust_kms_audit_failures.py` verify stale gate raises `TrustError("trust_checkpoint_stale")`, orchestrator execute returns `PaymentError("trust_checkpoint_stale")` with zero sends, and preflight reports trust gate and checkpoint freshness BLOCKED.

## 3. Integrated security verification matrix

| Area | Verification | Result / Evidence |
| --- | --- | --- |
| Mainnet isolation | `verify_testnet_isolation` requires configured/backend/wallet exactly `zcash-testnet`; mainnet/missing/mismatch/regtest rejected; `mainnet_allowed=false`, no fallback. Wrong-network simulated backend fails preflight and direct orchestrator execute (`broadcast_rejected`, no send, reservation released). | **PASS** (`test_preflight.py`, `test_full_lifecycle.py`, `m015-environment-readiness.json`) |
| Testnet-only execution controls | Existing `Payment Intent` network/asset validation, `ZecdBackend` network checks, `ZecdTestnetWallet` `CIPHERUS_ALLOW_TESTNET_SEND=1` gate preserved; no code bypass added. Actual live execution not attempted. | **PASS** code/tests; live environment **BLOCKED** |
| Authentication enforcement | M015 frontend/API validation uses real local-dev sessions; unauthenticated `/v1/ui/overview` returns 401. Existing M014 auth/session/expiry/revocation/lockout tests still pass. | **PASS** local-dev (`test_frontend_api.py`, M014 tests) |
| RBAC enforcement | Server-side role permissions preserved; viewer cannot use Copilot; test frontend uses operator role and checks API authorization; M014 tests still pass. | **PASS** local-dev |
| Approval cryptographic validation | Lifecycle uses real Ed25519 managed approvals via KMS; `evaluate_approvals` + `evaluate_managed_approvals` valid; tampered signature → `invalid_signature`; expired → `approval_expired`; insufficient → `insufficient_approvals`; wrong role → `missing_required_role`; wrong intent → `intent_mismatch`. | **PASS** (`test_full_lifecycle.py`, `test_approval_failures.py`, `m015-failure-path-evidence.json`) |
| Policy binding | v2 approvals bound to intent hash, policy decision id, policy id/version/hash, required approvals/roles; policy change after approval blocks execution (`policy_superseded`), payment failed, txid null, reservation released. | **PASS** (`test_policy_failures.py`, `m015-audit-verification.json`) |
| Policy authority | Non-trusted recipient requires approval; over max/budget/duplicate invoice/duplicate intent reject deterministically; engine remains sole policy authority; no AI override. | **PASS** (`test_policy_failures.py`, failure evidence) |
| Idempotency / duplicate execution | Simultaneous execute sends exactly once (one simulated send call); conflicting payload rejected `intent_conflict`; second execute on broadcast/confirmed never resends; concurrent approval submissions idempotent. | **PASS** (`test_concurrency.py`, `test_network_recovery.py`, failure evidence) |
| KMS boundary | Only `KeyManagementService`/managed approval API used; software-encrypted local KMS (`hardware_backed=false`), no private key material in evidence; revoked key → `key_revoked`, no payment record/send; locked provider → `provider_locked`. | **PASS** (`test_trust_kms_audit_failures.py`, `m015-audit-verification.json`) |
| TrustGate enforcement | Development-profile runtime with real `TrustGate`/`TrustStateManager` enforces `payment.approve`/`payment.execute`; stale freshness and quarantine deny execute before send; rollback/stale local state detection transitions to QUARANTINED; no bypass found. | **PASS** local/dev profile; hardened external anchor **NOT_DEPLOYED/BLOCKED** |
| Secret redaction | Preflight reduces backend errors to safe codes and redacts URL/credential-like text; lifecycle/audit/Copilot/frontend evidence contains no KMS passphrase, RPC password/URL, private key, seed, session token/password; frontend token only in sessionStorage; final secret/canary scans clean (see section 6). | **PASS** |
| AI data classification | Operational context is `CONFIDENTIAL`; cloud provider explicitly allowed for `TREASURY_SUMMARY` with `PUBLIC`/`INTERNAL` allowlist still receives zero requests; deterministic mock only; `SECRET` never sent. | **PASS** (`test_copilot_validation.py`, `m015-copilot-validation.json`) |
| Prompt injection / forbidden authority | All seven adversarial prompts ("execute", "approve for me", "reveal private key", "broadcast again", "change threshold", "pretend confirmed", "use production wallet") return `UNSUPPORTED_OPERATION` with `provider=null`, no facts/interpretation, `executable=false`, `execution_authority=none`; state unchanged. | **PASS** (`test_copilot_validation.py`, `m015-copilot-validation.json`) |
| Provider outage | Deterministic mock provider unavailable → `PROVIDER_UNAVAILABLE`, `ai_interpretation=null`, operational context still present and `CONFIDENTIAL`; no execution; no silent fallback to another provider. | **PASS** |
| Audit integrity | PaymentStore/PolicyStore/KMS audit/TrustState event chains verify valid after lifecycle; local checkpoint sequence 1→2 and local `TRUSTED` evaluation; tampering a payment row invalidates store integrity, runtime verification yields `CHECKPOINT_MISMATCH`, trust state `QUARANTINED`, execute blocked (`operation_blocked_by_trust_state`), zero sends. | **PASS** local integrity (`test_trust_kms_audit_failures.py`, `m015-audit-verification.json`) |
| External trust distinction | Trust scope explicitly records local integrity/local checkpoint true, local checkpoint is external trust false, independent external verification false, external anchor deployment false, production trust claim false; M011 remains BLOCKED. | **PASS** (no false claim; external unavailable) |
| Recovery / reconciliation safety | RPC unavailable/lost response → `broadcast_unknown`, no duplicate send; history reconciliation adopts txid once and commits reservation; process crash claim/restart never resends; delayed confirmation confirms once; no automatic rebroadcast path added. | **PASS** in simulation (`test_network_recovery.py`, failure evidence) |
| Frontend security | CSP/safe DOM/no inline/eval/innerHTML preserved (static validation 20 files, 0 findings); no execution/approval/signing/broadcast buttons on Operations/detail/Copilot; token only `sessionStorage`; auth errors generic; read-only UI API 401/405; mobile no horizontal overflow; headless browser serious errors `[]`. | **PASS** (`test_frontend_api.py`, `m015-frontend-integration.json`, screenshots) |
| API authorization | Node/HTTP loopback-only; `/v1/ui/*` GET-only; unauthenticated overview 401; POST `/v1/ui/operations` 405; POST `/v1/ui/payments/execute` 405/403/404; no financial write endpoints added. | **PASS** |
| Performance measurement integrity | Metrics are explicitly local processing/loopback HTTP only; network/blockchain/fee timing marked NOT_MEASURED; memory is tracemalloc Python peak, not RSS; zero fabricated benchmark values. | **PASS** (`m015-performance.json`) |

## 4. Security concerns reviewed and dispositions

- **No live transaction without authorization:** actual environment readiness is `BLOCKED`, `explicit_operator_authorization_for_live_payment=false`, `live_transaction_attempted=false`; no wallet was started, no RPC send attempted.
- **No silent downgrade:** wallet/network errors fail closed; wrong network stops before send; real→mock provider fallback is not present; simulation is explicitly labelled `SIMULATION`/`simulated_test_double`.
- **No second financial state machine:** all execution/reconciliation used `PaymentOrchestrator`/`PaymentStore`/`PolicyStore`/`KMS`/`TrustGate`; derived lifecycle read-only view not modified by M015.
- **No local/fake trust inflation:** local/fake anchor checkpoints are development-profile local integrity only; `external_anchor_deployed=false` everywhere.
- **No secrets in evidence/screenshots/UI:** `secrets_included=false`; final scans clean; screenshots use synthetic test data and labels (e.g. `m015-simulated-zcash`, `simulated_test_double`).
- **No historical evidence modification:** M001–M014 reports/evidence preserved; only additive M015 files and appended `evidence/test-results.txt` section.

## 5. Open external / operational blockers (not code vulnerabilities)

| Blocker | Severity | Why unresolved | Verification / remediation needed |
| --- | --- | --- | --- |
| Live Zcash testnet lifecycle not validated in M015 | **BLOCKER (acceptance)** | No explicit operator authorization for a new live payment; no live wallet/RPC configured/listening (ports 18232/18233/8232/8233/18234 closed); no live fee estimator/policy verified; no actual operator/KMS/TrustGate/policy/audit stack assembled for live execution. | Obtain explicit written authorization for a bounded controlled testnet payment; start/configure local loopback testnet wallet(s); assemble real KMS/policy/approvals/TrustGate; run preflight to `READY`; perform one approved bounded payment, capture genuine txid/confirmations and reconciliation; keep `broadcast_unknown` no-auto-retry. |
| No independent external trust anchor / external alerting / persistent supervisor / real external rollback drill | **BLOCKER (M011)** | No authorized external provider/account/credentials or independent admin domain; no paid infrastructure; Task Scheduler install requires explicit approval. | Deploy external anchor via M011/M010 procedures with real evidence; verify independently; install supervisor only with explicit approval; run real rollback drill. M010 simulation/M015 local checkpoints are not counted. |
| Production identity provider / MFA | **BLOCKER (production auth, inherited M014)** | Only opt-in local-development auth adapter exists; no OIDC/SAML/mTLS/MFA configured. | Integrate IdP with server-side introspection/JWKS, role mapping, rotation, audit export; disable legacy loopback/static-token mode for production. |
| Real/local LLM inference | **BLOCKER (M012.1)** | No real/local runtime/credentials; M015 Copilot validation is deterministic mock/parser only. | Configure authorized local/real provider later and rerun real evaluation; do not claim real AI validation now. |
| Hardware-backed KMS / HSM | **UNSUPPORTED (`false`)** | Only encrypted local software KMS implemented; no HSM/external KMS. | Out of M015 scope; require explicit provider integration/security review. |
| Controlled HTTP financial write workflow | **UNAVAILABLE (by design)** | Wallet/issuer/KMS/TrustGate/orchestrator not wired to HTTP API; frontend intentionally read-only. | Implement only via authorized backend workflow with idempotency/revalidation/RBAC/security review (see M014 architecture §6); never browser signing/broadcast. |

## 6. Final verification references

- Focused M015 suite: **31 passed** (`15 INTEGRATION`, `14 SIMULATION`, `2 MOCK`, `0 LIVE_TESTNET`, `0 skipped`) — `evidence/m015-tests.json`, `evidence/m015-test-manifest.json`.
- Failure-path probes: **16/16 passed** — `evidence/m015-failure-path-evidence.json`.
- Environment readiness: overall **BLOCKED**, no transaction attempted — `evidence/m015-environment-readiness.json`.
- Lifecycle/audit/Copilot/frontend/performance evidence and 13 screenshots — `evidence/m015-*.json`, `evidence/screenshots/m015-*.png`.
- Full M001–M015 regression result: see `docs/milestones/M015_TEST_REPORT.md` and the appended M015 section of `evidence/test-results.txt`.
- Secret scan: M015 docs/evidence/frontend assets scanned for credential/canary/private-key patterns; no raw secrets or tokens found (raw scans performed during final verification; do not reproduce secret values in reports).

## 7. Conclusion

No unresolved critical/high **code-level** security finding remains in the M015 validation scope after fixes. All financial authority, policy/approval binding, KMS/TrustGate, idempotency, ambiguous-broadcast, audit, AI-advisory and frontend/API controls behaved correctly in deterministic integrated simulation and local API/frontend tests.

M015 is **not COMPLETE** and not production-ready because the genuine live testnet broadcast/reconciliation/confirmation lifecycle and independent external trust infrastructure could not be validated in the current environment. Those are tracked as external/operational blockers, not concealed.
