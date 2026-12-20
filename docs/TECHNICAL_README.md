> Detailed technical reference and milestone history. For a short overview and quick start, see the [main README](../README.md). Paths in the text are relative to the repository root.

# CIPHERUS — Zcash Testnet Technical Feasibility Spike

A minimal, reproducible foundation for CIPHERUS: **signed payment intents** plus a **real shielded Zcash testnet payment** made through an actively maintained wallet server.

> **Testnet only.** No mainnet key, address, or funds are used. Nothing here is production-ready custody software.

## Start here — for judges (install, run, test)

**Current interface:** light UI redesign merged from PR #1 (2026-12-20, `df6043e`). Full judge walkthrough, transaction-testing levels and troubleshooting: **[JUDGE_GUIDE.md](../JUDGE_GUIDE.md)**.

Prerequisites: Git, **Python 3.10+**, a browser; Chrome/Edge only for optional headless tests. No Node.js, Zcash node, wallet, RPC, API key or internet at runtime.

```powershell
# Windows PowerShell — from any folder
git clone https://github.com/dd1mx/cipherus.git
cd cipherus
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe scripts\demo_seed.py --serve      # then open http://127.0.0.1:8787/
```

```bash
# macOS / Linux
git clone https://github.com/dd1mx/cipherus.git
cd cipherus
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/demo_seed.py --serve               # then open http://127.0.0.1:8787/
```

- If you received the project as a ZIP rather than repository access, unpack it, open a terminal in that folder and skip the `git clone` line.
- Demo port busy? Add `--port 8790` and open `http://127.0.0.1:8790/`. Stop with `Ctrl+C`; re-running rebuilds `.state/demo/`.
- The demo builds SQLite data through the real services (signed intents, policy engine, approvals, orchestrator, invoice pipeline) with a local non-broadcasting wallet stand-in. Two payments replay the **real testnet transactions** from `evidence/` (explorer links in the UI); everything else is synthetic and marked **Demo data**.
- **Tests:** full `python -m pytest` (Windows: `.\.venv\Scripts\python.exe -m pytest`) → **1201 passed, 12 skipped** in 474.32 s (~8 min; 2 environment-dependent + 10 explicit legacy skip entries covering 21 historical dark-UI browser tests; see `JUDGE_GUIDE.md`). Transaction-core subset → **398 passed in ~48 s**. Current browser suite `tests/frontend/test_light_ui_frontend.py` → **6 passed in ~14 s** (Chrome/Edge). Backend only: `python -m pytest --ignore=tests/frontend`.
- **Transaction testing:** offline deterministic tests (intent signing/replay, policy, approvals, orchestrator/reconciliation, security faults), CLI demos (`python -m cipherus demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, ...), the read-only demo UI against real testnet TxIDs, and independent explorer verification of `evidence/testnet-*.json`. Live re-sending requires `zecd` + explicit `--send` and `CIPHERUS_ALLOW_TESTNET_SEND=1`; it is not needed for judging. Details: **[JUDGE_GUIDE.md](../JUDGE_GUIDE.md)** section 5.

## Result at a glance (2026-12-15; historical milestone index)

| Area | Status | Evidence |
|---|---|---|
| Signed Payment Intent (create / sign / verify / tamper / expiry / replay) | **Verified working** | 1131 automated tests pass (+2 skipped: POSIX-only file-permission test and credential-gated live-testnet read-only test) |
| Treasury Policy Engine (limits, tiers, trusted/new recipients, budgets, invoice/intent protection, versioning) | **Verified working** | 90 policy tests + 17 integration tests + live A→B run under policy |
| Policy-bound approvals (v2) + reconciliation state machine | **Verified working** | Real A→B run: `REQUIRE_APPROVAL` → 2 approvals → `approved → broadcast → confirmed` |
| Invoice Intelligence Layer (Milestone 004: PDF/text/JSON/PNG/JPEG ingestion, provenance parsing, deterministic verification, multi-level duplicate detection, 0–100 risk score, Payment Intent matching, policy integration, SQLite persistence, CLI) | **Verified working (offline, deterministic)** | 168 tests + `python -m cipherus invoice-demo`; no OCR, no AI, no network, no broadcast |
| AI Fraud Intelligence Layer (Milestone 005: versioned 35-feature schema, synthetic dataset with entity-group splits, pure-Python gradient-boosted trees vs logistic regression, explainable predictions, fail-safe INDETERMINATE, deterministic risk fusion, policy integration, SQLite store, CLI) | **Verified working on synthetic data (offline, local inference)** | 115 new tests (732 total) + `python -m cipherus fraud-demo`; gradient boosted trees selected on validation; test F1 0.986 on untouched synthetic test split; **synthetic metrics do not prove real-world fraud detection** |
| Key Management System (Milestone 006: encrypted local software key provider, persistent Ed25519 identities/roles, managed-key v1/v2 approvals, rotation, revocation/suspension/expiry, append-only hash-chained audit, CLI) | **Verified working (local software KMS — NOT an HSM)** | 82 new tests (813 passed at M006) + `python -m cipherus keys-demo`; provider security level `software_encrypted_local`, `hardware_backed=false` |
| Security Audit & Fault Injection (Milestone 007: threat model, security invariants, 137 deterministic security/fault-injection tests, `security-demo` 11 scenarios, local benchmarks, 6 findings fixed) | **Verified working (internal audit; NOT a third-party pentest and NOT HSM/hardware security)** | 137 new tests (950 passed, 1 POSIX-only skipped on Windows) + `python -m cipherus security-demo` (11/11 PASS) + `python -m cipherus security-bench`; docs `docs/THREAT_MODEL.md`, `docs/SECURITY_INVARIANTS.md`, `docs/SECURITY_AUDIT_M007.md`; evidence `evidence/security-demo-m007.json`, `evidence/security-benchmark-m007.json` |
| Zcash Infrastructure & External Trust Layer (Milestone 008: capability-based backend contract, zecd adapter hardening, signed monotonic trust checkpoints, record integrity journal, rollback detection, trust recovery, CLI/demo/bench) | **Implemented & locally verified; independent external trust anchor NOT DEPLOYED; no production/HSM claim** | 68 new infrastructure tests (1017 passed, 2 skipped) + `python -m cipherus infrastructure-demo` (14/14 PASS) + real testnet shielded payment evidence `evidence/testnet-m008-backend-validation.json`; docs `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md`, `docs/TRUST_ANCHOR_ARCHITECTURE.md`, `docs/FINANCIAL_RECORD_INTEGRITY.md`, `docs/RECOVERY_PROCEDURES.md`, `docs/SECURITY_AUDIT_M008.md` |
| External Trust Infrastructure & Operational Hardening (Milestone 009: explicit development/security_hardened profiles, mandatory TrustGate + process-wide bypass prevention, authenticated role-bound quorum recovery with replay protection, checkpoint scheduler/freshness/monitoring, remote HTTP & fake anchor providers, KMS registry/invoice-link/trust-config integrity journal, hardened CLI) | **Implemented & locally tested; independent external anchor NOT DEPLOYED/verified; live testnet fault injection NOT RUN; no production/HSM claim** | 42 new tests (1059 passed, 2 skipped at M009) + `infrastructure-demo` 14/14 + docs `docs/SECURITY_AUDIT_M009.md`, `docs/OPERATIONS_RUNBOOK_M009.md`; benchmarks `evidence/infrastructure-benchmark-m009.json` |
| Independent Trust Deployment & Live Resilience (Milestone 010: hardened deployment validation/report, independent read-only checkpoint verifier for remote/offline, external anchor deployment automation + honest NOT DEPLOYED status, alert abstraction/local incident+delivery store/webhook loopback-tested, Windows/portable scheduler process supervisor, backup/restore validation, simulated 10-step rollback exercise, controlled live testnet wallet resilience, hardware KMS feasibility research) | **PARTIALLY COMPLETE - implemented and locally/loopback/testnet-wallet tested; independent external anchor NOT DEPLOYED (`external_anchor_deployed=false`); external alerting NOT DEPLOYED (`external_alerting_deployed=false`); no hardware-backed KMS/HSM** | 26 new tests (1085 passed, 2 skipped at M010) + evidence `external-anchor-m010.json`, `independent-verification-m010.json`, `alerting-m010.json`, `rollback-exercise-m010.json`, `live-testnet-resilience-m010.json`, `infrastructure-benchmark-m010.json`; docs `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md`, `docs/INDEPENDENT_VERIFICATION_M010.md`, `docs/OPERATIONS_RUNBOOK_M010.md`, `docs/RESTORE_AND_ROLLBACK_M010.md`, `docs/HARDWARE_KEY_MANAGEMENT_RESEARCH_M010.md` |
| External Trust Deployment & Infrastructure Integration (Milestone 011: evidence-based deployment readiness statuses, hardened webhook alert transport + fault tests, Windows Task Scheduler wrapper/install/uninstall/status scripts with dry-run evidence, real external-anchor rollback drill automation with loopback refusal, blocked-task evidence) | **PARTIALLY_COMPLETE - external deployment items BLOCKED (no credentials/authorization/approval); readiness statuses all false; no production claim** | 14 new tests (1099 passed, 2 skipped at M011) + docs/milestones/M011_REPORT.md + evidence `deployment-readiness-m011.json`, `external-anchor-m011.json`, `alerting-m011.json`, `supervisor-installation-m011.json`, `external-rollback-drill-m011.json`, `infrastructure-benchmark-m011.json` |
| Copilot Foundation (Milestone 012: provider-independent Copilot Core, deterministic mock + OpenAI-compatible HTTP adapter, versioned model/prompt registry, deterministic routing with cloud minimization, natural-language non-executable Payment Intent drafts grounded in exact arithmetic + existing validator, read-only Financial Context Engine, grounded explanations, 8-tool allowlist/security boundary, append-only Copilot audit with retention/redaction, loopback HTTP API + CLI, 32 deterministic tests, evaluation + benchmarks) | **PARTIALLY_COMPLETE - Copilot foundation implemented/tested; real model-provider inference BLOCKED (no credentials/local runtime configured); no production/real-AI-efficacy claim** | 32 new tests (1131 passed, 2 skipped) + docs/milestones/M012_REPORT.md + docs/examples/copilot-m012.example.json + evidence `copilot-provider-status-m012.json`, `copilot-evaluation-m012.json`, `copilot-benchmark-m012.json` |
| Real Inference Integration & Evaluation (Milestone 012.1: four provider classes + all-provider health, SECRET classification never sent, bounded request/response adapter, local runtime probe, Russian/English 120-case synthetic evaluation, provider comparison with unavailable-as-null and explicit-pricing-only cost, extended audit metadata, security suite, CLI evaluate/compare/provider-health) | **PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE - real/local inference not configured or tested; deterministic mock + loopback stub only** | 12 new Copilot tests (44 in tests/copilot; full suite recorded in M012_1_REPORT.md) + docs/milestones/M012_1_INITIAL_AUDIT.md, M012_1_REPORT.md, docs/examples/copilot-m012-1.example.json + evidence `copilot-provider-status-m012-1.json`, `copilot-evaluation-m012-1.json`, `copilot-benchmark-m012-1.json`, `copilot-security-tests-m012-1.json` |
| Frontend Redesign & UX Integration (Milestone 016: dark institutional fintech design system, grouped sidebar/topbar breadcrumbs, shared metric-card/progress/status components, redesigned Overview/Payments/Treasury/Approvals/Copilot/Invoices/Risk/Audit/Infrastructure/Trust/Settings pages, suggested Copilot prompts + pending/loading state, quick actions, 22 screenshots) | **COMPLETE for frontend redesign scope** - existing zero-dependency static ES-module architecture preserved; backend API/auth/RBAC/CSP/security invariants unchanged; read-only product boundaries/limitations remain as documented in `docs/m016/KNOWN_LIMITATIONS.md` | 6 new headless-Chrome M016 tests + frontend suite 26 passed; build validation 20 files/293954 bytes/findings []; docs `docs/m016/UI_AUDIT.md`, `DESIGN_SYSTEM.md`, `IMPLEMENTATION_REPORT.md`, `KNOWN_LIMITATIONS.md`; evidence `m016-frontend-evidence.json`, 22 screenshots `evidence/screenshots/m016-*.png` |
| Institutional Crypto Finance UI (Milestone 018: Binance/Stripe/Ramp/MetaMask-informed redesign, portfolio-oriented Overview with balance hero panel + compact attention center, new read-only Wallet pages Portfolio/Assets/Activity, Payments Overview/Progress/Technical timeline, Treasury policy bands + recipient restrictions/approval requirements, Approvals policy binding, Risk detection/AI/action structure, Audit activity timeline, product-like Copilot workspace, 35 screenshots) | **COMPLETE for UI redesign scope** - zero-dependency static ES-module architecture, API contracts, auth/RBAC/sessions, CSP/safe-DOM and read-only boundaries preserved; wallet/RPC/real AI/external trust limitations documented in `docs/m018/KNOWN_LIMITATIONS.md` | 5 new headless-Chrome M018 tests + frontend suite 36 passed; build validation 33 files/680100 bytes/findings []; docs `docs/m018/DESIGN_RESEARCH.md`, `UX_ARCHITECTURE.md`, `DESIGN_SYSTEM.md`, `IMPLEMENTATION_REPORT.md`, `KNOWN_LIMITATIONS.md`; evidence `m018-frontend-evidence.json` + 35 screenshots `evidence/screenshots/m018-*.png` |
| User-Centered UI/UX Redesign (Milestone 017: plain-language task-focused UI, Overview answers four questions with Attention required / Recent payments / Treasury status / System status / Copilot entry, human-readable statuses, progressive disclosure of hashes/IDs/raw audit/feature evidence, task-based IA Home/Finance/Security/Intelligence/System, locally bundled Inter + IBM Plex Mono, conversational Copilot with 5 natural suggestions and 4-section structured answers, 28 screenshots) | **COMPLETE for UX redesign scope** - zero-dependency static ES-module architecture, API contracts, auth/RBAC/sessions, CSP/safe-DOM, read-only boundaries and security tests preserved; wallet/RPC/real AI/external trust boundaries remain as documented in `docs/m017/KNOWN_LIMITATIONS.md` | 5 new headless-Chrome M017 tests + frontend suite 31 passed (and M015 frontend API test); build validation 29 files/613098 bytes/findings []; docs `docs/m017/UX_AUDIT.md`, `DESIGN_SYSTEM.md`, `IMPLEMENTATION_REPORT.md`, `KNOWN_LIMITATIONS.md`; evidence `m017-frontend-evidence.json` + 28 screenshots `evidence/screenshots/m017-*.png` |
| End-to-End Operational Validation (Milestone 015: read-only environment preflight + strict testnet isolation, dedicated `tests/integration/m015/` suite with execution-type manifest, simulated full policy-controlled lifecycle through existing services with KMS/TrustGate/reconciliation, 16-scenario failure/concurrency evidence, Copilot mock/adversarial validation, real loopback API/auth/headless-Chrome frontend validation, local performance/memory measurements, 13 screenshots) | **PARTIALLY_COMPLETE - deterministic integrated simulation, local API/frontend/auth and failure matrix validated; live testnet lifecycle BLOCKED (no explicit authorization, no live wallet/RPC configured/listening, actual preflight BLOCKED); real LLM/mock-only, external anchor NOT_DEPLOYED** | 31 new M015 tests (15 INTEGRATION, 14 SIMULATION, 2 MOCK, 0 LIVE_TESTNET) + full regression in M015_TEST_REPORT; docs `M015_INITIAL_AUDIT.md`, `M015_ARCHITECTURE.md`, `M015_TEST_PLAN.md`, `M015_SECURITY_REVIEW.md`, `M015_TEST_REPORT.md`, `M015_FINAL_REPORT.md`; evidence `m015-environment-readiness.json`, `m015-lifecycle-evidence.json`, `m015-failure-path-evidence.json`, `m015-audit-verification.json`, `m015-copilot-validation.json`, `m015-performance.json`, `m015-frontend-integration.json`, `m015-test-manifest.json`, `m015-summary.json`, screenshots `evidence/screenshots/m015-*.png` |
| Operational Integration (Milestone 014: opt-in local-development operator auth/RBAC/sessions + login/logout, read-only `/v1/ui/wallet|trust|infrastructure|health|capabilities|operations` views, derived read-only operation lifecycle with `broadcast_unknown` reconciliation, Copilot operational context/summary, frontend login + Operations/Infrastructure/Trust pages, M014 tests/evidence/screenshots) | **PARTIALLY_COMPLETE - locally implemented/tested; production IdP, live wallet/RPC, hardened external anchor/alerting/supervisor, real/local LLM and authorized HTTP financial write workflow remain BLOCKED/unavailable** | 12 new M014 tests + full suite result in M014_TEST_REPORT; docs `M014_INITIAL_AUDIT.md`, `M014_ARCHITECTURE.md`, `M014_SECURITY_REVIEW.md`, `M014_TEST_REPORT.md`, `M014_FINAL_REPORT.md`; evidence `m014-auth-rbac.json`, `m014-operational-visibility.json`, `m014-frontend-integration.json`, `m014-tests.json`, screenshots `evidence/screenshots/m014-*.png` |
| Frontend & User Experience (Milestone 013: zero-dependency static ES-module dark operator console served by loopback Python API, 9 pages, typed API client, read-only `/v1/ui/*` views, Copilot workspace with structured advisory rendering, CSP/security headers, headless Chrome UI/security tests, build manifest, screenshots) | **PARTIALLY_COMPLETE - frontend implemented/validated/tested; preferred React/TS/Vite stack unavailable (no Node/npm); payment execution/approval/signing/policy-edit/invoice-upload/wallet-balance/trust-state HTTP capabilities remain unavailable and are clearly labelled** | 16 new frontend tests + full suite result in M013_REPORT; docs `M013_INITIAL_AUDIT.md`, `M013_REPORT.md`, `FRONTEND_ARCHITECTURE.md`; evidence `frontend-build-m013.json`, `frontend-tests-m013.json`, `frontend-api-integration-m013.json`, `frontend-security-m013.json`, screenshots `evidence/screenshots/m013-*.png` |
| Zcash testnet wallet creation and funding | **Verified working** | zecd 0.12.0-rc2, 0.125 TAZ from Valar faucet |
| Shielded self-payment, signing, broadcast, confirmation | **Verified working** | txid [`1d3732f8…5601d8`](https://testnet.zecblock.com/tx/1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8), block **4,745,213**, pool **Ironwood** |
| Independent two-wallet payment A→B **through the policy engine** | **Verified working** | txid [`259c63b7…f0ef`](https://testnet.zecblock.com/tx/259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef), block **4,745,361**, pool **Ironwood**, B received 20,000 zats, fee 10,000 zats, reservation `committed` |
| Independent explorer checks | **Verified working** | ZecBlock confirms transactions as shielded and mined (newest: 3 confirmations) |
| Zallet / local Zebra stack on this Windows machine | **Not run** | Requires co-located Linux `zebrad` built with `indexer`; Zallet has no Windows chain backend |
| Zingo live testnet send | **Blocked on this date** | Released/dev zingolib does not yet support NU8, active on testnet; NU8 PRs are still open. The Zingo adapter is unit-tested with mocks only |
| OCR for scanned invoices, LLM/external-AI analysis, ZKML | **Not implemented (by design)** | Images are ingested/hashed only; Milestone 005 is a local tabular model (no LLM, no external API calls). AI anomaly scores are not calibrated probabilities. See `ARCHITECTURE.md` |

## Run the demo console (light UI)

After the install steps in *Start here* above:

You need **Python 3.10 or newer** and git. No Zcash node, wallet, Node.js or API keys are needed: three small Python packages and nothing else.

**Windows (PowerShell)**

```powershell
You need **Python 3.10 or newer** and git. No Zcash node, wallet, Node.js or API keys are needed: three small Python packages and nothing else. Clone + virtualenv + install commands are in *Start here* above; once installed, run:

```powershell
# Windows PowerShell (from the repository root)
.\.venv\Scripts\python.exe scripts\demo_seed.py --serve
```

```bash
# macOS / Linux (from the repository root)
.venv/bin/python scripts/demo_seed.py --serve
```

Then open <http://127.0.0.1:8787/> and start with **Payment path** in the top menu. If port 8787 is busy, add `--port 8790` and open that port instead. Stop the console with `Ctrl+C`. The script rebuilds demo databases in `.state/demo/` through the real CIPHERUS services (signed payment intents, treasury policy engine, role approvals, payment orchestrator, invoice checks) and starts the read-only console on them. Only the wallet is replaced by a local stand-in, so nothing is broadcast.

- Two payments replay the **real shielded testnet transactions** from `evidence/` with their real invoice IDs, memos, amounts, recipients and TxIDs. The console links them to <https://testnet.zecblock.com>.
- A fresh live testnet pair executed on 2026-12-20 is recorded in `evidence/testnet-live-2026-12-20-shielded.json` and `evidence/testnet-live-2026-12-20-two-wallet.json` (TxIDs `573f2933…ac3c0` block 4,766,342 and `76961321…1c78e` block 4,766,348; details in `JUDGE_GUIDE.md`).
- Everything else is synthetic and marked **Demo data** in the top bar: two payments waiting for signatures, one approved and ready to send, one with an unknown broadcast outcome, an amount above the limit and a duplicate invoice that the rules block.
- Every invoice has a **ZIP 321 payment request** (link and QR code) with the invoice number in the shielded memo.

### The real two-wallet transaction through the Treasury Policy Engine (A → B)

- **TxID:** `259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef`
- **Explorer:** <https://testnet.zecblock.com/tx/259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef>
- **Block:** `4745361`, pool **Ironwood**, 1 confirmation at settlement; ZecBlock reports `confirmed`, `hasShielded=true`, confirmations `3`, fee `0.0001 TAZ`
- **Wallets:** A (payer, funded with 0.125 TAZ from the faucet) and B (independent second zecd wallet, separate seed/database/RPC credentials). Both are controlled by the test operator, but they are **two independent wallet instances**.
- **Policy decision:** `REQUIRE_APPROVAL`, reasons `["APPROVAL_REQUIRED", "NEW_RECIPIENT"]`, `required_approvals=2`, `allowed_roles=["compliance","risk","treasury"]`, policy version `1`, policy hash `07433633…7cf687`.
- **Flow:** fresh B Orchard-only UA → signed Payment Intent (20,000 zats) → **Treasury Policy Engine** persists decision + reserves budget → **v2 approvals bound to decision ID / policy version / policy hash** (treasury + compliance) → SQLite payment record → orchestrator re-checks that the decision is still current and policy is still active → A proves/signs/broadcasts once → A confirmed → budget reservation `committed` → B reports the confirmed receipt with matching txid, amount and memo.
- **Approval checks:** using only one approval returns `insufficient_approvals`; v1 approvals without decision binding are rejected in policy mode; tampered/wrong-decision/wrong-policy approvals are covered by unit tests.
- **Value conservation:** A spendable before `12,460,000` zats → after `12,430,000` zats (spent `30,000`); B `20,000` → `40,000` zats (received `20,000`); fee `10,000` zats; `30,000 = 20,000 + 10,000`.
- **Redacted evidence:** `evidence/testnet-two-wallet-payment.json` (includes policy, decision, approvals, budget reservation, final payment state, B receipt, conservation, explorer check; no seed/RPC password/keys). The earlier policy-less run is kept in `evidence/testnet-two-wallet-payment-legacy.json`.

### The real single-wallet transaction (self-payment)

- **TxID:** `1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8`
- **Explorer:** <https://testnet.zecblock.com/tx/1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8>
- **Block:** `4745213` (`00066a334ef14864e438e8f8efa51b6bbaea64ba7b0ca5d8d2f45dc3440828ed`), timestamp `1797270603`
- **Amount:** 10,000 zatoshis (0.0001 TAZ) + 10,000 zatoshis ZIP-317 fee
- **Recipient:** fresh Orchard-only Unified Address of the same test wallet, deliberately paid as a **shielded self-payment** (no third party exists in this spike)
- **Shielded pool:** `ironwood` (post-NU6.3, at an Orchard receiver; Ironwood is the current Orchard-family pool — there is no separate "Ironwood receiver")
- **Confirmations:** 1 when first confirmed, 4 at the follow-up snapshot; explorer check at `evidence/explorer-check.json`
- **Linked intent:** signed **before** broadcast, verified, replayed against SQLite and rejected as `duplicate_intent`
- **Redacted evidence:** `evidence/testnet-shielded-payment.json`

No seed phrase, spending key, RPC password, or age identity appears in any evidence file. The test wallet seed was generated inside zecd, redirected to a file that was deleted without being read, and never exported.

## Why zecd is the recommended integration stack for now

The Zcash stack changed substantially in 2026:

- `zcashd` is archived/EOL (July 2026).
- **Zallet** is the official wallet replacement, but still beta and needs a co-located Linux `zebrad` built with the `indexer` feature; its released `0.1.0-beta.4` follows NU7, while NU8 testnet support is only on `main`/Unreleased.
- **Zebra** is the maintained full node (v8.0.0-rc.1 supports NU8 on testnet), but it is not a wallet.
- **Zingo/zingolib** v8.0.0 is maintained, but online mode requires Nym mixnet plumbing and, as of 2026-12-14, NU8 support is not merged; testnet is already past NU8 (height 4,726,000).
- **zecd 0.12.0-rc2** (Valar Group fork of zecrocks/zecd) is a shielded-first wallet server with NU8 support, a familiar Bitcoin-Core-style JSON-RPC surface, and a lightwalletd backend option. That made it the practical way to complete a real shielded testnet payment here.

Full comparison, dates, links, Orchard/Sapling/Ironwood details: **`TECHNICAL_RESEARCH.md`**.

## Repository layout

```text
cipherus/
├── cipherus/
│   ├── address.py          # testnet address validation (Sapling, ZIP-316 R0 UA, Base58Check)
│   ├── payment_intent.py   # canonical JSON + Ed25519 create/sign/verify + policy checks
│   ├── approvals.py        # signed v1/v2 approval statements + role policy evaluation
│   ├── policies.py         # TreasuryPolicy, canonical policy hash, PolicyDecision models
│   ├── policy.py           # deterministic evaluate_policy + stateful PolicyEngine
│   ├── policy_store.py     # SQLite policies/decisions/budget reservations (atomic)
│   ├── payments.py         # PaymentStore + PaymentOrchestrator state machine/reconciliation
│   ├── replay_store.py     # SQLite atomic replay/duplicate store
│   ├── invoice_ingestion.py  # safe PDF/text/JSON/PNG/JPEG ingestion, SHA-256, no OCR
│   ├── invoice_parser.py     # typed ExtractedField provenance, exact Decimal amounts, JSON signatures
│   ├── invoice_verification.py # structure, dates, finances, address/network, signature/hash findings
│   ├── invoice_duplicates.py # exact hash / normalized key / deterministic semantic similarity
│   ├── invoice_matching.py   # invoice ↔ Payment Intent matching (never mutates intents)
│   ├── invoice_risk.py       # deterministic 0–100 rule score, reason codes, recommended action
│   ├── invoice_store.py      # SQLite persisted assessments, duplicate links, retention purge
│   ├── invoice_pipeline.py   # atomic process/ingest/match orchestration
│   ├── invoice_demo.py       # offline Milestone 004 showcase
│   ├── fraud_features.py     # versioned fraud-features-v1 schema + deterministic extraction
│   ├── fraud_dataset.py      # reproducible synthetic dataset generator/validator (fixed seed)
│   ├── fraud_model.py        # pure-Python GBT + logistic regression, JSON artifacts with SHA-256
│   ├── fraud_training.py     # train/select on validation, untouched test evaluation, metrics
│   ├── fraud_intelligence.py # fail-safe inference, explainability, deterministic risk fusion
│   ├── fraud_store.py        # append-only SQLite fraud assessments + model registry
│   ├── fraud_demo.py         # offline Milestone 005 showcase
│   ├── key_provider.py       # provider interface: handles, public keys, signatures, capabilities, errors
│   ├── local_key_provider.py # encrypted local software KMS (scrypt + AES-256-GCM files; NOT an HSM)
│   ├── key_store.py          # SQLite key metadata, identities, roles, rotations, status history, audit chain
│   ├── identity.py           # organizational roles + explicit administrator/role authorization
│   ├── key_management.py     # KeyManagementService facade, signing boundary, audit orchestration
│   ├── key_rotation.py       # PENDING → AUTHORIZED → ACTIVE → RETIRED rotation + rollback
│   ├── key_revocation.py     # suspend / resume / revoke / expire / delete-material workflows
│   ├── managed_approvals.py  # KMS-signed v1/v2 approvals, registry authorization, historical verification
│   ├── key_demo.py           # offline Milestone 006 showcase
│   ├── schema_integrity.py   # startup DDL verification: table columns, append-only triggers, partial unique indexes
│   ├── security_lab.py       # Milestone 007 deterministic 11-scenario security lab (local fakes only)
│   ├── security_demo.py      # `security-demo` module entry point
│   ├── security_bench.py     # local measured performance benchmarks (`security-bench`)
│   ├── zcash_backend.py      # capability-based Zcash backend contract + ZecdBackend adapter
│   ├── trust_checkpoint.py   # canonical signed monotonic checkpoint format/hash/chain verification
│   ├── trust_anchor_provider.py # external trust-anchor provider interface + capabilities
│   ├── local_anchor_provider.py # local development file anchor (NOT independent; rollback_protected=false)
│   ├── trust_anchor.py       # local state collection, checkpoint evaluation outcomes, record verification
│   ├── trust_recovery.py     # trust states, fail-closed TrustGate, append-only recovery evidence
│   ├── record_integrity.py   # reusable versioned/append-only financial record integrity journal
│   ├── infrastructure_lab.py # 14-step offline infrastructure/trust demo (fake backend, temp storage)
│   ├── infrastructure_bench.py # local benchmarks for RPC stub, reconciliation, checkpoints, journals
│   ├── remote_anchor_provider.py # authenticated HTTP remote trust-anchor provider (loopback-stub tested; not deployed)
│   ├── security_runtime.py   # explicit security profiles, process-wide hardened TrustGate enforcement, runtime health/recovery wiring
│   ├── recovery_auth.py      # signed admin recovery statements, role/quorum checks, replay/conflict protection, execution log
│   ├── checkpoint_scheduler.py # periodic checkpoint publication/verification, retry backoff, freshness, lease lock, monitoring
│   ├── trust_config.py       # versioned/integrity-journaled trust configuration store (no secrets)
│   ├── operational_config.py # non-secret operational config builders for runtime/scheduler/providers
│   ├── independent_verifier.py # read-only independent checkpoint verifier (remote pinned provider + offline bundle)
│   ├── alerts.py # alert provider interface, fake/webhook providers, local incident+delivery store, dedup/storm/redaction
│   ├── deployment_profile.py # hardened deployment config validation, KMS honesty guard, deployment report
│   ├── supervisor.py # Windows/portable scheduler worker process supervisor (bounded restarts, startup failure visibility)
│   ├── scheduler_service.py # long-running hardened scheduler worker process
│   ├── backup_restore.py # consistent SQLite backup, manifest validation, restore validation (never auto-resume)
│   ├── copilot/               # CIPHERUS Copilot package: Core, provider abstraction/mock/OpenAI-compatible adapter, registry, routing, NL intent drafts, context engine, allowlisted tools, audit, API, CLI, evaluation, bench
│   ├── rollback drill automation / deployment evidence / supervisor scripts: scripts/m011_external_rollback_drill.py, scripts/run_supervisor.ps1, scripts/windows_task_status.ps1, scripts/uninstall_windows_scheduled_task.ps1
│   ├── zcash_zecd.py       # PRIMARY testnet adapter: loopback zecd JSON-RPC
│   ├── zcash_testnet.py    # ALTERNATIVE: Zingo CLI adapter (mock-tested, no live send)
│   └── cli.py              # ... keygen/invoice/fraud/keys/security/infrastructure/trust/integrity commands
├── data/fraud/v1/          # generated synthetic dataset.json + metadata.json (hash-verified)
├── models/fraud/           # trained JSON model artifact, metadata, latest.json, evaluation.json
├── docs/
│   ├── THREAT_MODEL.md     # assets, actors, trust boundaries, attack surfaces, assumptions
│   ├── SECURITY_INVARIANTS.md # FIN/APP/PRV/PERS invariants mapped to tests
│   ├── SECURITY_AUDIT_M007.md # scope, findings (6 fixed), residual risks, untested items, benchmarks
│   ├── ZCASH_INFRASTRUCTURE_RESEARCH.md # verified component/NU8/wallet matrix with sources & dates
│   ├── TRUST_ANCHOR_ARCHITECTURE.md # checkpoint format, provider interface, outcomes, local limits
│   ├── FINANCIAL_RECORD_INTEGRITY.md # versioned journal/envelope model and per-store coverage
│   ├── RECOVERY_PROCEDURES.md # trust states, allowed operations, explicit audited recovery
│   └── SECURITY_AUDIT_M008.md # scope, fixes, rollback scenarios, benchmarks, limitations
│   ├── SECURITY_AUDIT_M009.md # architecture assessment, hardened enforcement, recovery auth, scheduler, integrity gaps, tests, benchmarks, limitations
│   └── OPERATIONS_RUNBOOK_M009.md # profiles, provider deployment requirements, TrustGate model, recovery auth, scheduler, monitoring, backup/incident runbook
│   └── EXTERNAL_TRUST_DEPLOYMENT_M010.md # external deployment status (NOT DEPLOYED), candidate evaluation, admin separation, automation, checklist
│   └── INDEPENDENT_VERIFICATION_M010.md # pinned read-only verifier outcomes/exit codes, remote/offline modes
│   └── OPERATIONS_RUNBOOK_M010.md # hardened deployment report, alerting, supervisor/Task Scheduler, backup/restore, incident flow
│   └── RESTORE_AND_ROLLBACK_M010.md # backup contents/exclusions, restore validation checks, simulated rollback exercise results
│   └── HARDWARE_KEY_MANAGEMENT_RESEARCH_M010.md # TPM/CNG/DPAPI/PKCS#11/remote/cloud KMS feasibility; no hardware claim
│   └── milestones/M011_REPORT.md # M011 audit, blocked external deployment tasks, readiness evidence, operator actions, tests/benchmarks, production assessment
│   └── milestones/M012_REPORT.md # M012 audit, Copilot architecture, provider abstraction/routing, NL drafts, context/explanations, tool/security boundary, API/CLI, tests, benchmarks, limitations, completion status
│   └── examples/ # secret-free M010 config examples (runtime, verifier, supervisor, backup)
├── .state/                 # ignored local runtime state: policy/payments/KMS SQLite, encrypted key dir (never committed)
├── scripts/
│   ├── testnet_spike.py    # single-wallet shielded run + evidence writer
│   └── two_wallet_spike.py # policy-gated A→B payment: approvals + state machine + B receipt
├── tests/                  # 1131 pytest tests (+2 skips: POSIX-only & credential-gated live probe); tests/security/, tests/infrastructure/
├── evidence/               # redacted real-transaction evidence, test output, security + infrastructure demo/benchmark JSON, M008 testnet evidence
├── .env.example
├── ARCHITECTURE.md
├── SECURITY.md
├── TECHNICAL_RESEARCH.md
└── requirements*.txt, pyproject.toml
```

`D:\zcash-toolchain` (outside this repository) holds the downloaded zecd binary, configs for wallets A and B, their local RPC password files, and local logs. Wallet data directories live on the WSL ext4 filesystem at `/home/user/cipherus-zecd-data` and `/home/user/cipherus-zecd-data-b` with `0700`/`0600` permissions.

## Quick start: tests and offline demos (no Zcash daemon needed)

Install first as shown in *Start here* (Windows: `py -3 -m venv .venv` and `.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt`; macOS/Linux: `python3 -m venv .venv` and `.venv/bin/python -m pip install -r requirements-dev.txt`). Use `.\.venv\Scripts\python.exe` on Windows or `.venv/bin/python` on macOS/Linux wherever `python` is shown below.

> **Test status (2026-12-20):** all suites pass — full `pytest` → **1201 passed, 12 skipped** in 474.32 s (~8 min); zero failures. The headless-Chrome UI checks now run against the current light UI in `tests/frontend/test_light_ui_frontend.py` (6 passed, ~14 s). Historical dark-layout assertions in `test_m016`–`test_m018`, a few `test_frontend_ui`/`test_m014_frontend` cases and `tests/integration/m015/test_frontend_api.py` are explicitly skipped with reasons (10 skip entries covering 21 former assertions); backend/security/invoice/policy/KMS/Copilot suites still run and pass. See **[JUDGE_GUIDE.md](../JUDGE_GUIDE.md)**.

```powershell
python -m pytest
python -m cipherus demo
python -m cipherus policy-demo
python -m cipherus invoice-demo
python -m cipherus fraud-demo
python -m cipherus keys-demo
python -m cipherus security-demo
python -m cipherus security-bench
python -m cipherus infrastructure-demo
python -m cipherus infrastructure-bench
```

Expected on current `main` (2026-12-20, Windows 11 + Python 3.10.11 + Chrome): full `pytest` → **1201 passed, 12 skipped** in 474.32 s (~8 minutes). The skips are the POSIX-only file-mode test on Windows, the credential-gated live-testnet read-only probe (skipped unless zecd RPC credentials are configured), and 10 explicit skip entries covering 21 historical dark-UI browser tests after the PR #1 light-UI redesign (see `JUDGE_GUIDE.md`). Without Chrome/Edge, browser tests are skipped automatically. Transaction-core subset (398 passed in ~48 s) and current light-UI browser suite (6 passed in ~14 s) are listed in `JUDGE_GUIDE.md` section 4.

### Zcash infrastructure & external trust layer (Milestone 008)

```powershell
# Capability-checked backend adapter info (offline); --connect probes local testnet zecd read-only
.\.venv\Scripts\python.exe -m cipherus infrastructure-info
.\.venv\Scripts\python.exe -m cipherus infrastructure-info --connect

# Offline 14-step demo: fake backend, record integrity, checkpoint, tamper/rollback detection, quarantine, recovery
.\.venv\Scripts\python.exe -m cipherus infrastructure-demo

# Trust anchor / checkpoint / record integrity commands (local development provider only)
.\.venv\Scripts\python.exe -m cipherus trust status --anchor-dir <dir> --policy-db <db> --payments-db <db> --key-db <db>
.\.venv\Scripts\python.exe -m cipherus trust create-checkpoint --anchor-dir <dir> --policy-db <db> --payments-db <db> --key-db <db>
.\.venv\Scripts\python.exe -m cipherus trust verify-chain --anchor-dir <dir>
.\.venv\Scripts\python.exe -m cipherus integrity verify --store payments --db <db>
.\.venv\Scripts\python.exe -m cipherus integrity inspect <record_id> --store payments --db <db>

# Local measured benchmarks
.\.venv\Scripts\python.exe -m cipherus infrastructure-bench
```

Selected backend: existing loopback **zecd** adapter upgraded with `ZcashBackend`/`ZecdBackend` capability contract; `zecd v0.12.0-rc2` is the only wallet with verified NU8 testnet support in this environment (`chain=test`, protocol 170200) and a real testnet shielded payment was executed through the new backend + policy/approvals/orchestrator (txid `4980b679…aa4fe86`, block 4,745,943, pool Ironwood; see `evidence/testnet-m008-backend-validation.json`). Full comparison/UNKNOWN items and sources: `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md`.

**Trust levels are explicitly distinct:** local record hashes/journal + SQLite triggers ≠ external checkpoint anchoring ≠ independently administered immutable storage ≠ HSM/hardware-backed trust. Milestone 008 implements signed monotonic checkpoints and a provider interface, but **only a local development file provider** (`independent_trust_anchor=false`, `rollback_protected=false`). An independently administered external provider is **NOT DEPLOYED**; the local provider cannot detect rollback when an attacker restores both the database and the anchor directory. See `docs/TRUST_ANCHOR_ARCHITECTURE.md`, `docs/FINANCIAL_RECORD_INTEGRITY.md`, `docs/RECOVERY_PROCEDURES.md`, `docs/SECURITY_AUDIT_M008.md`.

### CIPHERUS Copilot Foundation (Milestone 012)

**Status: PARTIALLY_COMPLETE.** All locally buildable Copilot foundation work is implemented/tested, but **real model-provider inference is BLOCKED** (`real_inference_status=BLOCKED_NO_REAL_PROVIDER_CONFIGURED`): no provider credentials or local inference runtime are available/configured. No paid services were used. Deterministic mock and loopback HTTP adapter tests are not real AI efficacy/security claims.

AI is a Copilot with **no financial execution authority**. It can understand requests, prepare non-executable Payment Intent drafts, retrieve minimized authorized context, explain deterministic decisions/risks/invoices/payment states, identify inconsistencies and suggest safe next steps. It cannot approve/sign/execute/broadcast payments, modify policy/keys/recovery/TrustGate/audit, access wallet secrets or bypass deterministic checks.

```powershell
# Provider health / metadata / tools / audit status (default mock; real provider blocked unless configured)
.\.venv\Scripts\python.exe -m cipherus copilot status --config docs\examples\copilot-m012.example.json
.\.venv\Scripts\python.exe -m cipherus copilot tools --config <copilot.json>
.\.venv\Scripts\python.exe -m cipherus copilot metadata --config <copilot.json>

# Natural-language Payment Intent draft (validated with existing Payment Intent validator; NEVER executable/approved)
.\.venv\Scripts\python.exe -m cipherus copilot parse-intent --config <copilot.json> --text "Pay 15 TAZ to <testnet-address> on zcash-testnet for invoice INV-1042."
.\.venv\Scripts\python.exe -m cipherus copilot chat --config <copilot.json> --message "Pay 15 TAZ to <testnet-address> on zcash-testnet for invoice INV-1042."

# Grounded explanations over deterministic services (read-only)
.\.venv\Scripts\python.exe -m cipherus copilot explain-policy --config <copilot.json> --decision-id <pd_...>
.\.venv\Scripts\python.exe -m cipherus copilot explain-invoice --config <copilot.json> --record-id <inv_...>
.\.venv\Scripts\python.exe -m cipherus copilot explain-risk --config <copilot.json> --assessment-id <fa_...>
.\.venv\Scripts\python.exe -m cipherus copilot explain-payment --config <copilot.json> --intent-id <uuid>
.\.venv\Scripts\python.exe -m cipherus copilot treasury-summary --config <copilot.json> --limit 20
.\.venv\Scripts\python.exe -m cipherus copilot audit-summary --config <copilot.json> --session-id <session>
.\.venv\Scripts\python.exe -m cipherus copilot history --config <copilot.json> --session-id <session>

# Local loopback JSON HTTP API (no execution/admin endpoints; optional bearer token file)
.\.venv\Scripts\python.exe -m cipherus copilot api --config <copilot.json> --host 127.0.0.1 --port 8787 --api-token-file <owner-only-token>

# Reproducible evidence: provider status, 32-case deterministic evaluation, local mock/loopback benchmarks
.\.venv\Scripts\python.exe scripts\m012_generate_evidence.py
```

Key M012 modules: `cipherus/copilot/` (`core.py`, `schemas.py`, `security.py`, `nl_intent.py`, `providers.py`, `routing.py`, `registry.py`, `context.py`, `tools.py`, `audit.py`, `api.py`, `cli.py`, `evaluation.py`, `bench.py`). Config example: `docs/examples/copilot-m012.example.json` (secrets only via env/owner-only file; cloud routing denied by default; provider order defaults to local mock). API operations: `POST /v1/copilot/sessions`, `/sessions/{id}/requests`, `/parse-intent`, `/explain/policy|invoice|risk|payment|audit`, `/treasury-summary`; `GET /sessions/{id}/history`, `/providers/health`, `/metadata`, `/tools`, `/status`. Execution/admin paths return 403 `endpoint_not_available`. Full report: `docs/milestones/M012_REPORT.md`.

### CIPHERUS Copilot Real Inference Integration & Evaluation (Milestone 012.1)

**Status: PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE.** M012.1 extends the existing Copilot foundation without changing deterministic financial authority. Real cloud and local inference are **not configured or tested here**: no provider credentials and no local runtime (`ollama`, LM Studio, llama.cpp, etc.) were available. Mock/loopback-stub results are synthetic baselines only, never real-model evidence.

```powershell
# Provider health with four-class distinction and read-only local runtime probe
.\.venv\Scripts\python.exe -m cipherus copilot provider-health --config docs\examples\copilot-m012-1.example.json
# 120-case English+Russian synthetic evaluation + Markdown report (deterministic mock unless real/local configured)
.\.venv\Scripts\python.exe -m cipherus copilot evaluate --config docs\examples\copilot-m012-1.example.json --out evidence\copilot-evaluation-m012-1.json --report-out report.md
# Compare deterministic parser, mock, and configured real/local providers; unavailable metrics are null
.\.venv\Scripts\python.exe -m cipherus copilot compare --config docs\examples\copilot-m012-1.example.json --out evidence\copilot-benchmark-m012-1.json
# Reproducible evidence: provider status, evaluation, benchmarks/comparison, security checks
.\.venv\Scripts\python.exe scripts\m012_1_generate_evidence.py
```

M012.1 additions: canonical `REAL_PROVIDER`/`LOCAL_PROVIDER`/`MOCK_PROVIDER`/`PROVIDER_UNAVAILABLE`; all configured providers in health; `SECRET` classification never routed to any provider; bounded provider request bytes + bounded streaming response body; local runtime availability probe (no installs/downloads/env values); Russian payment phrasing and Russian prompt-injection/secret-exfiltration heuristics; separate `evaluation_m012_1.py`, `comparison.py`, `bench_m012_1.py`, `security_suite.py`; extended audit metadata (provider type/class, latency, usage availability, grounding outcome, data classification, normalized failure category); explicit-pricing-only cost estimates. Reports: `docs/milestones/M012_1_INITIAL_AUDIT.md`, `docs/milestones/M012_1_REPORT.md`; evidence: `copilot-provider-status-m012-1.json`, `copilot-evaluation-m012-1.json`, `copilot-benchmark-m012-1.json`, `copilot-security-tests-m012-1.json`. No payment execution/admin API was added; no real/local inference was claimed.

### CIPHERUS Frontend & User Experience (Milestone 013)

**Status: PARTIALLY_COMPLETE.** A dark-first operator console is implemented as a zero-dependency static ES-module web application served same-origin by the loopback Python API (React/TypeScript/Vite/Tailwind/Lucide are not available because Node.js/npm is not installed in this environment). It exposes Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust and Settings with real backend data, loading/empty/unavailable/error states, responsive desktop/mobile layout, sidebar collapse/mobile drawer, CSP/security headers and a typed API client.

```powershell
# Serve the console (static UI + existing Copilot API + read-only /v1/ui/* views) on loopback
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# open http://127.0.0.1:8787/ in a local browser
# Reproducible evidence: build manifest, API/security probes, headless Chrome screenshots/tests
.\.venv\Scripts\python.exe scripts\m013_generate_evidence.py
```

Read-only UI capabilities: Overview/Payments/Invoices/Risk/Treasury/Approvals/Audit/Settings views over existing deterministic stores (missing stores are shown as `Not available` with reason, never fake data); Copilot chat/draft/explain/summaries over existing `/v1/copilot/*` endpoints; payments `fee` and `wallet balance/live RPC` explicitly unavailable; `broadcast_unknown` shows reconciliation warning and never offers automatic rebroadcast; drafts visibly show `executable=false`, `approved=false`, `signed=false`, `broadcast=false`. Unavailable write/execution capabilities (payment create/approve/sign/execute/broadcast, policy edit, invoice upload, wallet RPC, TrustGate/recovery/external anchor) are clearly labelled and not implemented in the frontend or API. Optional local API bearer token is kept only in `sessionStorage`. Docs: `docs/FRONTEND_ARCHITECTURE.md`, `docs/milestones/M013_INITIAL_AUDIT.md`, `docs/milestones/M013_REPORT.md`; evidence: `frontend-build-m013.json`, `frontend-tests-m013.json`, `frontend-api-integration-m013.json`, `frontend-security-m013.json`, `evidence/screenshots/m013-*.png`.

### CIPHERUS Frontend Redesign & UX Integration (Milestone 016)

**Status: COMPLETE for frontend redesign scope.** M016 redesigns the existing zero-dependency ES-module console into a cohesive dark institutional fintech interface without adding a Node/framework toolchain, changing backend API contracts, weakening CSP/safe-DOM/token handling, or adding any execution/approval/policy-edit controls.

```powershell
# Quick local read-only launch; open http://127.0.0.1:8787/
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# Reproduce M016 evidence, 22 screenshots and frontend tests
.\.venv\Scripts\python.exe scripts\m016_generate_evidence.py
# Run frontend tests
.\.venv\Scripts\python.exe -m pytest tests\frontend -q
```

M016 highlights: new charcoal/emerald design system with compact radii/flat surfaces/refined typography (bundled local Montserrat + Apple-style fallback); simplified navigation (Main/Manage/System + collapsed More tools) and a cleaner Overview; grouped sidebar (Overview, Operations, Controls, Intelligence, System) + breadcrumb topbar + page kickers + `[` sidebar shortcut; shared `metricCard`/`progressBar`/status components; Overview quick links and operational snapshot; Payments lifecycle legend, recipient/created columns and read-only detail timeline; Treasury ALLOW/REQUIRE_APPROVAL/BLOCK pillars and budget utilization from latest recorded snapshot; Approvals progress bars/policy-version binding/signature-verification note; Copilot suggested questions that execute supported requests, in-thread pending/loading state and functional quick actions; Invoices/Risk summary strips and linked intent column; consistent Audit/Infrastructure/Trust/Operations/Settings styling. Docs: `docs/m016/UI_AUDIT.md`, `DESIGN_SYSTEM.md`, `IMPLEMENTATION_REPORT.md`, `KNOWN_LIMITATIONS.md`; evidence `evidence/m016-frontend-evidence.json` and 22 screenshots `evidence/screenshots/m016-*.png`.
### CIPHERUS Institutional Crypto Finance UI (Milestone 018)

**Status: COMPLETE for UI redesign scope.** M018 replaces the generic dark-dashboard feel with an institutional cryptocurrency treasury interface informed by Binance, Stripe, Ramp and MetaMask patterns — built with local Inter/IBM Plex Mono fonts, a refined `#0B0E11` / `#101419` / `#151B21` charcoal palette with restrained `#10B981` emerald accent, and page compositions tailored to each task (portfolio Overview, wallet views, financial workspaces, approval queue, readable audit timeline, conversational Copilot).

```powershell
# Local read-only launch; open http://127.0.0.1:8787/
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# Reproduce M018 evidence: 35 screenshots + frontend tests
.\.venv\Scripts\python.exe scripts\m018_generate_evidence.py
# Run the frontend suite
.\.venv\Scripts\python.exe -m pytest tests\frontend -q
```

M018 highlights: new navigation groups **Overview / Wallet (Portfolio, Assets, Activity) / Finance (Payments, Invoices, Treasury) / Security (Approvals, Risk Intelligence, Audit & Trust) / Intelligence (AI Copilot) / System (Operations, Settings)** with Infrastructure and Trust & Checkpoints kept in collapsed Advanced tools; topbar network indicator, connection status, Help and functional account menu; portfolio-oriented **Overview** with a dominant wallet balance panel (separate Wallet/RPC/Backend/Network signals, disabled Send/Receive with explanations, View payments/Open Copilot actions), "Treasury at a glance", clean Recent activity table, genuine single-asset ZEC Portfolio/Assets table, plain-language Treasury summary, compact Attention center and Copilot callout; new read-only **Portfolio**, **Assets** and **Activity** views built only from existing endpoints, with deliberate disconnected/no-fake-balance states, no fabricated tokens/prices and disabled unsupported wallet actions; **Payments** drawer structured as Overview / Progress (Intent created, Policy evaluated, Approval completed, Broadcast, Confirmation) / Technical details (TxID, Fee, Network, Internal lifecycle state, Reconciliation evidence); **Treasury** with ALLOW / REQUIRES APPROVAL / BLOCKED policy bands, limits, recipient restrictions and approval requirements; **Approvals** with visible policy binding; **Risk** structured as What was detected / Deterministic rules triggered / What the AI assessed / Recommended action; **Audit & Trust** with readable activity timeline and local checkpoint/external status; **Operations** with a connectivity/readiness matrix (backend, wallet, RPC, infrastructure readiness, Copilot provider, network, integrity); product-like **AI Copilot** workspace with welcome hero, five suggested prompts, modern composer and structured advisory answer cards. Local fonts only (no external runtime requests). Docs: `docs/m018/DESIGN_RESEARCH.md`, `UX_ARCHITECTURE.md`, `DESIGN_SYSTEM.md`, `IMPLEMENTATION_REPORT.md`, `KNOWN_LIMITATIONS.md`; evidence `evidence/m018-frontend-evidence.json` + 35 screenshots `evidence/screenshots/m018-*.png`.

### CIPHERUS User-Centered UI/UX Redesign (Milestone 017)

**Status: COMPLETE for UX redesign scope.** M017 is a usability redesign, not a cosmetic pass: the console now explains the financial state in plain language, hides implementation details until requested, and reorganizes navigation around real tasks while preserving the zero-dependency static ES-module architecture, backend API contracts, auth/RBAC/session behavior, CSP/safe-DOM rules and read-only boundaries.

```powershell
# Local read-only launch; open http://127.0.0.1:8787/
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# Reproduce M017 evidence: 28 screenshots + frontend tests
.\.venv\Scripts\python.exe scripts\m017_generate_evidence.py
# Run the frontend test suite
.\.venv\Scripts\python.exe -m pytest tests\frontend -q
```

M017 highlights: locally bundled **Inter** (all UI) + **IBM Plex Mono** (IDs, hashes, addresses and technical values only); task-based sidebar **Home / Finance / Security / Intelligence / System** with Operations visible and advanced developer views in "Advanced tools"; **Overview** answering how much is available, what needs attention, whether core services are working and what needs review (Wallet balance, Pending payments, Awaiting approval, System status; "Attention required" with What happened / Why it matters / What to do next; clean Recent payments; plain-language Treasury policy; System status; Copilot entry); human status labels (Draft, Awaiting approval, Approved, Processing, Completed, Failed, Needs investigation, Expired) with internal names only in details; Payments detail structured into Payment information / Payment progress (Created, Policy checked, Approval completed, Submitted, Confirmed) / Technical details; Treasury ALLOW / REQUIRES APPROVAL / BLOCKED rules, limits, budget utilization and decisions in plain language with hashes/versions in Technical details; Approvals with amount, recipient, reason, roles, progress and expiration; Invoices/Risk with deterministic vs synthetic-data AI separation and raw feature evidence behind Technical details; Audit & Trust with human activity log and raw events/checkpoints in technical panels; Copilot conversational shell with 5 natural suggested questions, structured What happened / What it means / Why it matters / Recommended next step answers, clear Verified facts vs AI interpretation labels, honest deterministic notices when no blocked payment / policy decision / risk assessment exists, and provider status kept in the sidebar. Docs: `docs/m017/UX_AUDIT.md`, `DESIGN_SYSTEM.md`, `IMPLEMENTATION_REPORT.md`, `KNOWN_LIMITATIONS.md`; evidence `evidence/m017-frontend-evidence.json` + 28 screenshots `evidence/screenshots/m017-*.png`.

### CIPHERUS End-to-End Operational Validation (Milestone 015)

**Status: PARTIALLY_COMPLETE; live testnet lifecycle BLOCKED.** M015 validates the existing M001-M014 system as an integrated platform without rewriting financial subsystems. No mainnet, real payment or unapproved live transaction was performed.

```powershell
# Focused M015 validation suite (preflight, lifecycle, failure matrix, Copilot mock, frontend/API, performance)
.\.venv\Scripts\python.exe -m pytest tests\integration\m015 -q
# Reproduce all M015 evidence, manifest, performance and screenshots (actual environment stays BLOCKED/read-only)
.\.venv\Scripts\python.exe scripts\m015_generate_evidence.py
# Full M001-M015 regression
.\.venv\Scripts\python.exe -m pytest
```

M015 results: **31 passed** (15 INTEGRATION, 14 SIMULATION, 2 MOCK, 0 LIVE_TESTNET); **16/16 failure-path probes passed**; actual environment readiness **BLOCKED** (no explicit authorization, no live wallet/RPC listeners on 18232/18233/8232/8233/18234, no live fee policy/operator stack); lifecycle validated only as **SIMULATION** through real local SQLite/KMS/Policy/Approval/TrustGate/PaymentOrchestrator services with an explicitly simulated `ZcashBackend` and fake local anchor; audit/trust local integrity verified but external anchor `NOT_DEPLOYED`; Copilot validated with deterministic mock only (real LLM BLOCKED); real loopback API + local-dev auth + headless Chrome frontend checks all passed with 13 screenshots (Overview wallet now uses authoritative visibility when configured). No controlled HTTP write workflow exists; frontend remains read-only. Docs: `docs/milestones/M015_*.md`; evidence: `evidence/m015-*.json` and `evidence/screenshots/m015-*.png`.
### CIPHERUS Operational Integration (Milestone 014)

**Status: PARTIALLY_COMPLETE.** M014 adds an opt-in local-development authentication/RBAC/session adapter, read-only operational visibility endpoints, derived lifecycle views over authoritative payment/policy/approval records, Copilot operational context/summary, and frontend login plus Operations, Infrastructure and Trust pages. It does not rewrite financial subsystems and adds **no** payment execution/approval/signing/broadcast/policy-edit/key/recovery HTTP endpoints.

```powershell
# Create a local-development operator (password from owner-only file or env name only; never a CLI value)
$env:CIPHERUS_OPERATOR_PASSWORD = '<local password>'
.\.venv\Scripts\python.exe -m cipherus copilot auth-create-operator --config docs\examples\copilot-m014.example.json --operator-id operator1 --display-name "Local Operator" --role operator --password-env CIPHERUS_OPERATOR_PASSWORD
Remove-Item Env:CIPHERUS_OPERATOR_PASSWORD
# Serve UI + API (authMode=local_dev_sessions); open http://127.0.0.1:8787/
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m014.example.json --host 127.0.0.1 --port 8787
# Reproducible evidence (auth/RBAC probe, operational visibility, screenshots, M014 tests)
.\.venv\Scripts\python.exe scripts\m014_generate_evidence.py
```

M014 capabilities: local-dev auth sessions (PBKDF2-HMAC-SHA256 + salted hashes, SHA-256-hashed opaque session tokens, TTL/expiry/revocation, failed-login lockout/rate limit, append-only auth events, server-side role→permission RBAC); read-only `/v1/ui/wallet`, `/v1/ui/trust`, `/v1/ui/infrastructure`, `/v1/ui/health`, `/v1/ui/capabilities`, `/v1/ui/operations`, `/v1/ui/operations/{id}`; derived lifecycle strictly read-only (no second state machine; `broadcast_unknown` → reconciliation required/`automatic_rebroadcast=false`/no retry button); wallet visibility only from a genuine configured/injected read-only backend (balance null/unavailable by default, no RPC credentials/keys); trust visibility explicitly separates local integrity, local/development checkpoint, independent external verification, external anchor deployment (`NOT_DEPLOYED`, M011 BLOCKED) and production trust claim (`false`); infrastructure visibility for Zcash backend/RPC/anchor/alerting/scheduler/supervisor/KMS/Copilot with provenance/availability; Copilot `operations summary`/treasury/payment explanations include read-only operational context classified `CONFIDENTIAL`, cloud excluded by default, `SECRET` never sent; frontend login/session/logout and Operations/Infrastructure/Trust pages with truthful unavailable states. **Blocked/unavailable:** production OIDC/SAML/mTLS identity provider, live zecd wallet/RPC, hardened external anchor/alerting/persistent supervisor/real external rollback drill, hardware-backed KMS, real/local LLM inference, and authorized HTTP financial write/approval/execution workflow. Docs: `docs/milestones/M014_*.md`; evidence: `m014-auth-rbac.json`, `m014-operational-visibility.json`, `m014-frontend-integration.json`, `m014-tests.json`, `evidence/screenshots/m014-*.png`.

### External trust deployment & infrastructure integration (Milestone 011)

**Milestone status: PARTIALLY_COMPLETE.** All external deployment workstreams are **BLOCKED** by missing credentials/infrastructure/explicit approval: no independent external anchor deployed, no real external alert destination, no installed persistent Task Scheduler task, no real external-anchor rollback drill. No hardware-backed KMS (out of scope). Readiness statuses therefore remain false.

```powershell
# Evidence-based M011 readiness statuses (exit 1 while PARTIALLY_COMPLETE)
.\.venv\Scripts\python.exe -m cipherus deployment-readiness --evidence-file evidence\deployment-readiness-m011.json

# Deployment report with evidence-backed M011 statuses (runtime checks + readiness)
.\.venv\Scripts\python.exe -m cipherus deployment-report --runtime-config <runtime.json> --evidence-file evidence\deployment-readiness-m011.json

# Windows supervisor task install dry-run (does NOT register a task; explicit user approval required to install)
powershell -ExecutionPolicy Bypass -File scripts\install_windows_scheduled_task.ps1 -SupervisorConfig <supervisor.json> -DryRun -EvidencePath <evidence.json>
powershell -ExecutionPolicy Bypass -File scripts\windows_task_status.ps1 -TaskName CIPHERUS-Scheduler-Supervisor
powershell -ExecutionPolicy Bypass -File scripts\uninstall_windows_scheduled_task.ps1 -TaskName CIPHERUS-Scheduler-Supervisor -DryRun

# Real external-anchor rollback drill (requires real non-loopback provider/verifier configs + --confirm-external; blocked here)
.\.venv\Scripts\python.exe scripts\m011_external_rollback_drill.py --runtime-config <runtime.json> --verifier-config <independent-verifier.json> --out <evidence.json> --confirm-external
```

M011 changes:

- `deployment-report` now exposes explicit evidence-based fields `external_anchor_deployed`, `external_anchor_immutable`, `independent_verification_passed`, `external_alerting_deployed`, `external_alert_delivery_verified`, `persistent_supervisor_installed`, `external_rollback_drill_passed`, `hardware_backed_kms`, plus `milestone_status`/`deployment_readiness`; statuses come from machine-readable evidence (`cipherus-deployment-evidence-m011-v1`), not config intent, and conflicting evidence on loopback/non-hardened runtime fails closed.
- Alert webhook transport hardened: TLS verification enforced (`verify=False` rejected), 401/403 non-retryable auth failure, 429 bounded `Retry-After`, 5xx/timeout retries, non-retryable 4xx, local incident/delivery persistence, redaction, dedup/storm preservation; 6 loopback-fixture tests (not external alerting).
- Windows supervisor deployment: wrapper `scripts/run_supervisor.ps1` (explicit interpreter/working dir, optional protected env file), install script `-DryRun`/`-EvidencePath`, uninstall script, read-only Task Scheduler status script; dry-run evidence `installed=false`/approval-blocked; no task installed.
- `scripts/m011_external_rollback_drill.py` prepared for real external provider (refuses loopback, requires `--confirm-external`, pinned verifier pre/post check, recovery checkpoint); NOT executed against a real external anchor.
- Blocked machine-readable evidence: `evidence/deployment-readiness-m011.json`, `external-anchor-m011.json`, `alerting-m011.json`, `supervisor-installation-m011.json`, `external-rollback-drill-m011.json`; report `docs/milestones/M011_REPORT.md`.

### Independent trust deployment, verification, alerting & supervision (Milestone 010)

**Milestone status: PARTIALLY COMPLETE.** The following are implemented and locally/loopback/live-testnet-wallet tested, but **no independent external trust anchor and no external alerting channel are deployed** (`external_anchor_deployed=false`, `external_alerting_deployed=false`). No hardware-backed KMS/HSM exists.

```powershell
# Hardened deployment validation and operational report (JSON, no secrets)
.\.venv\Scripts\python.exe -m cipherus deployment-report --runtime-config docs\examples\hardened-runtime-m010.example.json
.\.venv\Scripts\python.exe -m cipherus hardened-diagnostics --runtime-config <runtime.json>

# Independent read-only checkpoint verifier (does not open application DBs or start runtime)
.\.venv\Scripts\python.exe scripts\independent_verify.py --config <pinned-verifier.json>
.\.venv\Scripts\python.exe -m cipherus trust independent-verify --config <pinned-verifier.json> --bundle <offline-bundle.json>
.\.venv\Scripts\python.exe scripts\external_anchor_preflight.py --verifier-config <pinned-verifier.json>

# Remote publication automation (requires configured HTTP provider + owner-only signing seed env/file; NOT deployed here)
.\.venv\Scripts\python.exe scripts\external_anchor_publish.py --runtime-config <runtime.json>

# Alert incident/delivery status (webhook transport configurable; loopback-tested only; no external channel deployed)
.\.venv\Scripts\python.exe -m cipherus alerts status --store <alerts.sqlite3>

# Backup / restore validation (never auto-resumes financial execution)
.\.venv\Scripts\python.exe -m cipherus backup create --backup-config <backup.json> --dest <new-backup-dir>
.\.venv\Scripts\python.exe -m cipherus backup validate --manifest <dir>\manifest.json
.\.venv\Scripts\python.exe -m cipherus backup extract --manifest <dir>\manifest.json --target <empty-restore-dir>
.\.venv\Scripts\python.exe -m cipherus restore validate --manifest <dir>\manifest.json --restored-dir <empty-restore-dir> --provider-url <url> --provider-id <id> --token-file <token> --expected-public-key <key> --anchor-id <anchor>

# Scheduler worker supervision (Windows/portable; failed hardened startup is visible and NOT auto-restarted)
.\.venv\Scripts\python.exe -m cipherus supervisor --config <supervisor.json> start|stop|restart|status|run
powershell -ExecutionPolicy Bypass -File scripts\install_windows_scheduled_task.ps1 -SupervisorConfig <supervisor.json>
```

M010 highlights:

- **Independent verifier**: pinned public key/provider/application/network/anchor, read-only GET retrieval or offline bundle, signature/sequence/previous-hash/conflict/completeness/staleness/rollback checks; outcomes distinguish `VALID_INDEPENDENTLY_RETRIEVED_CHAIN`, `VALID_OFFLINE_BUNDLE_CHAIN_LOCAL_TRUST_ONLY`, `REMOTE_PROVIDER_UNAVAILABLE`, `INCOMPLETE_HISTORY`, `ROLLBACK_DETECTED`, `INVALID_SIGNATURE`, `PROVIDER_IDENTITY_MISMATCH`, `WRONG_NETWORK_OR_APPLICATION`, `CHECKPOINT_CONFLICT`, `BROKEN_CHAIN`, `STALE_CHECKPOINT`; meaningful exit codes (0/2/3/4/5/6/7/8).
- **Deployment automation**: preflight/publish scripts, pinned config examples, checklist, deployment report requiring real non-loopback attestation + pinned verification before `external_anchor_deployed` can be true. No external anchor deployed here; candidate evaluation and requirements in `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md`.
- **Alerting**: provider interface, deterministic fake, real webhook transport (loopback-tested only), SQLite incident + delivery tracking, bounded retries/backoff, duplicate suppression, storm prevention, secret redaction; wired into scheduler/runtime/recovery/startup failure. Delivery failure is separate from the original incident; local incidents persist.
- **Supervisor**: `cipherus.scheduler_service` hardened worker (fail-closed startup exit 78) + `ProcessSupervisor` start/stop/restart/status/run, persistent state/structured logs/heartbeat, graceful shutdown, crash restarts with bounded budget/exponential backoff, startup failure remains visible and is not auto-restarted; Windows Scheduled Task script + portable option.
- **Backup/restore**: consistent multi-SQLite online backup with manifest hashes/schema, excludes encrypted KMS key material/secrets/`.env`, validation/detection of incomplete/corrupted backups, restore validation of schemas/integrity/journal heads/external anchor/recovery/payment states/unresolved broadcasts/budget reservations, never auto-resumes. 10-step rollback exercise completed with disposable data + loopback anchor stub (**simulated**, all steps pass; evidence `rollback-exercise-m010.json`).
- **Live Zcash testnet resilience**: controlled testnet-only `zecd` wallet exercise (small 10,000-zat payments), real process kill/restart and ambiguous broadcast reconciliation, no automatic rebroadcast; anchor/hardened-gate scenarios use loopback anchor stub labeled simulated. Full per-scenario results/txids/classifications in `evidence/live-testnet-resilience-m010.json`. No external anchor is claimed deployed.
- **Hardware KMS**: research only (`docs/HARDWARE_KEY_MANAGEMENT_RESEARCH_M010.md`); Windows TPM/CNG/DPAPI, PKCS#11 HSM, remote signer, cloud KMS evaluated; software KMS remains `software_encrypted_local`, `hardware_backed=false`; deployment config rejects false hardware claims.

### External trust infrastructure & operational hardening (Milestone 009)

```powershell
# Provider health and checkpoint commands (local dev provider; NOT an independent anchor)
.\.venv\Scripts\python.exe -m cipherus provider health --anchor-dir <anchor-dir>
.\.venv\Scripts\python.exe -m cipherus checkpoint publish --anchor-dir <dir> --policy-db <db> --payments-db <db> --key-db <db>
.\.venv\Scripts\python.exe -m cipherus trust verify --anchor-dir <dir> --policy-db <db> --payments-db <db> --key-db <db>

# Scheduler run-once/status from explicit JSON operational config
.\.venv\Scripts\python.exe -m cipherus scheduler run-once --scheduler-config <config.json>
.\.venv\Scripts\python.exe -m cipherus scheduler status --scheduler-config <config.json>

# Hardened runtime diagnostics (startup fails closed on missing/weak/stale/mismatched trust dependencies)
.\.venv\Scripts\python.exe -m cipherus hardened-diagnostics --runtime-config <runtime.json>

# Authenticated recovery workflow (signed admin requests via KMS provider; quorum/replay-protected)
.\.venv\Scripts\python.exe -m cipherus trust recovery status --recovery-db <trust_state.sqlite3> --key-db <kms.sqlite3>
.\.venv\Scripts\python.exe -m cipherus trust recovery request --operation RECOVERY_BEGIN --actor admin-primary --key-id <id> --key-db <kms.sqlite3> --keys-dir <keys> --incident-ref <ref> --reason <reason> --checkpoint-id <cp_id> --expected-sequence <n> --out <request.json> --submit --recovery-db <trust_state.sqlite3>
.\.venv\Scripts\python.exe -m cipherus trust recovery approval --actor admin-secondary --key-id <id2> --key-db <kms.sqlite3> --keys-dir <keys> --statement-file <request.json> --out <approval.json> --submit --recovery-db <trust_state.sqlite3>
.\.venv\Scripts\python.exe -m cipherus trust recovery submit --recovery-db <trust_state.sqlite3> --key-db <kms.sqlite3> --request-id <id> --execute --anchor-dir <anchor-dir>
.\.venv\Scripts\python.exe -m cipherus trust recovery completion --recovery-db <trust_state.sqlite3> --key-db <kms.sqlite3> --request-id <id> --verification-outcome TRUSTED --anchor-dir <anchor-dir>
```

**M009 status:** explicit `development` vs `security_hardened` profiles; hardened runtime requires an independently administered provider per policy, valid fresh monotonic chain, startup verification TRUSTED and owned TrustGate on every protected operation. Legacy constructors / gate removal / foreign gates fail closed while hardened mode is active. Recovery requires signed administrator statements bound to registered KMS keys/roles, unique request IDs/nonces, checkpoint+sequence verification, quorum (2 distinct admins for `RECOVERY_COMPLETE`), replay/conflict protection and append-only hash-chained execution evidence. Scheduler publishes/verifies checkpoints with persisted state, lease-lock overlap protection, bounded exponential backoff, freshness limits and structured monitoring. Newly protected record types: KMS registry DML, invoice duplicate links, trust configuration.

**External trust honesty:** remote HTTP provider is implemented and tested against a loopback stub only; **no genuine independently administered external anchor is deployed/verified** (`external_anchor_deployed=false`). Local/fake providers are never reported as independent. **Live testnet fault injection was NOT run** in M009 (local zecd RPC endpoints were unavailable after environment restart); deterministic equivalents for all 9 scenarios pass, and historical M008 real testnet evidence remains untouched. See `docs/SECURITY_AUDIT_M009.md` and `docs/OPERATIONS_RUNBOOK_M009.md`.

### Security audit and fault injection (Milestone 007)

```powershell
# Deterministic security/fault-injection tests (fakes, temp dirs; no network/real wallet/credentials)
.\.venv\Scripts\python.exe -m pytest tests\security -q

# 11 explicit PASS/FAIL scenarios; nonzero exit if any scenario fails or leaks a canary
.\.venv\Scripts\python.exe -m cipherus security-demo

# Measured local benchmarks for approvals, policy, payments, KMS, invoices, fraud scoring
.\.venv\Scripts\python.exe -m cipherus security-bench
```

Docs: `docs/THREAT_MODEL.md` (assets/actors/boundaries), `docs/SECURITY_INVARIANTS.md` (FIN/APP/PRV/PERS invariants mapped to tests), `docs/SECURITY_AUDIT_M007.md` (scope, 6 fixed findings, residual risks, untested external infrastructure, measured benchmark table). Security level remains `software_encrypted_local` / `hardware_backed=false`; this is an internal audit, not an independent third-party pentest or HSM evaluation.

### AI Fraud Intelligence CLI (Milestone 005)

```powershell
# 1. Generate the deterministic synthetic dataset (fixed seed, default data/fraud/v1)
.\.venv\Scripts\python.exe -m cipherus fraud generate-dataset

# 2. Train + compare backends, select the threshold on validation only, save JSON artifact.
#    --now pins the training timestamp so the artifact hash is byte-for-byte reproducible
#    (omit it to record the real wall-clock training time; metrics stay identical).
.\.venv\Scripts\python.exe -m cipherus fraud train --backend auto --now 1800000000

# 3. Evaluate the saved model on the untouched synthetic test split
.\.venv\Scripts\python.exe -m cipherus fraud evaluate

# 4. Show model metadata, artifact checksum and saved evaluation summary
.\.venv\Scripts\python.exe -m cipherus fraud model-info

# 5. Assess a stored invoice record (uses authorized invoice history from the same store)
.\.venv\Scripts\python.exe -m cipherus fraud inspect INV-2027-00001 `
  --db .state\invoices.sqlite3 --fraud-db .state\fraud.sqlite3 --trusted-issuer "Acme Ltd"

# Offline end-to-end showcase (7 cases, no network/broadcast)
.\.venv\Scripts\python.exe -m cipherus fraud-demo
```

The model artifact is local JSON under `models/fraud/` (`fraud-gbt-v1.json`, `.meta.json`, `latest.json`, `evaluation.json`); no external AI provider or network connection is required or used for inference.

### Key Management CLI (Milestone 006 — local software KMS, NOT an HSM)

```powershell
# Resolve the KMS passphrase from a secure secret source or interactive hidden prompt.
# Passphrases/private keys are NEVER accepted as CLI arguments; `keys` has no --passphrase option.
$env:CIPHERUS_KMS_PASSPHRASE = "<from your secret manager>"

# One-time bootstrap of the first local administrator (identity + encrypted key + administrator role)
.\.venv\Scripts\python.exe -m cipherus keys register-identity admin-primary --name "KMS Administrator" --bootstrap-admin

# Register an approver identity, generate its persistent encrypted Ed25519 key, assign a role
.\.venv\Scripts\python.exe -m cipherus keys register-identity treasury-1 --name "Treasury Approver One" --actor admin-primary
.\.venv\Scripts\python.exe -m cipherus keys generate --identity treasury-1 --actor admin-primary --key-id key_treasury_1
.\.venv\Scripts\python.exe -m cipherus keys assign-role treasury-1 treasury --actor admin-primary --reason "appointed approver"

# Read-only views (no passphrase needed): metadata, lifecycle history, audit log
.\.venv\Scripts\python.exe -m cipherus keys list
.\.venv\Scripts\python.exe -m cipherus keys inspect key_treasury_1
.\.venv\Scripts\python.exe -m cipherus keys audit --limit 20
.\.venv\Scripts\python.exe -m cipherus keys verify-audit
.\.venv\Scripts\python.exe -m cipherus keys verify-audit --expected-head <checkpoint_hash> --expected-count <checkpoint_count>

# Rotation (PENDING → AUTHORIZED → ACTIVE → RETIRED), suspension/resume, permanent revocation
.\.venv\Scripts\python.exe -m cipherus keys rotate key_treasury_1 --actor admin-primary --reason "routine rotation"
.\.venv\Scripts\python.exe -m cipherus keys suspend key_treasury_2 --actor admin-primary --reason "investigation" --yes
.\.venv\Scripts\python.exe -m cipherus keys resume key_treasury_2 --actor admin-primary --yes
.\.venv\Scripts\python.exe -m cipherus keys revoke key_treasury_2 --actor admin-primary --reason "key compromise" --yes
```

Defaults: `--db .state/kms.sqlite3`, `--keys-dir .state/keys` (both git-ignored). The first `register-identity --bootstrap-admin` is accepted only while the identity registry is empty; every later administrative command requires `--actor` referencing an ACTIVE administrator identity with an ACTIVE key. `suspend`, `resume`, `revoke` and `delete-material` require explicit `--yes`. Outputs always display provider type and security level; key metadata/audit views work without unlocking the provider. In non-interactive mode a missing `CIPHERUS_KMS_PASSPHRASE` fails closed with `passphrase_required`.

### Invoice Intelligence CLI (Milestone 004)

```powershell
# Parse-only inspection with per-field provenance (nothing is persisted)
.\.venv\Scripts\python.exe -m cipherus invoice inspect .\invoice.json

# Parse + verify + risk-assess; optional intent matching and read-only duplicate candidates
.\.venv\Scripts\python.exe -m cipherus invoice verify .\invoice.json `
  --intent .\intent.json --now 1800000000 --trusted-issuer "Acme Ltd"

# Same, using an existing invoice store read-only for duplicate detection
.\.venv\Scripts\python.exe -m cipherus invoice verify .\invoice.json --db .state\invoices.sqlite3

# Show stored duplicate links, risk and intent association for an invoice ID or record ID
.\.venv\Scripts\python.exe -m cipherus invoice duplicates INV-2027-001 --db .state\invoices.sqlite3
```

`invoice inspect`/`invoice verify` never write to the document store; `invoice verify` exits `0` when verification passes and `1` when it fails (risk/duplicate findings are always in the JSON output).

### Payment Intent CLI

```powershell
# Generate an issuer key and store it in a local, git-ignored .env-style file
.\.venv\Scripts\python.exe -m cipherus keygen --env-file .issuer.env

# Load CIPHERUS_ISSUER_PRIVATE_KEY from that file (never pass secrets on shared command lines)
$env:CIPHERUS_ISSUER_PRIVATE_KEY = ((Get-Content .issuer.env | Select-String '^CIPHERUS_ISSUER_PRIVATE_KEY=').Line -split '=',2)[1]

.\.venv\Scripts\python.exe -m cipherus create-intent `
  --recipient utest1... `
  --amount 10000 `
  --invoice-id INV-2026-0001 `
  --purpose "Invoice payment" `
  --ttl 900 --out .state\intent.json

# First verification records the intent; later ones are rejected as duplicates
.\.venv\Scripts\python.exe -m cipherus verify-intent --file .state\intent.json `
  --db .state\intents.sqlite3 --require-shielded

# Exit code 1 with code "duplicate_intent"
.\.venv\Scripts\python.exe -m cipherus verify-intent --file .state\intent.json `
  --db .state\intents.sqlite3
```

`--recipient` must be a shielded testnet address by default (`--allow-transparent` is an explicit policy exception). `verify-intent` never accepts a private key.

## Signed Payment Intent (protocol version 1)

Fields: `protocol_version`, `intent_id`, `network`, `recipient_address`, `amount`, `asset`, `invoice_id`, `purpose`, `created_at`, `expires_at`, `nonce`, `issuer_public_key`, `signature`.

- **Network:** only `zcash-testnet`; mainnet/regtest/other values are rejected.
- **Asset / amount:** `ZEC`, integer **zatoshis**, `1 .. 21,000,000 * 10^8`; floats, strings, booleans, zero and negatives are rejected.
- **Address:** testnet Sapling (`ztestsapling1…`), testnet transparent (`tm…`/`t2…`), or **ZIP-316 Revision 0** testnet Unified Address (`utest1…`), decoded/checksummed offline. Revision 2 (`zutest…`/`tutest…`) is explicitly unsupported in protocol v1.
- **Canonical serialization:** UTF-8 JSON with lexicographically sorted keys, no insignificant whitespace, no floats, no HTML escaping, only the fixed signed fields. Allowed unicode is NFC. Duplicate JSON keys, unknown fields, missing fields are rejected.
- **Signature:** Ed25519 over `b"CIPHERUS-PAYMENT-INTENT-V1\n" || canonical_payload_bytes(intent_without_signature)`. Keys and signatures are unpadded base64url. Non-canonical encodings are rejected.
- **Time:** `created_at`/`expires_at` are integer Unix seconds; lifetime 1 s–24 h; `now >= expires_at` is `expired`; `created_at > now + 300 s` is `not_yet_valid`.
- **Replay:** `IntentStore` (SQLite) atomically records `intent_id` and `nonce`; duplicates return `duplicate_intent` / `duplicate_nonce`. Invalid, expired and policy-rejected intents are never recorded, so garbage cannot burn a victim's identifiers.
- **Issuer authentication only:** a valid signature proves possession of the issuer's Ed25519 private key. It does **not** prove the issuer's legal identity, authority, or that the invoice is truthful. Bind keys to verified organizations in a separate registry/HSM/PKI layer.

## Treasury Policy Engine (Milestone 003)

The Treasury Policy Engine is the deterministic, configurable gate between a validated Payment Intent and the approval/payment pipeline. It exists so financial rules (limits, approval thresholds, budgets, recipient trust, invoice reuse, network/asset allowlists) are enforced **before** any approval is collected or any wallet action happens. `ALLOW` means the policy permits the payment; it does **not** mean the payment was executed. Policy evaluation uses no AI/ML.

### Evaluation flow

```text
Payment Intent
   ↓ signature/fields/time validation
Treasury Policy Engine  ── persists decision snapshot (+ budget reservation if authorizing)
   ├── BLOCK             → rejected; never reaches approvals or PaymentOrchestrator broadcaster
   ├── REQUIRE_APPROVAL  → existing signed approval system (v2, bound to decision/policy) → verify → PaymentOrchestrator
   └── ALLOW             → PaymentOrchestrator (no approvals required)
                                  ↓
                    approved → broadcasting → broadcast → confirmed / failed / expired
```

### Implemented rules

- **Payment limits:** `min_amount_zatoshis`, `max_amount_zatoshis`, `daily_limit_zatoshis`, `monthly_limit_zatoshis`, `recipient_limit_zatoshis` with `recipient_limit_period` = `daily` | `monthly` | `all_time` (UTC calendar day/month). `None` disables a budget limit.
- **Approval thresholds by amount:** ordered `approval_tiers = ((threshold, approvals), …)`, first threshold must be `0`. Default illustrative tiers: 0–10 TAZ → 1, 10–50 TAZ → 2, >50 TAZ → 3. Per amount the most specific tier is used.
- **Recipient security:**
  - `trusted_recipients` is an explicit administrator-configured allowlist in the policy;
  - a trusted recipient needs `trusted_recipient_approval_reduction` fewer approvals (default 1);
  - a first-time recipient (no active prior payment) needs `new_recipient_extra_approvals` extra approvals (default 1);
  - a returning recipient **not** in the trusted list gets `returning_untrusted_extra_approvals` extra approvals (default 0) and is flagged `RETURNING_UNTRUSTED_RECIPIENT`; prior payment history never grants trusted status or reduces the base tier;
  - if required approvals exceed `len(allowed_approval_roles)`, the result is `BLOCK` with `APPROVAL_CAPACITY_EXCEEDED` (fail closed; default new-recipient >50 TAZ needs 4 approvals but only 3 roles exist → blocked unless policy changes).
  - trusted recipients are validated testnet addresses; other recipients are still validated by the Payment Intent layer.
- **Invoice/intent protection:** duplicate `invoice_id` across prior authorizing (`ALLOW`/`REQUIRE_APPROVAL`) decisions is `BLOCK` `DUPLICATE_INVOICE` when `block_duplicate_invoice=True`; reusing an `intent_id` with a different signed payload is `BLOCK` `INTENT_REUSED`; expired intents are `BLOCK` `INTENT_EXPIRED`; an already-decided intent returns its original decision (idempotent) and is never silently re-evaluated under a new policy (`POLICY_SUPERSEDED`).
- **Network/asset:** `allowed_networks` (default `zcash-testnet`) and `allowed_assets` (default `ZEC`); mismatches block with `NETWORK_NOT_ALLOWED`/`ASSET_NOT_ALLOWED`/`UNSUPPORTED_*`. Transparent recipients are blocked unless `allow_transparent_recipients=True`.
- **Budgets:** authorizing decisions atomically insert a `reserved` budget reservation; active spending = committed reservations plus reserved ones whose intent expiry has not passed. Confirmed payments become `committed`; failed/expired/unbroadcast ones are `released`. Concurrent evaluations are serialized with SQLite `BEGIN IMMEDIATE`, so two simultaneous evaluations cannot both consume the same remaining budget (tested with 8 threads).

### Example configuration

```python
from cipherus.policies import TreasuryPolicy, EvaluationContext
from cipherus.policy import evaluate_policy

policy = TreasuryPolicy(
    policy_id="cipherus-treasury",
    version=1,
    max_amount_zatoshis=10 * 100_000_000,          # 10 TAZ per transaction
    min_amount_zatoshis=1,
    daily_limit_zatoshis=100 * 100_000_000,        # 100 TAZ / UTC day
    monthly_limit_zatoshis=500 * 100_000_000,      # 500 TAZ / UTC month
    recipient_limit_zatoshis=50 * 100_000_000,     # 50 TAZ per recipient
    recipient_limit_period="monthly",
    approval_tiers=((0, 1), (10 * 100_000_000, 2), (50 * 100_000_000, 3)),
    allowed_approval_roles=("compliance", "risk", "treasury"),
    required_approval_roles=(),                    # e.g. ("compliance",) to force a role
    trusted_recipients=("utest1…",),
    trusted_recipient_approval_reduction=1,
    new_recipient_extra_approvals=1,
    returning_untrusted_extra_approvals=0,
    block_duplicate_invoice=True,
    allowed_networks=("zcash-testnet",),
    allowed_assets=("ZEC",),
    allow_transparent_recipients=False,
    effective_from=None,
    expires_at=None,
)

# Pure, deterministic evaluation (no storage, no side effects):
decision = evaluate_policy(intent, EvaluationContext(), policy, now=1_800_000_001)
```

Stateful evaluation uses `PolicyStore` + `PolicyEngine` and persists the decision/budget atomically:

```python
from cipherus.policy_store import PolicyStore
from cipherus.policy import PolicyEngine

store = PolicyStore("state.sqlite3")
store.add_policy(policy, now=1_800_000_000)       # immutable version 1
engine = PolicyEngine(store)
decision = engine.evaluate(intent, now=1_800_000_001)
```

### Example decisions

With the default policy, a fresh recipient and 20,000 zats:

```json
{
  "decision": "REQUIRE_APPROVAL",
  "reason_codes": ["APPROVAL_REQUIRED", "NEW_RECIPIENT"],
  "required_approvals": 2,
  "required_roles": [],
  "allowed_roles": ["compliance", "risk", "treasury"],
  "policy_version": 1
}
```

- **ALLOW:** `trusted_recipients` contains the recipient and amount < 10 TAZ → tier 1 − trusted reduction 1 = 0 approvals, reasons `POLICY_ALLOWED`, `TRUSTED_RECIPIENT`; a `reserved` budget row is created.
- **REQUIRE_APPROVAL:** new recipient at 20,000 zats → tier 1 + new-recipient 1 = 2 approvals, reasons `APPROVAL_REQUIRED`, `NEW_RECIPIENT`; approvals must be v2 statements bound to this decision.
- **BLOCK:** amount above `max_amount_zatoshis` → `AMOUNT_ABOVE_MAXIMUM`; or duplicate invoice → `DUPLICATE_INVOICE`; or budget exceeded → `DAILY_LIMIT_EXCEEDED`; multiple simultaneous failures are all reported. No budget reservation is created and `PaymentOrchestrator.approve`/`execute` cannot proceed.

`python -m cipherus policy-demo` runs these three cases offline against a temporary SQLite store.

### Policy versioning and cryptographic integrity

- `TreasuryPolicy` is immutable; `policy_hash = SHA-256("CIPHERUS-TREASURY-POLICY-V1\n" || canonical_json(all fields))`.
- Policy versions are append-only in `treasury_policies`; SQLite triggers reject `UPDATE`/`DELETE`. Version > 1 must set `previous_hash` to the previous active hash, versions must be sequential, and re-adding a version with different content raises `policy_version_conflict`.
- Every load recomputes the hash and checks row identity (`policy_integrity_error` on mismatch). A tampered/expired/missing policy fails closed: `PolicyEngine.evaluate` raises `PolicyError` or returns `BLOCK`, never `ALLOW`.
- Each decision has a deterministic ID (`pd_…`) and `decision_hash` over its canonical snapshot (intent ID/hash/invoice, decision, reason codes, explanation, approval counts/roles, policy ID/version/hash, evaluation timestamp, spending/budget snapshot). Decisions are append-only and hash-checked when loaded (`decision_integrity_error` on tampering).
- An intent's first decision governs it. Same intent/hash/policy before expiry returns the same decision idempotently; a policy change yields `POLICY_SUPERSEDED` rather than silently re-authorizing. If the policy's `effective_from`/`expires_at` window or the intent expiry closes later, re-evaluation returns `BLOCK` while the original snapshot remains in history.

### Integration with signed approvals

- `approvals.py` keeps legacy **v1** statements for existing callers/tests and adds **v2** statements with fields: `policy_decision_id`, `policy_id`, `policy_version`, `policy_hash`, `required_approvals`, `required_roles`, `allowed_roles` (plus intent ID/hash, role, approver key, timestamps, nonce, Ed25519 signature under a separate `…-APPROVAL-V2` domain).
- `create_approval(..., decision=decision)` creates v2 statements; `evaluate_approvals(..., decision=decision)` rejects v1 statements (`approval_not_bound_to_policy`), wrong decision (`decision_mismatch`), wrong policy version/hash (`policy_version_mismatch`, `policy_hash_mismatch`), changed approval configuration (`approval_config_mismatch`), wrong intent (`decision_intent_mismatch`) and role violations. The existing `ApprovalPolicy`/signature/deduplication/threshold logic is reused, not duplicated.
- `PaymentOrchestrator(..., policy_engine=engine)`: `approve(intent, approvals, decision_id=...)` requires a current `ALLOW`/`REQUIRE_APPROVAL` decision; `execute` re-checks the decision is still current and the policy still active/effective before the first broadcast, failing closed (`policy_superseded`, `policy_expired`, `decision_integrity_error`) and marking the payment failed/releasing its reservation if authorization went stale. Once a tx is broadcast, reconciliation/confirmation continues. Confirmation commits the reservation; definite rejection/expiry releases it. The legacy no-`policy_engine` path and all existing reconciliation/idempotency tests are preserved.

### Security limitations and future plans

- **Implemented:** deterministic offline evaluator, SQLite versioning/decisions/reservations, atomic budget enforcement, v2 approval binding, orchestrator gating/accounting, 90 unit + 17 integration tests, and a real testnet A→B payment through the policy flow.
- **Limitations:** policy hashes detect accidental/corrupted DB data but are not externally anchored (an attacker who can rewrite the whole DB could rewrite policy + hash); production should sign policies with an admin key and anchor hashes/Merkle roots externally. Budget/limits are global to this store, not per-legal-entity/asset until extended. UTC calendar periods are fixed. Reserved budget expires with the intent; a payment confirmed after reservation expiry can still commit it, so operators must size limits with that in mind. Duplicate-invoice blocking is strict across all policies and persists even if a payment later fails; an explicit new policy/version or admin process would be needed to override. `PolicyEngine.evaluate` rejects caller-supplied spending/history contexts; only the structured `InvoicePolicyContext` (Milestone 004) is accepted, and invoice rules can only add blocks/approvals. Approver/issuer keys in the spike remain ephemeral; no HSM/KMS, fraud AI or ZKML is implemented.
- **Future:** signed policy governance, externally anchored decision log, per-entity/asset budgets, policy-driven required-role rules (e.g. compliance mandatory above a threshold), treasury reservation TTL/renewal policies, multi-tenant store, and admin UI/API.

## Invoice Intelligence Layer (Milestone 004)

The Invoice Intelligence Layer sits **before** the Treasury Policy Engine: it turns an untrusted invoice document into a typed, provenance-carrying assessment (verification + duplicates + risk + optional Payment Intent match) and hands a small structured `InvoicePolicyContext` to the existing deterministic policy engine. It never broadcasts, never creates or modifies a Payment Intent, never calls the network or an AI/LLM service, and never decides payment authorization itself.

### Supported formats and ingestion safety

| Input | Handling | Limits / notes |
|---|---|---|
| **JSON** (`.json`) | Strict JSON object; duplicate keys, `NaN`/`Infinity` and floats-as-money pitfalls rejected (`parse_float=Decimal`); optional Ed25519 issuer signature | Max 5 MiB (`MAX_DOCUMENT_BYTES`), UTF-8 only |
| **Plain text** (`.txt`) | Line-based `Label: value` parser with explicit aliases | Max 5 MiB; UTF-8; ambiguous labels stay ambiguous |
| **PDF** (`.pdf`) | Text extracted with `pypdf`; encrypted PDFs rejected, page limit 50, no JavaScript/macros/embedded files executed | Scanned/image-only PDFs yield no text (`NO_EXTRACTABLE_TEXT`), no OCR |
| **PNG / JPEG** | Signature, basic structure and dimensions validated; file hashed and stored as metadata | **No OCR**: parser returns no fields and an explicit `OCR_NOT_SUPPORTED` finding, which fails verification and blocks payment |

Ingestion checks the declared extension against content signatures, enforces size/page limits, rejects empty/binary/unsupported/encrypted/malformed inputs, sanitizes filenames, and (for `ingest_path(..., base_dir=...)`) blocks `..`/symlink escapes. The returned `IngestedDocument` contains only the SHA-256 hash, sanitized metadata and extracted text — **never the raw original bytes**.

### Parsing, money and provenance

- Every field is an `ExtractedField` carrying normalized value, raw value, source location (`line N` / `json:$.path`), bounded source snippet, extraction method, confidence and validation status (`VALID` / `INVALID` / `AMBIGUOUS` / `MISSING` / `UNVERIFIED`). Line items carry per-item provenance; parse issues carry stable codes.
- Monetary values are parsed as `decimal.Decimal` and converted exactly to **integer minor units** (ZEC = 8 decimals/zatoshis; USD/EUR/GBP/CHF/CAD/AUD = 2; JPY = 0). Too many decimals → `INVALID_AMOUNT` (never rounded). Binary floats are never used for money.
- Dates must be ISO `YYYY-MM-DD`; slash/word formats are flagged `AMBIGUOUS_DATE`, not guessed. Missing or conflicting values are never inferred. Conflicting aliases (`amount` vs `total`, two payment addresses) become `AMBIGUOUS_*` / `CONFLICTING_PAYMENT_INSTRUCTIONS`.
- **JSON signatures:** `sign_json_invoice` / `verify_json_invoice_signature` implement optional Ed25519 over `b"CIPHERUS-INVOICE-JSON-V1\n" || canonical_json(payload without "signature")`. Valid means the signing key signed this exact canonical payload; it does **not** prove the issuer's legal identity (use `--trusted-issuer`/`--trusted-key` or `--issuer-public-key` context). Text/PDF/PNG/JPEG have no signature container and are reported as `NOT_SUPPORTED` / unsigned, never as verified.
- Document SHA-256 identifies bytes relative to a known hash; it is not issuer authentication.

### Verification findings

Deterministic findings with `INFO` / `WARNING` / `ERROR` / `CRITICAL` severity; any `ERROR`/`CRITICAL` makes verification `FAILED`:

- Structure: `MISSING_REQUIRED_FIELD` (invoice ID, issuer name, amount, currency, issue/due date, payment destination, description), `INVALID_INVOICE_ID`, `INVALID_FIELD`, invalid/ambiguous parser findings.
- Money: `INVALID_AMOUNT`, `AMOUNT_OUT_OF_RANGE` (ZEC supply cap), `UNSUPPORTED_CURRENCY`, `CURRENCY_MISMATCH` (expected asset), `CURRENCY_INCONSISTENCY` (e.g. non-ZEC invoice with a Zcash destination).
- Financial consistency: `FINANCIAL_INCONSISTENCY` (`subtotal + tax != total`, or line items + tax != total), `LINE_ITEM_TOTAL_MISMATCH`, `INVALID_LINE_ITEM`.
- Dates: `EXPIRED_INVOICE` (UTC date after due date), `DUE_BEFORE_ISSUE`, `INVALID_DATE`, `AMBIGUOUS_DATE`.
- Destination/network: `INVALID_PAYMENT_ADDRESS`, `MISSING_NETWORK`, `UNSUPPORTED_NETWORK`, `NETWORK_MISMATCH`, `CONFLICTING_PAYMENT_INSTRUCTIONS`, `TRANSPARENT_PAYMENT_ADDRESS` (warning; policy still decides).
- Authenticity evidence: `INVALID_SIGNATURE` (critical), `UNSIGNED_DOCUMENT` (warning), `SIGNATURE_NOT_VERIFIABLE` (info), `SIGNATURE_VALID` (info), `ISSUER_KEY_NOT_TRUSTED` (warning, explicit trusted-key set), `DOCUMENT_HASH_MISMATCH` (critical, expected hash supplied).

### Duplicate detection (4 outcomes, persisted)

All potentially duplicate documents are **retained and reported**, never silently discarded:

1. **Exact document duplicate** — identical SHA-256 (`detection_method = document_sha256`, similarity 100).
2. **Exact normalized invoice duplicate** — same normalized issuer, invoice ID, currency and amount even when bytes/format/formatting differ (`normalized_invoice_key`).
3. **Semantic similarity** — deterministic `difflib.SequenceMatcher` over normalized issuer, invoice ID and text fingerprint, with identical currency+amount required, a 14-day issue-date window (configurable) and a fixed 0–100 similarity score (not a probability). Thresholds produce `LIKELY_DUPLICATE` (score ≥ 85 with close date and very close ID/text) or `POSSIBLE_DUPLICATE`.
4. Otherwise `NO_DUPLICATE`.

`InvoiceIntelligence.process_document` performs candidate reading, duplicate detection, verification, risk scoring and insert inside one SQLite `BEGIN IMMEDIATE` transaction, so concurrent ingestion of the same document is serialized: the first transaction stores it, later ones see it and are classified `EXACT_DUPLICATE`.

### Risk assessment (deterministic, not a fraud probability)

`assess_invoice` sums fixed rule points into a capped **0–100 risk score** and maps it to `LOW` (< 20), `MEDIUM` (20–49), `HIGH` (50–79) or `CRITICAL` (≥ 80, or any of `EXACT_DUPLICATE`, `INVALID_SIGNATURE`, `DOCUMENT_HASH_MISMATCH`). Identical inputs always produce identical scores, reason codes, explanations, indicators and recommended action. Documented reason codes include `UNKNOWN_ISSUER`, `AMOUNT_MISMATCH`, `RECIPIENT_MISMATCH`, `NETWORK_MISMATCH`, `CURRENCY_MISMATCH`, `INVOICE_ID_MISMATCH`, `EXACT_DUPLICATE`, `LIKELY_DUPLICATE`, `POSSIBLE_DUPLICATE`, `EXPIRED_INVOICE`, `INVALID_SIGNATURE`, `MISSING_REQUIRED_FIELD`, `FINANCIAL_INCONSISTENCY`, `CONFLICTING_PAYMENT_INSTRUCTIONS`, `INVALID_PAYMENT_ADDRESS`, `UNUSUAL_AMOUNT`, `UNEXPECTED_RECIPIENT`, `UNSIGNED_DOCUMENT`, `VERIFICATION_FAILED`, and others.

- **Unknown issuer** is reported unless the issuer display name (normalized) or a valid signing key is in the explicit `RiskContext` allow-list — an issuer name inside the document is never trusted by itself.
- **Recommended action:** `BLOCK` for `CRITICAL`, exact duplicates, failed verification or a hard intent mismatch; `REQUIRE_REVIEW` for likely duplicates / incomplete or review-level matching; `REQUIRE_ADDITIONAL_APPROVAL` for `MEDIUM`/`HIGH` risk or possible duplicates; otherwise `PROCEED_UNDER_TREASURY_POLICY`.
- **Limits:** a `LOW` score means the configured rules found no elevated indicator, not that the invoice is legitimate. Scores are not calibrated probabilities and must not be presented as fraud likelihood.

### Payment Intent matching

`match_invoice_to_intent` compares invoice ID, currency/asset, exact amount, payment destination, network, due date and description/purpose and returns:

| Outcome | Meaning |
|---|---|
| `MATCH` | All checked fields agree and the invoice is not past due |
| `MISMATCH` | At least one hard mismatch: invoice ID, amount, recipient, network, currency (no implicit conversion), or expired invoice |
| `INCOMPLETE` | A required comparison field is missing on the invoice or the intent |
| `REQUIRES_REVIEW` | No hard mismatch and nothing missing, but purpose differs or non-ZEC currency needs explicit conversion (step-level `REVIEW`) |

The matcher is a pure function: it **never modifies the Payment Intent** and never substitutes the invoice address for the intent recipient. A mismatch requires a new, explicitly created and validated Payment Intent. The same check is available for an already stored record via `InvoiceIntelligence.match_record_to_intent(record_id, intent)`.

### Integration with the Treasury Policy Engine

`TreasuryPolicy` fields and its canonical hash are **unchanged** (existing persisted policies remain valid; default v1 hash is still `07433633…7cf687`). Instead, `EvaluationContext` gains an optional `invoice: InvoicePolicyContext` carrying only facts: `risk_level`, `risk_score`, `verification_passed`, `reason_codes`, `duplicate_outcome`, `match_outcome`. `PolicyEngine.evaluate` accepts only this field from callers and still derives all spending, history and duplicate-invoice facts from its SQLite store; `PaymentOrchestrator.evaluate_policy(..., invoice_context=...)` passes it through.

The policy rules are fixed in this version and always **add** constraints (never relax existing treasury rules or lower required approvals):

| Invoice context | Policy effect |
|---|---|
| `risk_level = CRITICAL` | **BLOCK** (`INVOICE_RISK_CRITICAL`) |
| `verification_passed = false` | **BLOCK** (`INVOICE_VERIFICATION_FAILED`) |
| `duplicate_outcome = EXACT_DUPLICATE` | **BLOCK** (`INVOICE_EXACT_DUPLICATE`) |
| `match_outcome = MISMATCH` | **BLOCK** (`INVOICE_MISMATCH` + mapped `INVOICE_RECIPIENT_MISMATCH` / `INVOICE_AMOUNT_MISMATCH` / `INVOICE_NETWORK_MISMATCH` / `INVOICE_CURRENCY_MISMATCH` / `INVOICE_ID_MISMATCH` / `INVOICE_PURPOSE_MISMATCH`) |
| `CONFLICTING_PAYMENT_INSTRUCTIONS` in reason codes | **BLOCK** (`INVOICE_CONFLICTING_INSTRUCTIONS`, `INVOICE_MISMATCH`) |
| `risk_level = MEDIUM` | +1 required approval (`INVOICE_MEDIUM_RISK`) |
| `risk_level = HIGH` | +2 required approvals (`INVOICE_HIGH_RISK`) |
| `duplicate_outcome = POSSIBLE_DUPLICATE` | +1 required approval (`INVOICE_POSSIBLE_DUPLICATE`) |
| `duplicate_outcome = LIKELY_DUPLICATE` | +2 required approvals (`INVOICE_LIKELY_DUPLICATE`) |
| `match_outcome = INCOMPLETE` / `REQUIRES_REVIEW` | +1 required approval (`INVOICE_MATCH_REQUIRES_REVIEW`) |
| `risk_level = LOW`, `NO_DUPLICATE`, `NOT_CHECKED`/`MATCH` | no extra requirement (`INVOICE_LOW_RISK` recorded); follows existing treasury rules |

Additional approvals combine as the **maximum** extra requirement, not a sum. If the resulting requirement exceeds `len(policy.allowed_approval_roles)`, the existing `APPROVAL_CAPACITY_EXCEEDED` block fires (fail closed). A risk score never overrides an explicit block: a `LOW`/0-score context with `EXACT_DUPLICATE`, failed verification or mismatch still blocks, and an explicit treasury block (e.g. `AMOUNT_ABOVE_MAXIMUM`, `TRANSPARENT_RECIPIENT_NOT_ALLOWED`) remains in force alongside `INVOICE_LOW_RISK`. V2 approvals bind to the resulting invoice-aware `PolicyDecision` unchanged.

### Persistence and retention

`InvoiceStore` (SQLite, same `BEGIN IMMEDIATE` pattern as `PolicyStore`) persists per record: `record_id` (`inv_…`), document SHA-256, format, sanitized filename, size/pages, ingestion metadata, normalized invoice with provenance, verification result, duplicate result plus per-match rows in `invoice_duplicate_matches`, risk assessment, optional intent association (`intent_id`, `intent_hash`, match result), timestamps, parser version and processing version (`invoice-intelligence-1.0`).

- **No raw document content by default:** original bytes and extracted full text are never stored; per-field `source_text` snippets and parse-issue messages are stripped unless `store_source_text=True` is explicitly requested.
- **Retention:** records may be stored with `retention_days=N` (`retain_until = created_at + N*86400`). `InvoiceStore.purge_expired(now=..., dry_run=...)` removes expired records and any duplicate links referencing or originating from them. Records created without a retention deadline are kept indefinitely.
- Stored JSON is parsed defensively; malformed stored data raises `InvoiceStoreError("invoice_integrity_error")` (fail closed).

### Security limitations (Milestone 004)

- No OCR: scanned/image invoices cannot be paid automatically (verification fails and policy blocks). No PDF signature (PAdES/PKCS#7) validation or PDF JavaScript execution; only JSON carries an Ed25519 signature container.
- A valid JSON signature proves possession of the signing key, not legal identity/authority; trusted keys/names are operator-supplied context. No certificate chain, revocation, HSM/KMS or timestamp authority.
- Deterministic duplicate similarity can flag separate recurring invoices from the same issuer with the same amount/date and very similar IDs as `LIKELY_DUPLICATE`; such cases require extra approvals, are persisted, and are never silently dropped. Tune context/thresholds only via code changes and tests.
- The deterministic invoice risk score is a transparent rule sum capped at 100, not a calibrated probability; the deterministic layer itself uses no ML/AI and no external reputation or sanctions lists (the separate AI Fraud Intelligence Layer of Milestone 005 is described above).
- Email/website/bank/wallet detail fields are parsed and stored only as informational strings and are not authenticated; only the payment destination, network and monetary fields are verified for payment purposes.
- `InvoiceStore` is local SQLite without encryption at rest; it stores financial metadata (not raw documents) and should be protected like the policy/payment databases.
- Invoice/policy integration rules are fixed for policy version 1 (the policy schema and hash were intentionally not changed); a future policy version may make the approval increments configurable.

## AI Fraud Intelligence Layer (Milestone 005)

Milestone 005 adds a separate, local, explainable financial-anomaly subsystem that complements — never replaces — the deterministic checks of Milestone 004. It does **not** wrap an LLM and makes no external AI/network calls. It analyzes structured invoice attributes and an explicitly supplied authorized-payment baseline to surface behavior that exact validation may miss: unusual amounts, unexpected destination changes for a known issuer, abnormal frequency, suspicious near-duplicates, odd issuer history and suspicious combinations of individually valid attributes.

**Hard boundaries:** the AI layer never broadcasts payments, never signs approvals, never modifies a Payment Intent and never authorizes a payment. Missing features, invalid inputs, schema mismatches and missing/corrupted model artifacts produce `INDETERMINATE` / `MODEL_UNAVAILABLE` and a fail-safe review requirement — never `ALLOW`. No seed phrases, spending/viewing keys, RPC credentials, raw wallet databases, private transaction histories or original invoice documents are sent anywhere or used as features.

### Feature schema (`fraud-features-v1`)

35 typed features with documented definition, source, range and missing-value policy (`cipherus/fraud_features.py`, schema hash derived from the definitions). Raw payment amounts stay exact integers; for model analysis only they are mapped to logarithms/ratios (never used to construct or modify a payment amount). Missing data is `None`, imputed with training medians at inference and reported in `imputed_features` / `missing_features`.

| Group | Features |
|---|---|
| Amount / invoice content | `amount_log_minor`, `log_amount_ratio_to_median`, `amount_excess_over_max_ratio`, `amount_below_min_ratio`, `amount_robust_deviation`, `tax_to_subtotal_ratio`, `line_item_count`, `invoice_age_days`, `days_until_due` |
| Identifier / document evidence | `invoice_id_length`, `invoice_id_digit_ratio`, `invoice_id_similarity_to_last`, `invoice_id_pattern_change`, `duplicate_similarity_max`, `duplicate_outcome_level`, `missing_required_field_count`, `verification_error_count`, `parse_issue_count`, `conflicting_instructions_flag` |
| Recipient | `recipient_known_to_issuer`, `recipient_new_for_issuer`, `recipient_change_frequency` |
| Issuer | `issuer_known`, `issuer_trusted` (explicit context only), `issuer_prior_invoice_count`, `issuer_prior_currency_mismatch`, `issuer_prior_verification_failure_rate`, `issuer_prior_duplicate_rate` |
| Temporal | `days_since_previous_invoice`, `invoices_last_30_days`, `invoice_frequency_spike` |
| Cross-feature | `cross_new_recipient_amount_excess`, `cross_recipient_change_duplicate_similarity`, `cross_id_change_amount_excess`, `cross_frequency_spike_amount_deviation` |

### Synthetic dataset (`data/fraud/v1/`)

Generated by `python -m cipherus fraud generate-dataset` with a fixed seed (`20261215`) and fixed clock (`2027-01-15T08:00:00Z`), so the dataset hash is reproducible. All entities, issuers, invoices, addresses and histories are fictional and synthetic.

- **Size:** 1,632 invoices across 48 synthetic issuer groups (each group contains every class). Class distribution: `NORMAL` 672 (41.2%), `SUSPICIOUS` 240, `MANIPULATED` 240, `DUPLICATE` 240, `ANOMALOUS` 240 (positive rate 58.8%).
- **Splits by entity group (no leakage):** train 29 groups / 986 samples, validation 8 groups / 272 samples, test 11 groups / 374 samples. A group appears in exactly one split; the test split is never used for training or threshold selection.
- **Classes (distinction documented in code):** `NORMAL` = ordinary behavior plus difficult benign-but-unusual cases (large plausible amount, legitimately new recipient, busy period, round amount/high tax, new issuer without history); `SUSPICIOUS` = several weak contextual warning signs (behavior, not confirmed fraud); `MANIPULATED` = altered destination/totals/ID near-copy indicators; `DUPLICATE` = high similarity to a prior invoice with changed details; `ANOMALOUS` = amount/frequency/issuer-history outliers without asserting intent. **A suspicious or anomalous invoice is not automatically fraudulent.**
- **Difficult negatives:** every group contains a forced benign-unusual variant; there are 70 difficult benign cases in the test split alone.
- **Integrity:** `dataset.json` + `metadata.json` store the dataset SHA-256, seed, generation parameters, schema version/hash and summary; `load_dataset` fails on hash/version/schema changes.

### Model selection and training

No numpy/scikit-learn is present in the environment, so both candidate backends are implemented in pure Python and trained/evaluated reproducibly (`cipherus/fraud_model.py`, `cipherus/fraud_training.py`):

- **`gradient_boosted_trees`** — histogram-based gradient boosted decision trees (logistic loss, depth 3, 60 trees, learning rate 0.08, 24 bins, median imputation) with an exact additive per-feature contribution decomposition.
- **`logistic_regression`** — standardized L2-regularized logistic regression used as a transparent comparison baseline.

Training config: `seed=42`, threshold grid 0.20–0.85 with a **false-positive-rate cap of 5% on validation**, selection by F1 under the cap, tie-breaks by lower FPR, PR-AUC, precision. Model artifacts are **JSON only** (never pickle), with feature names/order, schema version/hash, medians, thresholds, dataset version/hash, training config, timestamp and metrics enclosed by `artifact_sha256` (SHA-256 of the canonical payload). Loading verifies format, checksum, expected metadata checksum/version, schema and value sanity; tampered/corrupted/incompatible artifacts fail closed.

**Validation comparison (selection data, not test performance):**

| Backend | Threshold | Precision | Recall | F1 | FPR | PR-AUC | Difficult-benign FP |
|---|---|---|---|---|---|---|---|
| **gradient_boosted_trees (selected)** | 0.78 | 1.000 | 0.9688 | **0.9841** | 0.000 | 0.9986 | 0 / 58 |
| logistic_regression | 0.39 | 0.9695 | 0.9938 | 0.9815 | 0.0446 | 0.9965 | 5 / 58 |

GBDT was selected because it matched logistic regression's F1 while achieving zero validation FPR and better PR-AUC/difficult-benign behaviour (the FPR cap is the primary financial-safety constraint).

### Evaluation on the untouched synthetic test split

`python -m cipherus fraud evaluate` evaluates **only** the 374 test samples / 11 unseen synthetic issuer groups at the saved decision threshold 0.78 (`medium=0.78`, `high=0.90`, `critical=0.97`, `min_coverage=0.55`):

| Metric | Value |
|---|---|
| Confusion matrix | TP 216 · FP 2 · TN 152 · FN 4 |
| Precision | 0.9908 |
| Recall | 0.9818 |
| F1 | 0.9863 |
| Accuracy | 0.9840 |
| False positive rate | 0.0130 (2 / 154 negatives) |
| False negative rate | 0.0182 (4 / 220 positives) |
| PR-AUC (average precision) | 0.9991 |

Per-class flag rate: `NORMAL` 2/154 (1.30%), `SUSPICIOUS` 52/55 (94.5%), `MANIPULATED` 55/55 (100%), `DUPLICATE` 55/55 (100%), `ANOMALOUS` 54/55 (98.2%).

**False positive analysis:** both false positives are difficult benign `NORMAL` invoices (`benign_new_recipient` score 0.887; `benign_large_amount` score 0.783). Difficult-benign subset: 2 / 70 flagged (2.86% FPR, mean score 0.141). These are exactly the cases where review/extra approval is acceptable rather than automatic blocking: under policy they would add approvals, not a block, unless combined risk reaches CRITICAL.

**False negative analysis:** the 4 missed positives are one `ANOMALOUS` frequency-spike invoice (score 0.621) and three `SUSPICIOUS` invoices combining only moderate amount elevation with a new recipient (scores 0.741–0.773, just below the 0.78 threshold). This reflects the deliberately soft "suspicious ≠ fraud" boundary and is why a single score threshold is complemented by deterministic checks and policy approvals rather than treated as a verdict.

**Coverage gate:** 24 of 374 test invoices (6.4%) have no/insufficient authorized history and would return `INDETERMINATE` (review) in production instead of a forced score. The tables above describe model discrimination on the synthetic test split; production additionally applies the fail-safe coverage gate.

> **Synthetic-evaluation limitation:** these numbers are measured on a reproducible synthetic dataset generated from the same scenario family used for training (held-out issuer groups, not held-out scenario types). They demonstrate that the pipeline learns and generalizes across synthetic entities; they **do not** establish real-world fraud-detection capability, and the scores are not calibrated probabilities of fraud. Real deployment requires approval of sanitized real data, out-of-time validation, calibration and human review.

### Explainability and fail-safe inference

`FraudIntelligence.assess_features` / `assess_invoice` return a `FraudPrediction` with: `status`, `prediction` (`NORMAL` / `SUSPICIOUS` / `INDETERMINATE` / `UNAVAILABLE`), integer `risk_score` 0–100, `risk_level`, `recommended_action`, `reasons`, human-readable `explanation`, top contributing features (observed value vs expected reference, direction `INCREASES_RISK` / `DECREASES_RISK` / `NEUTRAL`, additive model contribution, imputed flag), all feature values, missing/imputed lists, coverage, heuristic `confidence` with basis, model/feature-schema versions, artifact hash, dataset versions, timestamp, `score_is_probability=false` and explicit limitations.

- **Attributions:** for GBDT, the per-feature values sum exactly (with base/root values) to the model margin; for logistic regression they are `weight × standardized value`. They explain the model output, not causation.
- **Reason codes** are derived deterministically from observed feature patterns: `UNEXPECTED_RECIPIENT_CHANGE`, `AMOUNT_DEVIATION`, `UNUSUAL_INVOICE_FREQUENCY`, `UNUSUAL_INVOICE_ID_STRUCTURE`, `SIMILAR_INVOICE_WITH_DIFFERENCES`, `SUSPICIOUS_ATTRIBUTE_COMBINATION`, `ISSUER_HISTORY_RISK`, `UNTRUSTED_ISSUER_CONTEXT`, `NEW_ISSUER_HIGH_VALUE`, `DOCUMENT_EVIDENCE_ANOMALY`, `RECIPIENT_AND_AMOUNT_ANOMALY`, `AMOUNT_AND_ID_ANOMALY`, `FREQUENCY_AND_AMOUNT_ANOMALY`. They summarize evidence; they are not presented as causal feature importance.
- **Uncertainty:** `confidence` (`LOW`/`MEDIUM`/`HIGH`) is a heuristic label based on feature coverage and distance from the decision threshold, not a probability. `INDETERMINATE` is returned for insufficient feature coverage (e.g. no authorized history) or non-finite model output; `MODEL_UNAVAILABLE` for missing/unreadable/checksum-failed artifacts; `INCOMPATIBLE_SCHEMA` / `INVALID_FEATURES` for schema/input mismatches. All non-assessed states recommend `REQUIRE_REVIEW` and never `ALLOW`.

### Risk fusion (`deterministic-max-with-corroboration-v1`)

`fuse_assessment(deterministic_risk, ai_prediction)` keeps three outputs separate: `deterministic_risk` (Milestone 004 rule assessment), `ai_risk` (model prediction) and `combined_risk`.

1. Combined level = max(deterministic level, effective AI level); an `INDETERMINATE` / `MODEL_UNAVAILABLE` AI result has effective level `MEDIUM` and can never be `LOW`/`ALLOW`. The AI can never lower the deterministic level.
2. Deterministic critical conditions (failed verification, exact duplicate, intent mismatch, CRITICAL deterministic risk or deterministic BLOCK) always keep `recommended_action = BLOCK` regardless of the AI result.
3. Combined score = max(deterministic score, effective AI score) + a fixed +5 corroboration bonus only when both independent assessments are elevated (≥ MEDIUM), capped at 100; an indeterminate/unavailable AI result floors the effective AI score at 20. The combined level is not lowered by arithmetic; scores are not added.
4. `recommended_action` is the strongest of the deterministic recommendation, AI recommendation, combined-level action and fail-safe review. AI can only escalate (`AI_RESTRICTION_ESCALATED`); deterministic blocks add `DETERMINISTIC_BLOCK_PRESERVED`, non-assessed AI adds `AI_INDETERMINATE_FAIL_SAFE`, dual elevation adds `DETERMINISTIC_AND_AI_CORROBORATION`.
5. The combined assessment produces both policy contexts: `InvoicePolicyContext` (Milestone 004, unchanged) and `FraudPolicyContext`.

### Treasury Policy Engine integration (policy schema/hash unchanged)

`TreasuryPolicy` fields and its canonical hash are untouched (default v1 hash still `07433633…7cf687`; existing policies/decisions/live evidence remain valid). `EvaluationContext` gains optional `fraud: FraudPolicyContext` (`status`, `ai_risk_level`, `ai_risk_score`, `combined_risk_level`, `recommended_action`, `reason_codes`). Non-assessed contexts are rejected at construction if they recommend `ALLOW`. `PolicyEngine.evaluate` accepts only `invoice` and `fraud` contexts from callers and still derives spending, history and duplicate-invoice facts from its SQLite store; `PaymentOrchestrator.evaluate_policy(..., fraud_context=...)` passes it through.

Fixed additive policy rules (AI never authorizes and never relaxes anything):

| Fraud context | Policy effect |
|---|---|
| `recommended_action = BLOCK` or `combined_risk_level = CRITICAL` | **BLOCK** (`FRAUD_AI_BLOCK`) |
| `combined_risk_level = HIGH` | +2 required approvals (`FRAUD_AI_HIGH_RISK`) |
| `combined_risk_level = MEDIUM` | +1 required approval (`FRAUD_AI_MEDIUM_RISK`) |
| `recommended_action = REQUIRE_REVIEW` | +1 required approval (`FRAUD_AI_REVIEW_REQUIRED`) |
| `status != ASSESSED` (INDETERMINATE / MODEL_UNAVAILABLE / INVALID_FEATURES / INCOMPATIBLE_SCHEMA) | fail-safe: +1 required approval (`FRAUD_AI_INDETERMINATE`, plus `FRAUD_AI_MODEL_UNAVAILABLE` when applicable) |
| `status = ASSESSED`, `combined = LOW`, `ALLOW` | no extra restriction (`FRAUD_AI_LOW_RISK`); existing treasury rules apply |

- Invoice-extra and fraud-extra approval requirements are combined with `max()` — never summed — so the same finding is not double-counted.
- Explicit treasury blocks (transparent recipient, amount above maximum, duplicate-invoice ledger, limits), invalid intents/approvals, invoice blocks and existing approval minimums are never overridden by a low AI score. If the combined approval requirement exceeds `len(policy.allowed_approval_roles)`, `APPROVAL_CAPACITY_EXCEEDED` blocks (fail closed).
- Policy-bound v2 approvals bind to the resulting `PolicyDecision` exactly as before; existing payment state machine/reconciliation code is unchanged.
- **Fail-safe:** a missing, corrupted, tampered or schema-incompatible model produces `MODEL_UNAVAILABLE`/`INDETERMINATE` → combined MEDIUM/review → `REQUIRE_APPROVAL` under default policy, never silent `ALLOW`.

### Persistence and privacy

`FraudStore` (SQLite, `BEGIN IMMEDIATE`) keeps an append-only `fraud_assessments` journal (SQLite triggers reject UPDATE/DELETE) with assessment ID (`fa_…`), invoice record ID, intent ID, feature/model/artifact/dataset versions and hashes, AI status/prediction/score/level, combined level/score, recommended action, reason codes, explanation, contributions, feature values, coverage, confidence, deterministic/AI/combined/policy-context JSON and timestamp; `fraud_models` is an append-only registry of model metadata/checksums. A model update never overwrites historical assessments; each assessment records the exact model version, artifact hash and feature schema version used. No raw invoice text, wallet secrets, seeds, keys or private transaction data are stored in the fraud store. Inference is entirely local; training is local/reproducible and uses only synthetic data (no cloud compute was needed or used).

### Security safeguards

Missing features (median imputation + coverage gate), invalid types/out-of-range/non-finite values, schema/hash/version mismatches, missing/empty/corrupted/untrusted artifacts, unexpected backends, invalid thresholds, non-finite model output, unknown CLI arguments and dataset tampering all have explicit errors or fail-safe `INDETERMINATE` outcomes covered by tests. Artifacts are canonical JSON with SHA-256 checksums and strict validation — no arbitrary serialized objects are loaded.

## Key Management System (Milestone 006)

Milestone 006 makes CIPHERUS cryptographic identities persistent, manageable, auditable and revocable through a provider-agnostic KMS façade, without rebuilding the existing approval system or changing canonical Payment Intent / Treasury Policy v1 hashes. A signature now answers both *is it cryptographically valid?* and, through the identity registry, *is the key/identity currently authorized to approve a financial operation?*

**Security-level distinctions (not equivalent):**

| Level | In this repository | Meaning / limits |
|---|---|---|
| Software-based key management | The KMS architecture generally | Process memory holds key material while signing; no hardware isolation |
| **Encrypted local key storage** | **`LocalKeyProvider` (the only implemented provider)** | Ed25519 private keys encrypted at rest with AES-256-GCM under a scrypt-derived KEK, separate owner-only files outside SQLite. This is the security level of Milestone 006: `provider_type=local_software`, `security_level=software_encrypted_local`, `hardware_backed=false`. **Not an HSM.** |
| OS-protected storage | Not provided as a separate provider | Would require OS keystore/TPM/DPAPI integration not implemented here. POSIX `0700/0600` permissions are enforced; Windows ACLs are not verified by this module |
| External KMS | Interface reserved (`PROVIDER_TYPE_EXTERNAL_KMS`) | Not implemented, not claimed |
| Hardware Security Module (HSM) | Interface reserved (`PROVIDER_TYPE_HSM`) | Not implemented, not tested, never claimed. `KeyProvider` isolation keeps approval logic unchanged when a real HSM provider is added later |

#### Architecture and provider interface

```text
approvals / payment orchestrator / CLI
        ↓ KeyManagementService (key_management.py)
        ↓ provider interface (key_provider.py)      ↓ KeyStore (key_store.py, SQLite)
LocalKeyProvider (local_key_provider.py)            key metadata · identities · roles
  encrypted per-key files (outside SQLite)          rotations · status history · audit chain
        ↓                                           ↑ audit + status history inside BEGIN IMMEDIATE
Ed25519 via cryptography (OS primitives only)       [future: external KMS / HSM provider]
```

`KeyProvider` exposes only `generate_key(key_id?, context?) -> KeyHandle`, `get_public_key(handle) -> PublicKey`, `sign(handle, message) -> Signature`, `get_key_status(handle) -> KeyStatus`, `delete_key(handle, confirm) -> bool`, `get_capabilities() -> ProviderCapabilities`. **Private keys are never returned by this interface or by the service.** Handles are validated (key-id format, provider match); unsupported capabilities raise `UnsupportedCapabilityError`/`KeyProviderError` explicitly; silent insecure fallback does not exist.

#### Local software provider security

- **File layout:** `<keys-dir>/provider.json` (provider id/type, security level, scrypt params + random 16-byte salt, HMAC passphrase verifier, cipher name — no passphrase/private material) and `<keys-dir>/keys/<key_id>.key.json` (format header, public key, created_at, AES-256-GCM nonce + ciphertext; seed encrypted).
- **Encryption at rest:** KEK = scrypt(passphrase, per-provider random salt, n=2^15, r=8, p=1, 32 bytes) derived on unlock; each key encrypted with AES-256-GCM using a unique random 12-byte nonce; canonical header (format/provider/key id/algorithm/public key/created_at) authenticated as AAD; stored public key re-derived from decrypted private key on every signature. Tampered ciphertext/metadata/public key fails closed (`key_file_corrupted`). Wrong passphrase fails at unlock (`authentication_failed`). Tests use reduced scrypt `n=4096`; default is `2^15`.
- **Passphrase handling:** supplied in-process, via `CIPHERUS_KMS_PASSPHRASE` in the CLI, or hidden `getpass` prompt. Never stored beside keys, never logged, never in exceptions, never a CLI argument. Missing/empty passphrase raises `passphrase_required` **before** creating anything; there is no plaintext mode/fallback.
- **Files/atomicity:** key files are written atomically and exclusively (temp file + fsync + hard-link/rename exclusive create), never overwritten; a duplicate key id raises `key_already_exists` (concurrent generation test: one winner). POSIX directories are `0700`, files `0600`, and group/world-accessible modes are rejected on read (`insecure_permissions`). On Windows ACLs are not verified (capability `os_permission_enforcement=false` + warning). `get_key_status` reports material `AVAILABLE/MISSING/CORRUPTED` (distinct from registry lifecycle). `delete_key(confirm=True)` removes material only when called through the service for `PENDING/REVOKED/RETIRED/EXPIRED` keys; public metadata is retained.

#### Cryptographic identity, organizational identity, authorization

- **Cryptographic identity** = possession of the private key (valid Ed25519 signature).
- **Organizational identity** = a persistent record in `identities` (`identity_id`, display name, status `ACTIVE/SUSPENDED/REVOKED`, created_by, timestamps) bound to one or more registered public keys.
- **Authorization** = active role assignments (`treasury`, `compliance`, `risk`, `issuer`, `administrator`, `auditor`) in `role_assignments` with `granted_by`, reason, `assigned_at`, revocation metadata. A role string supplied by a caller (e.g. `"treasury"`) is never trusted without an active registry assignment, and a valid signature alone does not grant a role or prove a real-world person.

**Administration:** first administrator is created by an explicit one-time local bootstrap (`bootstrap_administrator` / `keys register-identity --bootstrap-admin`) only while the identity registry is empty, attributed to `bootstrap:local-operator`. Every later administrative action (create identity, generate/activate key, assign/revoke role, rotate, suspend/resume/revoke/delete) runs in `BEGIN IMMEDIATE`, requires an ACTIVE actor identity holding an active `administrator` role **and** at least one ACTIVE non-expired key, and is recorded in the audit log with the actor. Self-suspension/revocation is refused. Duplicate identities, duplicate active role assignments, duplicate key ids and duplicate public keys are rejected. A key is bound to one identity; one ACTIVE key per `(identity_id, purpose)` is enforced by a partial unique index. Administrative commands are authorized by the local registry actor, not by a separately signed admin command (documented limitation).

#### Key lifecycle, rotation, revocation

States: `PENDING`, `ACTIVE`, `SUSPENDED`, `REVOKED`, `EXPIRED`, `RETIRED`; effective status applies `expires_at` even before a scheduler persists `EXPIRED`. Every transition is audited and appended to append-only `key_status_history`.

- **Rotation** (`key_rotation.py`): explicit `PENDING → AUTHORIZED → ACTIVE → RETIRED` state machine (plus terminal `FAILED`). `request_rotation` generates a new PENDING replacement key at the provider and opens a PENDING rotation (old key keeps signing). `authorize_rotation` → AUTHORIZED. `activate_rotation` atomically retires the old key and activates the new one in one `BEGIN IMMEDIATE` transaction; old public key/status history is preserved. `complete_rotation` archives the rotation (idempotent). `rollback_rotation` before activation revokes the never-used replacement, deletes its material, leaves the old key ACTIVE and marks the rotation FAILED. A crash/storage failure during activation rolls the SQLite transaction back (old ACTIVE, new PENDING, rotation AUTHORIZED); tests verify this explicitly. Only one open rotation per identity/purpose and only one ACTIVE key are allowed (concurrent rotation/activation tests). An old key cannot sign new approvals after retirement.
- **Suspension/resume:** `ACTIVE → SUSPENDED` blocks signing/approvals; `SUSPENDED → ACTIVE` restores only if not expired; a suspended key that expired becomes `EXPIRED` and cannot resume.
- **Revocation:** `revoke_key` permanently marks the key `REVOKED` with timestamp/reason (`REVOKED` never returns to `ACTIVE`; repeated revocation is idempotent and preserves the original timestamp/reason). Replacement is an explicit new-key/rotation workflow. `PENDING/REVOKED/RETIRED/EXPIRED` key material may be deleted with admin confirmation; metadata/public key remain.
- **Historical vs current validity:** a signature created before rotation/revocation remains cryptographically valid and `verify_historical_approval` verifies it against the registry state at signing time (`key_id`, `identity_id`, current key status). `evaluate_managed_approvals` is the *current authorization* check for new payments: it rejects `key_pending`/`key_not_active`, `key_suspended`, `key_revoked`, `key_expired`, `key_retired`, `key_material_deleted`, `key_purpose_mismatch`, `identity_suspended`/`identity_revoked`, `role_not_authorized` / `role_not_authorized_at_signing`, and `duplicate_approver_identity`.

#### Integration with approvals and payments

- `approvals.py` now exposes public `build_approval_statement(...)` and `sign_approval_statement(statement, signer)` helpers; legacy `create_approval` delegates to them with identical v1/v2 fields, domains, nonces and validation. **Existing hashes and legacy ephemeral approvals are unchanged.**
- `managed_approvals.py::create_managed_approval(service, intent, identity_id, role, ..., decision)` builds the same v1/v2 statement using the registered public key and signs `approval_signing_bytes(statement)` through `service.sign_with_key(...)` with `required_role=role`, `purpose="approval"`, `expected_identity_id` — no private key bytes reach approval code. The registry/role/expiry check, provider signature and `SIGN_SUCCEEDED` audit event happen in one serialized transaction; signing failures/denials are audited without message content (`SIGN_FAILED`/`SIGN_DENIED`).
- `evaluate_managed_approvals(service, intent, approvals, policy=None, now=..., decision=...)` first runs the **unchanged** `evaluate_approvals` (signature, intent/decision binding, required roles, thresholds, nonce and approver dedup) and then registry checks listed above. Verification failures are audited (`VERIFICATION_FAILED`) without storing signatures/documents. The same organizational identity cannot satisfy multiple approvals (same key → base `duplicate_approver`; two keys mapped to one identity → `duplicate_approver_identity`).
- `PaymentOrchestrator(..., key_management=service)` is an opt-in integration: when configured, both legacy v1 approval mode and policy-bound v2 mode verify approvals via the managed evaluator; when not configured, existing behavior is byte-for-byte unchanged (legacy approvals continue to verify through `evaluate_approvals`). Managed approvals work end-to-end through policy decision → `approve` → `execute` → `wait_for_settlement` → reservation `committed`; revoked keys are rejected with `PaymentError(code="key_revoked")` and never reach the wallet.
- **Migration path:** (1) existing evidence/ephemeral approvals remain verifiable with `evaluate_approvals`/`verify_historical_approval` as historical records; (2) bootstrap an administrator and register identities/keys/roles; (3) issue new approvals with `create_managed_approval`; (4) enable `key_management` on new orchestrators/payment flows so only registered, currently authorized keys can authorize payments; (5) rotate/revoke as needed. Old approvals signed by unregistered ephemeral keys are rejected by managed evaluation (`unknown_approver_key`) and must be re-issued by registered identities for new payments.

#### Audit architecture

`key_audit_events` is append-only (SQLite triggers reject `UPDATE`/`DELETE`) with a hash chain: each event stores `seq`, `event_id` (`kevt_…`), `event_type`, optional `key_id`/`identity_id`/`actor_identity_id`, timestamp, `reason_code`, `operation_ref`, small primitive-only `details_json`, `previous_event_hash` and `event_hash = SHA-256("CIPHERUS-KEY-AUDIT-V1\n" || canonical_json(event fields))`. Genesis previous hash is 64 zeros. Appends happen inside the same `BEGIN IMMEDIATE` transaction as the lifecycle change (rollback removes the event; concurrent writers form one contiguous chain without forks). Event types cover provider registration, identity creation/status, role assign/revoke, key generate/register/activate/suspend/resume/revoke/retire/expire/delete, rotation request/authorize/activate/retire/rollback, `SIGN_SUCCEEDED`/`SIGN_DENIED`/`SIGN_FAILED` (message SHA-256 + length only, never content) and `VERIFICATION_FAILED`. `verify_audit_chain` checks sequence contiguity, previous-hash links, recomputed event hashes and optional `(expected_count, expected_head)` trusted checkpoint (detects truncation/replacement relative to the anchor). **Limitation:** a local hash chain alone cannot prevent an attacker who controls the database file from replacing or truncating the whole log; `audit_checkpoint()` (`event_count`, `head_hash`) is designed to be anchored externally (e.g. WORM store, transparency log, another system) for that guarantee.

## Reproducing the real testnet run

This machine used WSL2 Ubuntu 26.04, a static Linux `zecd` binary, and a public testnet lightwalletd upstream (`testnet.zec.rocks:443`, TLS). zecd's own RPC stays on loopback.

### 1. Run zecd (testnet, shielded-only, Orchard receiver)

Download `zecd-0.12.0-rc2-linux-amd64.tar.gz` and `SHA256SUMS` from <https://github.com/valargroup/zecd/releases/tag/v0.12.0-rc2>. The verified SHA-256 is `49347b4f80bb8d92b96c380fa0e3ba8afc81c2c49367ef1e0e08f1e649880c66`.

Example `zecd.toml` (place the wallet **data dir on a Unix filesystem**, not on `/mnt/d`, so `chmod 600` is enforced):

```toml
network = "test"
datadir = "/home/USER/cipherus-zecd-data"
default_wallet = "default"

[wallets.default]
dir = "/home/USER/cipherus-zecd-data/default"

[backend]
server = "https://testnet.zec.rocks:443"
connect_timeout_secs = 10

[rpc]
bind = "127.0.0.1"
port = 18232
user = "cipherus"
password_file = "/home/USER/zecd-rpc.password"   # chmod 600, random secret

[keys]
age_identity = "/home/USER/cipherus-zecd-data/identity.txt"
auto_unlock = true

[pools]
enabled = ["orchard"]
default_receivers = ["orchard"]

[spend]
trusted_confirmations = 1
untrusted_confirmations = 1
privacy_policy = "FullPrivacy"
target_note_count = 1

[health]
enabled = false
```

```bash
# Validate config, then initialize. init prints the mnemonic once: redirect it so it
# is not displayed or captured, and delete the file without reading it.
zecd config check --conf zecd.toml
zecd --conf zecd.toml init --wallet default >/tmp/zecd-init.out 2>/tmp/zecd-init.err
rm -f /tmp/zecd-init.out /tmp/zecd-init.err
chmod -R go-rwx "$HOME/cipherus-zecd-data"
zecd --conf zecd.toml            # foreground daemon; RPC on 127.0.0.1:18232
```

For a recoverable wallet, back up the mnemonic through a secure offline procedure instead of discarding it. Discarding was acceptable here only because the wallet holds testnet TAZ.

### 2. Fund the testnet wallet

```bash
curl -s --user cipherus:$(cat zecd-rpc.password) -H 'content-type: application/json' \
  -d '{"jsonrpc":"1.0","id":1,"method":"getnewaddress","params":["","orchard"]}' \
  http://127.0.0.1:18232/
```

Claim TAZ at <https://faucet.testnet.valargroup.dev> with that `utest1…` address (0.125 TAZ per address/IP per 24 h). The script's claim was `5612918f2d835c6b92314aa24ea9f47b`, funding txid `e4c21084…888f6a`. Wait for `getbalances.mine.trusted` to show `0.125`.

### 3. Run the spike

Create a local `.env` (git-ignored) from `.env.example`. The RPC password file path is read by the **Windows Python** process, so use a Windows path there; zecd's own config uses the Linux path.

```powershell
$env:CIPHERUS_ALLOW_TESTNET_SEND = '1'   # second opt-in; --send alone is not enough
.\.venv\Scripts\python.exe scripts\testnet_spike.py --send --amount 10000 --min-confirmations 1
```

Without `--send` or without the environment variable, the script is read-only/no-broadcast. It refuses transparent recipients, non-testnet zecd, missing env opt-in, and insufficient spendable funds.

### 4. Two-wallet run (A → B, policy engine + approvals + reconciliation)

Start a **second independent zecd instance** for wallet B with its own data dir on ext4, its own age identity, RPC user/password file and port `18233` (same upstream). A copy of the B config used here is in `D:\zcash-toolchain\zecd-b.toml`; initialize B the same way (`init` output discarded without reading, then `chmod -R go-rwx` the data dir). Wallet B needs no faucet funds because A pays it.

Add the B RPC settings from `.env.example` to the local `.env` (`ZECD_B_RPC_URL/USER/PASSWORD_FILE`). Then:

```powershell
$env:CIPHERUS_ALLOW_TESTNET_SEND = '1'
.\.venv\Scripts\python.exe scripts\two_wallet_spike.py --send --amount 20000 --min-confirmations 1
```

The script now uses the Treasury Policy Engine end-to-end: it creates/reuses the active default policy v1, evaluates the intent (new 20,000-zat recipient → `REQUIRE_APPROVAL`, 2 approvals, policy hash bound), creates v2 approvals bound to the decision, checks a negative case with too few approvals, records the payment, re-checks policy currency before broadcast, and confirms that the budget reservation becomes `committed`.

Without `--send` the script only runs the read-only preflight (A/B testnet, balances, recipient, intent, verification, policy evaluation, approvals, payment record; no broadcast). A broadcast requires both `--send` and `CIPHERUS_ALLOW_TESTNET_SEND=1`, A spendable ≥ amount + 20,000 zats, B on testnet, a valid approval set for the decision, and waits for both A-side confirmation and B-side receipt.

## Status: verified vs untested vs simulated vs blocked

**Verified working**
- CIPHERUS End-to-End Operational Validation (Milestone 015): read-only `EnvironmentPreflight` + strict positive testnet isolation (configured/backend/wallet all exactly `zcash-testnet`, no mainnet fallback), `tests/integration/m015/` (31 tests classified INTEGRATION/SIMULATION/MOCK; 0 LIVE_TESTNET), complete policy-controlled lifecycle + KMS/TrustGate/reconciliation in SIMULATION, 16/16 failure/concurrency probes (policy/approval/trust/KMS/integrity/network/restart/delayed confirmation/concurrency), local audit/checkpoint verification (external anchor NOT_DEPLOYED), Copilot mock/adversarial/outage validation (real LLM BLOCKED), real loopback API + local-dev auth + headless Chrome frontend checks and 13 screenshots, local-only performance report, machine-readable manifest. **PARTIALLY_COMPLETE: actual environment preflight BLOCKED; no live testnet payment/txid/confirmation evidence in M015; no explicit live authorization.**
- CIPHERUS Operational Integration (Milestone 014): opt-in local-development operator auth/RBAC/sessions (login/logout/session, PBKDF2 password hashes, hashed session tokens, TTL/revocation, failed-login lockout, auth audit events, backend-side role permissions), read-only `/v1/ui/wallet|trust|infrastructure|health|capabilities|operations[/id]` capability views, derived read-only operation lifecycle/reconciliation (no second state machine; `broadcast_unknown` always reconciliation-required/no auto-rebroadcast), trust scope separation (local integrity/local checkpoint/independent external verification/deployed external anchor/production claim), Copilot operational context + `operations summary` (CONFIDENTIAL, cloud excluded by default, advisory only, same 8-tool allowlist), frontend login/session UI + Operations/Infrastructure/Trust pages, M014 tests/evidence/screenshots. **PARTIALLY_COMPLETE: no production IdP, no live wallet/RPC, external anchor/alerting/persistent supervisor/real rollback drill remain BLOCKED, real/local LLM BLOCKED, controlled HTTP financial write workflow intentionally unavailable.**
- CIPHERUS Frontend & User Experience (Milestone 013): dark-first static ES-module operator console served by the loopback Python API; pages Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust, Settings; typed API client with timeout/error normalization and no POST auto-retry; read-only `/v1/ui/*` views over existing deterministic stores with capability envelopes; Copilot workspace renders verified facts/deterministic decisions/AI advisory/recommendations/uncertainties/evidence and non-executable draft flags; CSP/security headers/no external resources; local token only in sessionStorage; headless Chrome tests/screenshots; build manifest. **PARTIALLY_COMPLETE: no Node/React/Vite toolchain; backend lacks execution/approval/signing/policy-edit/invoice-upload/wallet-balance/trust-state HTTP endpoints; unavailable capabilities clearly labelled, no fake data or actions.**
- CIPHERUS Copilot Real Inference Integration & Evaluation (Milestone 012.1): four-class provider distinction (`REAL_PROVIDER`/`LOCAL_PROVIDER`/`MOCK_PROVIDER`/`PROVIDER_UNAVAILABLE`), all-provider health + read-only local runtime probe, `SECRET` classification never routed to any provider, request/response bounds and error taxonomy, Russian+English extraction/injection detection, 120-case synthetic evaluation, provider comparison (unavailable metrics null; cost only with explicit pricing), extended audit metadata, 15-check programmatic security suite, CLI `provider-health`/`evaluate`/`compare`. **PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE: no real/local runtime/credentials configured; mock and loopback-stub results are not real-model accuracy/security evidence.** 12 new tests (44 Copilot tests); full regression count in `docs/milestones/M012_1_REPORT.md`.
- CIPHERUS Copilot Foundation (Milestone 012): provider-independent Copilot Core, deterministic mock provider + real OpenAI-compatible HTTP adapter (loopback-tested; real inference BLOCKED/currently not configured), versioned prompt/model registry, deterministic routing with explicit task/classification cloud policy + data minimization, exact-decimal natural-language Payment Intent drafts with schema/grounding checks and existing authoritative validation (always non-executable/unapproved), read-only Financial Context Engine over existing services with provenance/classification/integrity, grounded explanations separating verified facts/deterministic decisions/AI interpretation/advisory recommendations, explicit 8-tool allowlist + forbidden authority tools not exposed, prompt-injection/document-injection/schema-bypass defenses, append-only Copilot audit with redaction and retention, loopback API + CLI, 32 new tests (1131 passed, 2 skipped at M012), deterministic evaluation/benchmarks. **History preserved as PARTIALLY_COMPLETE at M012; M012.1 keeps real provider BLOCKED.**
- External Trust Deployment & Infrastructure Integration (Milestone 011): evidence-based deployment readiness statuses and `deployment-readiness` CLI (config intent/loopback never accepted as external deployment); webhook alert hardening (TLS verification, 401/403 non-retryable, 429 Retry-After bounded retry, 500/timeout retry, redaction, recovery after outage) tested with loopback fixture; Windows Task Scheduler wrapper/install/uninstall/status scripts with dry-run approval-blocked evidence (task NOT installed); real external-anchor rollback drill automation with loopback refusal (NOT executed; BLOCKED); 14 new tests (1099 passed, 2 skipped at M011). **PARTIALLY_COMPLETE: external anchor, external alerting, persistent supervisor installation, and real external rollback drill are BLOCKED; no external deployment/verification is claimed; no production claim.**
- Independent Trust Deployment & Live Resilience (Milestone 010): hardened deployment validation/report; independent read-only checkpoint verifier (remote pinned provider + offline bundle) with distinct outcomes/exit codes; external anchor preflight/publish automation and honest `external_anchor_deployed=false`; alert abstraction + fake/webhook(loopback) + local incident/delivery store with dedup/storm/retry/redaction; Windows/portable scheduler worker process supervisor (bounded restarts, visible failed startup); consistent SQLite backup + restore validation (no auto-resume); simulated 10-step rollback exercise (all pass); controlled live Zcash testnet wallet resilience (ambiguous payments never auto-rebroadcast; scenarios 1-6 live wallet, 5-6 with simulated loopback anchor; 7-10 deterministic simulation); hardware KMS feasibility research. **PARTIALLY COMPLETE: independent external trust anchor NOT DEPLOYED, external alerting NOT DEPLOYED, hardware-backed KMS NOT IMPLEMENTED; no production claim.** 26 new tests (1085 passed, 2 skipped at M010).
- External Trust Infrastructure & Operational Hardening (Milestone 009): explicit security profiles with process-wide hardened TrustGate enforcement and bypass prevention (legacy constructors, removed/foreign gates, pre-activation objects fail closed); authenticated signed administrator recovery with role binding, distinct-admin quorum, replay/conflict protection, checkpoint verification and execution log; checkpoint scheduler with periodic publication/verification, provider outage backoff, freshness limits blocking critical ops, lease-lock concurrency safety and structured health/incidents; remote HTTP provider client + deterministic fake provider + extended provider health/monotonic/conflict APIs; KMS registry, invoice duplicate-link and trust configuration integrity journal coverage; new CLI commands and 42 new tests (1059 passed, 2 skipped at M009). **Independent external trust anchor NOT DEPLOYED/verified; live testnet fault injection NOT RUN; no production/HSM claim.**
- Zcash Infrastructure & External Trust Layer (Milestone 008): capability-based backend contract + hardened `ZecdBackend` adapter (explicit network/capabilities, strict txid/status/history/details validation, structured errors, no silent downgrade); real testnet policy-gated shielded A→B payment through the new backend confirmed (block 4,745,943, pool Ironwood); signed canonical monotonic checkpoints + local development provider (explicitly not independent); shared append-only versioned record-integrity journal for payments, policies/decisions/reservations, invoices and fraud assessments/models; rollback detection against trusted checkpoints (restored payments/policy/KMS/full DB, audit tail deletion, recomputed local hashes, stale/replaced/foreign/network checkpoints); trust states + fail-closed gate + explicit auditable recovery; 68 new tests (1017 passed, 2 skipped by default) + 14/14 `infrastructure-demo`. **Independent external trust anchor, external immutable storage and hardware-backed signing are NOT DEPLOYED; no production-readiness or unverified NU8 compatibility claims are made.**
- Payment Intent: canonicalization, Ed25519 signing, verification, tamper/expiry/network/amount/address rejection, pinned issuer key, persistent atomic replay protection, concurrent duplicate race, CLI lifecycle, offline demos (950 tests passed, 1 POSIX-only test skipped on Windows; M007 added 137 security/fault-injection tests without removing or weakening existing tests).
- Security Audit & Fault Injection (Milestone 007): deterministic fault-injection/security suite (`tests/security/`: payment faults/state matrix, policy/approval bypass attempts, thread and multiprocessing-spawn concurrency, SQLite schema/DML tamper, audit reorder/delete/truncate/recompute, key envelope/key-attack tests, adversarial invoices, corrupted/tampered fraud models, canary secret-leakage scans, crash/restart recovery); `security-demo` 11/11 PASS; 6 findings fixed (malformed wallet txid, inconsistent confirmation data, startup DDL verification for triggers/unique indexes/columns, unclaimed `mark_broadcast` transitions, deeply nested JSON `RecursionError`, unexpected non-adapter wallet exceptions); residual risks documented in `docs/SECURITY_AUDIT_M007.md` (mutable local DML tables without per-row tamper-evidence, no external audit checkpoint anchor, local KMS memory/ACL assumptions, opt-in legacy approval mode); local benchmark JSON in `evidence/security-benchmark-m007.json`.
- Invoice Intelligence Layer: safe PDF/text/JSON/PNG/JPEG ingestion (pypdf, no OCR, path-traversal and size/page limits), typed provenance parsing with exact integer minor-unit money, JSON Ed25519 invoice signatures, deterministic verification findings, four-level duplicate detection with concurrent-ingestion serialization, 0–100 deterministic risk score with explicit reason codes, Payment Intent matching (never mutating intents), treasury policy integration (blocks/additional approvals only), SQLite persistence without raw document content, retention purge, CLI (`invoice-demo`, `invoice inspect/verify/duplicates`) — 168 tests.
- Treasury Policy Engine: pure deterministic evaluator + SQLite store; payment min/max, daily/monthly/per-recipient limits, approval tiers, new/trusted/returning-untrusted recipient logic, duplicate invoice, reused intent, expiry, network/asset/transparent-recipient restrictions, policy validity windows, invalid configs, canonical policy hash/version chain, append-only triggers, tamper detection, atomic reservations and commit/release lifecycle, 8-thread budget race (90 tests).
- Policy-bound approvals: v2 Ed25519 statements binding decision ID, policy ID/version/hash and approval configuration; wrong decision/policy/config/role/expiry/tamper rejection; legacy v1 retained (17 new tests; 78 approval tests total).
- Payment orchestrator: policy-gated approval, re-check before first broadcast, fail-closed stale decision/policy/expiry/tamper, budget commit on confirmation and release on failure/expiry, 17 integration tests; existing state machine/reconciliation/idempotency tests unchanged (29 tests).
- Address validation, zecd adapter and existing real testnet flows remain verified.
- End-to-end real testnet flow through the policy engine: A→B payment, policy decision, v2 approvals, budget reservation committed, recipient receipt and explorer check.

**Implemented, but only mock-tested locally**
- Zingo CLI adapter (`cipherus/zcash_testnet.py`): command construction, output parsing, guards, confirmation computation are unit-tested with fake processes and outputs. No live zingolib binary was available at the required network upgrade; see `TECHNICAL_RESEARCH.md`.
- Zallet/Zebra integration: not implemented, not tested here.
- Policy failure/timeout/tamper/concurrency branches are covered by unit/integration tests with fake wallets and temporary SQLite stores; the live A→B run exercised the success path under policy.

**Simulated**
- AI Fraud Intelligence Layer: 35-feature versioned schema, deterministic synthetic dataset generator/validator with entity-group splits and no train/test leakage, pure-Python gradient-boosted trees + logistic regression trained and compared on validation, untouched synthetic test evaluation, explainable per-feature contributions and reason codes, fail-safe INDETERMINATE/MODEL_UNAVAILABLE, deterministic risk fusion, policy integration (additive restrictions only; policy v1 hash unchanged), append-only fraud store + model registry, artifact checksum validation, CLI (`fraud generate-dataset/train/evaluate/model-info/inspect`, `fraud-demo`) — 115 tests. **Only synthetic data was trained/evaluated; no real-world fraud-detection capability is claimed.**
- Key Management System (Milestone 006): provider abstraction (`KeyProvider`) with explicit capabilities/errors and no private-key export; encrypted local software provider (Ed25519 keys encrypted at rest with scrypt-derived KEK + AES-256-GCM, unique nonces, AAD-bound metadata, atomic exclusive 0600 files, POSIX permission enforcement, no plaintext fallback); persistent organizational identities with explicit administrator-authorized role assignments; managed-key v1/v2 approval creation and registry-backed verification (revoked/suspended/expired/retired/pending/unknown keys, unauthorized roles, duplicate identities rejected); explicit rotation state machine with atomic activation and rollback; append-only hash-chained audit log with checkpoint verification; SQLite metadata store separate from private key material; CLI + `keys-demo` — 82 new tests. **Security level is local software KMS (`software_encrypted_local`); it is NOT an HSM and no external KMS/HSM provider is implemented.**
- `cipherus infrastructure-demo` and `cipherus infrastructure-bench` use a deterministic fake Zcash backend, loopback stub RPC, temporary SQLite/checkpoint files and the explicitly local development anchor provider; they perform no real Zcash transaction and do not claim an independent trust anchor. Real testnet evidence is separate: `evidence/testnet-m008-backend-validation.json` was produced by an actual testnet payment through `ZecdBackend`.
- `cipherus demo`, `cipherus policy-demo`, `cipherus invoice-demo`, `cipherus fraud-demo`, `cipherus keys-demo` and `cipherus security-demo` use syntactically valid generated testnet addresses, synthetic invoices/histories, a deterministic fake wallet and temporary SQLite databases. No network funds move and no real wallet is called. The PDF/PNG/JPEG/JSON/text invoices, fraud dataset, local model artifact, tampered model copies and injected failures are synthetic fixtures; inference makes no external API calls. M007 is an internal audit with automated tests, not an independent third-party penetration test or hardware/HSM security evaluation.
- Adapter tests use fake JSON-RPC responses/process outputs; orchestrator tests use a fake wallet for rejection, timeout, history reconciliation, expiry, concurrency and policy-policy tamper scenarios.

**Blocked / not attempted**
- Zingo live send: NU8 unsupported by the current zingolib release/dev at this date, and online mode requires Nym proxy plumbing.
- Zallet/Zebra local stack: would need a `zebrad` source build with the `indexer` feature, `zebrad` 8.0.0-rc.1 state plus Zallet `main` for NU8, and a full testnet sync; out of scope for this iteration.
- Mainnet, real funds, production custody: intentionally out of scope.
- OCR-based invoice extraction, LLM/external-AI analysis, ZKML: not implemented by design. Milestone 005 provides a local tabular anomaly model (gradient-boosted trees) trained and evaluated only on synthetic data; production fraud detection on real data, calibration and out-of-time validation are still required before trusting it with real funds.
- **Milestone 015 end-to-end validation limitations (PARTIALLY_COMPLETE / live BLOCKED):** actual environment preflight is `BLOCKED` (no live wallet/RPC configured/listening, no explicit operator authorization for a new live payment, no fee estimator/bounded fee policy configured, no actual KMS/policy/TrustGate/operator stack assembled); M015 validated the full lifecycle only as `SIMULATION` through real local services plus simulated ZcashBackend/fake local anchor; no genuine live testnet txid/fee/confirmation/recipient-wallet evidence was produced; external anchor/alerting/persistent supervisor/real external rollback drill remain M011 BLOCKED (`NOT_DEPLOYED`), hardware KMS unsupported, production IdP unavailable, real/local LLM inference BLOCKED (mock-only Copilot validation), controlled HTTP write workflow unavailable by design. Local performance metrics are local-process/loopback only and not comparable to live testnet/production.
- **Milestone 014 operational integration limitations (PARTIALLY_COMPLETE):** local-development authentication adapter only (no OIDC/SAML/mTLS/MFA identity provider); legacy loopback/static-token auth mode retained for M001–M013 compatibility and not production; no live Zcash wallet/RPC configured (wallet visibility unavailable by default; test double not live data); M011 external anchor/alerting/persistent supervisor/real external rollback drill remain BLOCKED and external anchor is `NOT_DEPLOYED`; hardware-backed KMS not implemented (`false`); real/local LLM inference BLOCKED; no authorized HTTP payment creation/approval/signing/execution/broadcast/reconciliation/policy-edit/key/recovery workflow exists (capability explicitly unavailable; frontend offers no such actions and lifecycle view is derived read-only). No mainnet/real transactions/production-readiness claims.
- **Milestone 013 frontend limitations (PARTIALLY_COMPLETE):** React/TypeScript/Vite/Tailwind/Lucide preferred stack was not available (Node.js/npm absent); implemented a zero-dependency static ES-module SPA served by loopback Python with CSP/security headers and custom SVG icons. Backend has no HTTP endpoints for payment creation/approval/signing/execution/broadcast, policy modification, invoice upload, wallet balance/live RPC, or TrustGate/recovery/external anchor status; these are explicitly shown as unavailable, not mocked. External anchor/alerting/supervisor/real external rollback drill remain BLOCKED. Screenshots/tests use temporary synthetic backend state on loopback; not production data, real wallet data or real-model evidence. No mainnet/real transactions and no production-readiness claim. See `docs/FRONTEND_ARCHITECTURE.md`, `docs/milestones/M013_REPORT.md`, `evidence/frontend-*-m013.json`, `evidence/screenshots/`.
- **Milestone 012.1 Copilot real-inference limitations:** **real cloud inference and local inference remain BLOCKED** (`real_inference_status=BLOCKED_NO_REAL_PROVIDER_CONFIGURED`, `local_inference_status=BLOCKED_NO_LOCAL_INFERENCE_RUNTIME_CONFIGURED`): no provider credentials or local inference runtime exist here. 120-case evaluation passes 1.0 on deterministic mock/direct parser and 15/15 programmatic security checks pass, but these are synthetic deterministic/mock/loopback-stub results, **not real LLM accuracy, token usage, latency, prompt-injection resilience or production security evidence**. Russian support is constrained pattern-based extraction/detection, not general NL understanding. Provider comparison reports real/local rows as `NOT_CONFIGURED` with null metrics; cost is never estimated without explicit operator pricing. See `docs/milestones/M012_1_REPORT.md`, `evidence/copilot-provider-status-m012-1.json`, `evidence/copilot-evaluation-m012-1.json`, `evidence/copilot-benchmark-m012-1.json`, `evidence/copilot-security-tests-m012-1.json`.
- **Milestone 012 Copilot limitations:** **real model-provider inference is BLOCKED** (`real_inference_status=BLOCKED_NO_REAL_PROVIDER_CONFIGURED` at M012): no real provider credentials/local inference runtime available/configured; mock provider is deterministic and is not a real LLM; loopback OpenAI-compatible adapter tests are not real network/model validation. No real-model quality/security/latency/token-usage evaluation was performed; synthetic 32-case evaluation metrics (1.0 on mock) are not real-world financial/AI accuracy. Prompt-injection heuristics may miss novel attacks; primary safety relies on absence of execution authority, app-owned allowlisted tools (no model tool-calling), strict schemas/grounding, untrusted-data wrapping and minimization. Strict exact-field grounding may reject valid real-LLM phrasing variations. NL parser supports constrained English payment request patterns and only ZEC/TAZ on zcash-testnet; unsupported/ambiguous requests return clarification/invalid rather than guesses. No existing authorized recipient registry is shipped (only injected protocol/explicit static fixture). API is loopback-only with optional bearer token (no OAuth/multi-tenant/public gateway/rate limits); no Web Dashboard (API+CLI initial interface). No hardware-backed KMS/HSM (out of scope/false); M011 external anchor/alerting/persistent supervisor/real external rollback drill remain BLOCKED. No mainnet; no Copilot tests executed real payments. No production readiness/third-party audit claims. See `docs/milestones/M012_REPORT.md`, `evidence/copilot-provider-status-m012.json`, `evidence/copilot-evaluation-m012.json`, `evidence/copilot-benchmark-m012.json`.
- **Milestone 011 external deployment limitations (BLOCKED):** M011 remains **PARTIALLY_COMPLETE**. **Independent external anchor NOT deployed** (`external_anchor_deployed=false`, `external_anchor_immutable=false`, `independent_verification_passed=false`) because no authorized provider account/endpoint/credentials or independent administrative domain exists and no paid resources were authorized. **External alerting NOT deployed** (`external_alerting_deployed=false`, `external_alert_delivery_verified=false`) because no external destination/credentials or send authorization exists; webhook hardening is tested only against a loopback fixture. **Persistent Windows Task Scheduler supervisor NOT installed** (`persistent_supervisor_installed=false`) because explicit user approval was not granted; only dry-run/parse/uninstall-safe/no-install evidence exists. **Real external-anchor rollback/recovery drill NOT performed** (`external_rollback_drill_passed=false`); M010 simulation and drill automation are not counted. **Hardware-backed KMS false** (out of scope M011; deployment validation rejects false hardware claims). Readiness evidence is only as trustworthy as protected operator-produced evidence; loopback/non-hardened conflicts fail closed. No production readiness, third-party audit, or unverified NU8 claims. See `docs/milestones/M011_REPORT.md` and `evidence/deployment-readiness-m011.json`.
- **Milestone 010 independent trust deployment & live resilience limitations:** **no real independent external trust anchor was deployed or externally verified** (`external_anchor_deployed=false`); no cloud/provider credentials or independent account/trust domain were available, no paid infrastructure was authorized, and local/loopback/self-hosted-same-host options are not independent anchors. **No external alerting channel was deployed** (`external_alerting_deployed=false`); webhook transport was exercised only against a loopback receiver. Independent verifier/hardened deployment/rollback exercise tests use loopback stubs and temporary/deterministic state (rollback exercise is explicitly SIMULATED). Controlled live Zcash testnet wallet scenarios were executed where safe (ambiguous payments never auto-rebroadcast), but external anchor/hardened-gate live scenarios pair the live wallet with a loopback anchor stub, and backup/restore/recovery scenarios 7-10 are deterministic simulations. No hardware-backed KMS/HSM/TPM signing provider is implemented; Windows TPM/CNG typically lacks Ed25519 support and DPAPI is not an HSM; only encrypted local software KMS (`software_encrypted_local`, `hardware_backed=false`) exists. Supervisor is tested as a real child process but no persistent Windows service/Task Scheduler task was installed by M010; no external alerting integration/supervisor monitoring deployment. See `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md`, `docs/INDEPENDENT_VERIFICATION_M010.md`, `docs/OPERATIONS_RUNBOOK_M010.md`, `docs/RESTORE_AND_ROLLBACK_M010.md`, `docs/HARDWARE_KEY_MANAGEMENT_RESEARCH_M010.md`, and `evidence/external-anchor-m010.json`.
- Real external KMS / HSM integration, hardware-backed key storage, remote signer/attestation, OS keystore/TPM integration, and cryptographically signed administrative commands: **not implemented**. **Milestone 009 external trust status:** the authenticated HTTP remote provider is implemented/tested only against a loopback stub; no genuine independently administered external trust anchor or immutable retention-controlled service is deployed/verified (`external_anchor_deployed=false`). Live zecd testnet fault injection was not run because local wallet RPC endpoints were unavailable after the environment restart; deterministic fault scenarios pass. Hardware-backed KMS/HSM signing is not implemented. Milestone 006 ships only the encrypted local software provider (`software_encrypted_local`, `hardware_backed=false`); no hardware security is claimed or simulated. **Milestone 008 external trust anchor:** signed checkpoint format + provider interface are implemented, but an independently administered external provider (remote immutable storage/transparency log/remote signer/HSM) is **NOT DEPLOYED**; only a local development provider exists and cannot protect against rollback of both DB and anchor directory. Production operator CLI wrappers for trust recovery transitions, periodic checkpoint scheduling and external monitoring are deferred. Milestone 007 tested the local provider and documented remaining host-memory/ACL/external-checkpoint assumptions; external HSM/cloud/mainnet and an independent third-party pentest remain untested.

## Limitations and next steps

1. `zecd 0.12.0-rc2` is a release candidate; pin it by SHA-256 and track stable releases. Production should use a self-hosted Zebra/Zakura backend rather than relying on a public lightwalletd.
2. **Done:** policy-gated real two-wallet payment A→B with v2 approvals, budget reservation, state machine, reconciliation evidence. **Next:** signed policy governance/external anchoring, per-entity budgets, live RPC fault-injection drills, and an explicit expired-intent/over-budget testnet run.
3. **Done:** invoice ID is carried in the encrypted shielded memo and reconciled on both wallets; the shared SQLite DB stores policy versions, decisions, reservations, payment states, txid/confirmations and review notes. **Next:** add a signed receipt/payment-proof object returned by B and a production database/queue.
4. Move issuer, approver and policy-admin keys to an HSM/KMS or threshold signer, add key rotation/revocation, and bind keys to verified issuers/people. The testnet keys were ephemeral in-process keys.
5. **Done:** treasury budgets/limits, approval tiers, trusted-recipient list and duplicate-invoice blocking are enforced before approvals/execution. **Done:** deterministic Invoice Intelligence Layer (Milestone 004) integrated through `EvaluationContext.invoice` without changing the policy hash. **Done:** local AI Fraud Intelligence Layer (Milestone 005) with synthetic dataset/model evaluation, explainability and additive `EvaluationContext.fraud` policy integration. **Done:** KMS abstraction with encrypted local software provider, persistent identities/roles, managed-key approvals, rotation/revocation and hash-chained audit (Milestone 006). **Next:** implement and test real external KMS/HSM providers behind `KeyProvider` (with hardware isolation/attestation), sign administrative commands with admin keys, add OS keystore/TPM-backed provider, admin API/UI for policy authoring and invoice/AI review, configurable invoice/fraud rules in a future policy version, OCR/PDF-signature adapters if a reliable offline component is chosen, and evaluation on approved sanitized real data with out-of-time validation, calibration and drift monitoring before any production reliance.
6. Replace the public lightwalletd upstream with a self-hosted NU8-capable Zebra/Zakura node before production-like testing, and tune zecd's RPC method allowlist per environment.
7. **Done:** Milestone 007 security audit/fault-injection suite, threat model, invariant map, `security-demo`, local benchmarks and 6 minimal fixes (`docs/THREAT_MODEL.md`, `docs/SECURITY_INVARIANTS.md`, `docs/SECURITY_AUDIT_M007.md`). **Next:** external audit-chain/policy checkpoint anchoring, per-row integrity tags for local DML tables, production HSM/external KMS provider, passphrase attempt rate limiting/OS secret storage, and an independent third-party penetration test before mainnet or real funds.

8. **Done:** Milestone 008 capability-based Zcash backend contract + zecd adapter hardening, real testnet shielded payment through the backend, signed monotonic trust checkpoints/local provider, versioned record-integrity journal, rollback detection, trust state/gate and audited recovery (`docs/SECURITY_AUDIT_M008.md`). **Next:** deploy an independently administered external trust-anchor provider (remote immutable storage/transparency log/remote signer) and implement independent rollback protection; add per-row integrity for remaining KMS registry/satellite rows; add authenticated operator CLI for recovery transitions, periodic checkpoint scheduler/monitoring, and live fault-injection/restart drills against testnet.

16. **Partially complete (M015 End-to-End Operational Validation):** added read-only preflight/network isolation, 31-test dedicated M015 suite/manifest, full simulated policy-controlled lifecycle + 16/16 failure/concurrency probes, audit/trust and mock Copilot/frontend/local performance evidence, 13 screenshots and docs. **Still required for COMPLETE:** explicit authorization and positively READY preflight with a running authorized local testnet wallet/RPC, live fee policy/estimator, real KMS/policy/TrustGate/operator assembly; perform one bounded approved payment with genuine txid/confirmation/reconciliation evidence; deploy/independently verify external anchor/alerting/supervisor and real rollback drill; real/local LLM if required. **M015 is PARTIALLY_COMPLETE; live testnet lifecycle is BLOCKED, no M015 live transaction was performed.**
15. **Partially complete (M014 Operational Integration):** local-dev auth/RBAC/sessions, operational visibility endpoints, derived lifecycle, trust/infrastructure visibility, Copilot operational context, frontend login + Operations/Infrastructure/Trust pages, tests/evidence. **Still required for COMPLETE:** integrate an authorized production IdP/MFA and TLS/reverse-proxy/auth deployment; connect/verify authorized live testnet zecd wallet/RPC; deploy and independently verify a real external anchor/alerting/persistent supervisor and run real external rollback drill; implement/test authorized backend HTTP financial workflows (intent/policy/approval/execution/reconciliation) with existing KMS/TrustGate and explicit idempotency/security review (never browser signing/broadcast); provide real/local LLM runtime if required. **M014 is PARTIALLY_COMPLETE, not production-ready.**
14. **Partially complete (M013 Frontend & UX):** static dark operator console served by loopback Python API, 9 pages, typed API client, read-only `/v1/ui/*` capability views, Copilot structured advisory workspace, CSP/security headers, headless Chrome routing/API/Copilot/CSP/responsive tests, build manifest and screenshots. **Still required for COMPLETE:** provide Node.js toolchain if React/TypeScript/Vite/Tailwind/Lucide is mandatory and migrate, add properly authorized backend workflows for execution/approval/signing/policy changes/invoice upload (out of M013 scope; never browser-side signing), add safe read endpoints for wallet/RPC/trust state when available, and review CORS/authentication for any non-loopback deployment. **M013 is PARTIALLY_COMPLETE, not production-ready.**
13. **Partially complete / BLOCKED real inference (M012.1):** added provider four-class distinction/all-provider health/local runtime probe, `SECRET` never routed, bounded request/response adapter, Russian extraction/injection support, 120-case bilingual synthetic evaluation, provider comparison (unavailable=null, explicit-pricing-only cost), extended audit metadata, 15-check security suite and `provider-health`/`evaluate`/`compare` CLI. **Still required for COMPLETE:** explicitly configure and health-verify an authorized real OpenAI-compatible provider OR a local inference runtime (credentials only via env/owner-only file; no installs/downloads/paid resources without authorization), explicitly permit cloud routing if using a real cloud provider and confirm real calls, run the 120-case comparison to obtain real/local model metrics, and complete real-model security/latency/token/cost evaluation. **M012.1 is PARTIALLY_COMPLETE, not production-ready.**
12. **Partially complete (M012 Copilot Foundation):** Copilot Core, provider abstraction + deterministic mock + OpenAI-compatible HTTP adapter (loopback-tested), registry/routing with cloud minimization, NL non-executable Payment Intent drafts grounded in deterministic extraction + existing validator, read-only Financial Context Engine, grounded explanations, 8-tool allowlist/security boundary, append-only audit with redaction/retention, loopback API + CLI, 32 new tests (1131 passed, 2 skipped), reproducible evaluation and benchmarks. **BLOCKED for COMPLETE:** configure/verify at least one real model provider or local inference runtime with authorized credentials/runtime and perform real-model quality/security/latency/token evaluation; resolve remaining M011 external infrastructure blockers for production operations. M012 is **PARTIALLY_COMPLETE**, not production-ready.
11. **Partially complete / external tasks BLOCKED (M011):** added evidence-based deployment readiness and fail-closed statuses, hardened webhook transport/fault tests, Windows Task Scheduler deployment tooling (dry-run only; not installed), external rollback drill automation (not executed), 14 new tests (1099 passed, 2 skipped at M011). **Still required for COMPLETE:** provide authorized external provider account/credentials/domain and deploy/verify immutable anchor; authorize/configure real external alert channel and record actual delivery; explicitly approve and install persistent supervisor + verify installed lifecycle; run real external-anchor rollback/recovery drill; update readiness evidence from actual results. M011 is **PARTIALLY_COMPLETE**, not production-ready.
10. **Partially complete (M010):** hardened deployment validation/report, independent verifier, external-anchor automation/status (`external_anchor_deployed=false`), alerting abstraction + loopback webhook/local incidents, Windows/portable supervisor, backup/restore validation, simulated rollback exercise and controlled live testnet wallet resilience. **Still required for COMPLETE:** deploy and independently verify a real external immutable/retention-controlled anchor in a separate admin domain; deploy/test a real external alert channel; run rollback/restore/recovery drills against the real external anchor; implement/test a genuine hardware-backed/HSM or remote signer (or explicitly redesign algorithm use). M010 is **PARTIALLY COMPLETE**, not COMPLETE.
9. **Done:** Milestone 009 explicit security profiles + mandatory hardened TrustGate/bypass prevention, authenticated quorum recovery, checkpoint scheduler/freshness/monitoring, remote HTTP/fake anchor providers, KMS registry/invoice-link/trust-config integrity, deterministic fault scenarios and operational runbook (`docs/SECURITY_AUDIT_M009.md`, `docs/OPERATIONS_RUNBOOK_M009.md`). **Next:** deploy and independently verify a real external immutable anchor (retention-locked object storage/transparency log/remote HSM signer), run controlled live testnet fault-injection/restart drills when wallets are available, add external alerting/supervisor integration and hardware-backed signing.

See `ARCHITECTURE.md`, `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/SECURITY_INVARIANTS.md`, `docs/SECURITY_AUDIT_M007.md`, `docs/SECURITY_AUDIT_M008.md`, `docs/SECURITY_AUDIT_M009.md`, `docs/OPERATIONS_RUNBOOK_M009.md`, `docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md`, `docs/INDEPENDENT_VERIFICATION_M010.md`, `docs/OPERATIONS_RUNBOOK_M010.md`, `docs/RESTORE_AND_ROLLBACK_M010.md`, `docs/HARDWARE_KEY_MANAGEMENT_RESEARCH_M010.md`, `docs/ZCASH_INFRASTRUCTURE_RESEARCH.md`, `docs/TRUST_ANCHOR_ARCHITECTURE.md`, `docs/FINANCIAL_RECORD_INTEGRITY.md`, `docs/RECOVERY_PROCEDURES.md`, and `TECHNICAL_RESEARCH.md` for detail.
