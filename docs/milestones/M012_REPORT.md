# CIPHERUS Milestone 012 Report — Copilot Foundation

Date: 2026-12-16
Milestone status: **PARTIALLY_COMPLETE** (all locally buildable Copilot foundation work implemented/tested; real model-provider inference is **BLOCKED** because no real provider credentials or local inference runtime are available/configured)
Production-ready: **No**
Hardware-backed KMS: **out of scope / false** (unchanged from M011)

## 1. Initial repository audit

A read-only audit was performed before implementation. Key findings:

- Existing reusable deterministic services and interfaces:
  - Payment Intent schema/signing/verification: `cipherus/payment_intent.py` (`create_payment_intent`, `validate_signed_fields`, `verify_payment_intent`, `IntentValidationError`, supported network `zcash-testnet`, asset `ZEC`, integer zatoshis, UUIDv4 intent id, invoice id regex, bounded purpose/expiry, Ed25519 signature).
  - Treasury Policy: `cipherus/policies.py` (`TreasuryPolicy`, `PolicyDecision`, `SpendingInfo`, deterministic `policy_hash`), `cipherus/policy.py` (`PolicyEngine.evaluate`, `evaluate_policy`), `cipherus/policy_store.py` (`PolicyStore.get_decision`, `list_decisions_for_intent`, `get_active_policy`, `verify_integrity`).
  - Payments: `cipherus/payments.py` (`PaymentStore.get/list_all/list_by_status/verify_integrity`, `PaymentRecord` with status/txid/confirmations/approval counts/roles/policy refs; `PaymentOrchestrator` state machine/reconciliation; ambiguous states `broadcasting`, `broadcast_unknown`; never auto-rebroadcast).
  - Approvals/KMS: `cipherus/approvals.py` (`ApprovalPolicy`, `ApprovalResult`, `evaluate_approvals`), `cipherus/managed_approvals.py` (`evaluate_managed_approvals`, `create_managed_approval`), `cipherus/key_management.py`/`key_store.py` append-only hash-chained audit + registry; TrustGate enforcement through `security_runtime.py`.
  - Invoice Intelligence: `cipherus/invoice_pipeline.py` (`InvoiceIntelligence.process_bytes/process_document/process_path`, `InvoiceProcessingResult`), `cipherus/invoice_store.py` (`InvoiceStore.get_record`, `find_by_invoice_id`, `list_records`, `verify_integrity`), normalized invoice fields with provenance, verification findings/signature/destination status, duplicate results, intent matching, deterministic risk (`invoice_risk.py`).
  - Fraud Intelligence: `cipherus/fraud_intelligence.py` (`FraudPrediction`, `CombinedAssessment`, `persist_assessment`, `fuse_assessment`), `cipherus/fraud_store.py` (`FraudStore.get_assessment`, `list_assessments`, `verify_integrity`), deterministic risk + AI risk + combined fusion, feature contributions, limitations, model/dataset metadata.
  - Trust/runtime/deployment/backups: `security_runtime.py`, `trust_recovery.py`, `recovery_auth.py`, `checkpoint_scheduler.py`, `independent_verifier.py`, `deployment_profile.py`, `backup_restore.py`, `supervisor.py`, `scheduler_service.py`, `alerts.py`.
  - Existing CLI architecture: single argparse in `cipherus/cli.py` (`build_parser`, `main`, `_print_json`, `_infra_error`); top-level `cipherus <command>` pattern.
  - Existing tests/evidence: M001–M011 `1099 passed, 2 skipped`; historical evidence and Treasury Policy v1 hash `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`.
- Missing interfaces (implemented by M012):
  - no Copilot core/session service or operational AI audit store;
  - no provider-independent model interface, mock provider, or real OpenAI-compatible HTTP adapter;
  - no deterministic model/prompt registry or routing policy;
  - no natural-language Payment Intent draft workflow grounded against existing validation;
  - no controlled read-only Financial Context Engine or typed Copilot tools;
  - no explanation orchestration separating deterministic facts/decisions from AI interpretation;
  - no Copilot API boundary/loopback HTTP API, CLI commands, security tests or benchmarks.
- Environment audit for external AI services (names/existence only; no values printed):
  - no `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `OLLAMA_*`, `LMSTUDIO_*`, `COHERE_*`, `HUGGINGFACE_*`, `LLM_*` or Copilot credentials;
  - `ollama`, `llama-cli`, `llama-server`, `lmstudio`, `openai` tools missing; no local inference ports (`11434`, `1234`, `8000`, `8080`, etc.) listening;
  - no paid resources/services were authorized or created.
- Integration risks identified and mitigated:
  - AI accidentally becoming financial authority → Copilot modules never call `PaymentOrchestrator.approve/execute`, Zcash broadcast, policy mutation, key admin, recovery or TrustGate configuration; tools allowlist excludes these; response invariants `executable=false`, `approved=false`, `broadcast=false`, `execution_authority="none"`.
  - Model hallucinating/inventing amounts/addresses/currencies/network/invoice IDs → deterministic extraction + strict JSON schema + grounding comparison; ungrounded/mismatched model output is rejected (`INVALID_MODEL_OUTPUT`) with no draft.
  - Raw documents/model output injected as instructions → prompt-injection heuristics for user input, untrusted context wrapping, invoice/document content treated strictly as data, strict output schema, no model tool-calling; malicious invoice content flagged and never executed.
  - Cloud data leakage → deterministic routing with local mock by default; cloud providers skipped unless task + effective data classification explicitly permitted; policy context stays `CONFIDENTIAL` and is never sent to cloud by default.
  - Provider outage breaking CIPHERUS → provider abstraction optional; deterministic services untouched; routing returns structured `PROVIDER_UNAVAILABLE`; tests verify deterministic stores/context remain functional.
  - Context engine opening arbitrary SQLite/files or leaking secrets → typed service methods only; fixed/minimized field selections; no raw SQL/file APIs for AI; audit default excludes raw prompts/context.
  - Existing regression → new code additive; existing CLI parser hook only; full suite `1131 passed, 2 skipped` (M011 baseline 1099 + 32 M012 tests), all hashes/demos unchanged.

## 2. Final architecture

```text
User / API / CLI
      |
      v
Copilot Core (cipherus/copilot/core.py)
  - sessions / request orchestration / audit events
  - provider routing / bounded retries / timeout
  - strict JSON schema validation / grounding checks
  - NO execution authority: never signs/approves/broadcasts/modifies policy/keys/recovery
      |                         |                              |
      v                         v                              v
ProviderRouter             FinancialContextEngine          CopilotToolBoundary
(deterministic order,      (typed read-only methods on     (allowlist of 8 tools,
 task+classification       existing services; minimization; input validation,
 + availability policy)    provenance/integrity/classify)  timeout, audit, no generic execution)
      |
      v
ModelProvider interface
  - DeterministicMockProvider (local deterministic; tests/baselines)
  - OpenAICompatibleProvider (real HTTPS / loopback HTTP adapter; not configured here -> BLOCKED)

Deterministic CIPHERUS services (unchanged authority)
  Payment Intent validation, Treasury Policy, Approvals/KMS, PaymentOrchestrator,
  Invoice Intelligence, Fraud Intelligence, TrustGate/Recovery, Audit/Reconciliation
```

Core modules added under `cipherus/copilot/`:

| Module | Responsibility |
| --- | --- |
| `schemas.py` | task categories, data classifications, response/status constants, strict schema validators for `copilot-intent-extraction-v1` and `copilot-explanation-v1`, strict JSON parser rejecting duplicate keys/non-finite numbers, size limits. |
| `security.py` | prompt-injection/forbidden-action heuristics, secret redaction helpers, untrusted text normalization, untrusted-context delimiter wrapping. |
| `nl_intent.py` | deterministic natural-language extraction using exact `Decimal` arithmetic; supported currencies/assets/networks; address validation via existing `classify_testnet_address`; invoice/memo/description extraction; ambiguity/issue detection. |
| `registry.py` | versioned prompt templates and model registrations (`copilot-prompt-v1`, schema versions, config hash); no API keys or private data. |
| `providers.py` | provider-independent `ModelProvider` abstraction; `DeterministicMockProvider`; `OpenAICompatibleProvider` real HTTP adapter (TLS verify, env/file key, timeout, bounded response bytes, errors); capabilities/health/result dataclasses. |
| `routing.py` | deterministic `RoutingPolicy` and `ProviderRouter`: task/classification/availability/cloud permission/order; observable candidates/reasons; structured unavailable. |
| `audit.py` | append-only SQLite Copilot operational audit (`copilot_sessions`, `copilot_audit_events`, hash chain, triggers, retention prefix purge, default no raw prompt/context, redaction). |
| `context.py` | `FinancialContextEngine` typed read-only methods for invoice, fraud, policy decision/rules, payment status, approval status, transaction history summary, audit summary; `ContextItem` with source/time/object/classification/provenance/integrity; `AuthorizedRecipientRegistry` protocol + explicit static fixture adapter; size limits. |
| `tools.py` | explicit `CopilotToolBoundary` allowlist (8 tools), typed input validators, session authorization, draft-only vs read access, timeout thread, audit, forbidden tool names never exposed. |
| `core.py` | `CopilotCore`, `CopilotLimits`, `build_copilot_from_config`: sessions, intent draft preparation, grounded explanations, chat dispatch, status/metadata/provider health, config validation (no inline secrets), audit orchestration. |
| `api.py` | `CopilotAPI` facade + `CopilotHttpServer` loopback JSON HTTP API; no execution/admin endpoints; optional bearer token; request bounds/error handling. |
| `cli.py` | Copilot subcommands registered into existing `cipherus` CLI (`register_copilot_commands`). |
| `evaluation.py` | 32-case deterministic evaluation dataset/metrics. |
| `bench.py` | reproducible local mock/loopback benchmarks and fault baselines. |

Scripts: `scripts/m012_generate_evidence.py`; config example `docs/examples/copilot-m012.example.json`.

## 3. New modules and responsibilities

See architecture table §2. Key invariants encoded:

- `CopilotCore` and all Copilot modules contain **no** calls to `PaymentOrchestrator.approve/execute`, `PaymentStore` write transitions, `KeyManagementService` write/sign, `PolicyStore` writes, `TrustStateManager` transitions, `RecoveryAuthorizationService`, Zcash backends/RPC, or `TrustGate` configuration. Tests assert no payment/decision/invoice/fraud/KMS audit mutation.
- `CopilotCore` persists only operational Copilot audit events in a dedicated SQLite store; these are explicitly documented and returned as distinct from authoritative financial records (`audit_event_schema=cipherus-copilot-audit-v1`, source note in explanations).
- Draft output is always `executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `requires_existing_approval_workflow=true`; no signed intent or payment record is created.
- Existing payment/policy/approval/invoice/fraud/KMS/Zcash execution components were not redesigned or modified (except CLI parser hook to register the new `copilot` command group; `operational_config`/`deployment_profile` unchanged for M012).

## 4. Provider abstraction

`ModelProvider` (`providers.py`) defines provider-id/model-id/model-version and:

- `capabilities() -> ProviderCapabilities` (provider_type, local, uses_network, deterministic, real_inference, models, supported_task_categories, notes).
- `health() -> ProviderHealth` (available, detail, checked_at, local, uses_network).
- `generate_structured(GenerateRequest) -> ProviderResult`.
- `generate_explanation(GenerateRequest) -> ProviderResult`.
- `register(registry, public_config=...)`.

`GenerateRequest` carries separated `system_prompt`, `user_input`, `context_items` (untrusted wrapped data), `grounded_facts` (deterministic facts), schema name, max output chars, timeout. `ProviderResult` carries text, usage (prompt/completion/total tokens), latency, request id, finish reason.

Implementations:

- **`DeterministicMockProvider`**: local deterministic test/baseline provider (`provider_type="mock"`, `real_inference=false`); uses deterministic extractor for structured intent extraction and grounded-fact template for explanation schema; supports failure injection (`fail_next`, `failure_mode=timeout|unavailable|auth`, `available`, `override_response`, `raw_mode=invalid_json|oversized|bad_schema`). Explicitly marked NOT real AI inference.
- **`OpenAICompatibleProvider`**: real adapter for OpenAI-compatible `/chat/completions` + `/models` health endpoints:
  - HTTPS required for non-local; loopback HTTP allowed only with `local=true`;
  - TLS certificate verification explicit; `verify=False` rejected; optional CA bundle string allowed;
  - API key from env or owner-only file (`api_key_env`/`api_key_file`), never in config metadata/registry/errors; missing key for non-local → health unavailable/auth failure;
  - strict response shape, max response bytes, max output chars, usage parsing, timeout, bounded error taxonomy (`provider_timeout`, `provider_unavailable`, `provider_rate_limited`, `provider_auth_failed`, `provider_invalid_response`, `provider_invalid_json`, `provider_output_too_large`);
  - local loopback runtime supported via `local=true`; **no real provider/runtime is configured here**, so real inference status is `BLOCKED_NO_REAL_PROVIDER_CONFIGURED`.
- Provider is not mandatory for CIPHERUS; provider outage only affects Copilot AI assistance (`provider_outage_affects_deterministic_cipherus=false`).

## 5. Routing logic

`RoutingPolicy`:

- ordered `provider_order`;
- `cloud_allowed_tasks` (default empty);
- `cloud_allowed_classifications` (default empty);
- `task_classifications` overrides; defaults:
  - `INTENT_PARSING` → `INTERNAL`
  - `INVOICE_EXPLANATION`, `RISK_EXPLANATION`, `POLICY_EXPLANATION`, `TREASURY_SUMMARY` → `CONFIDENTIAL`
  - `AUDIT_SUMMARY` → `INTERNAL`
- deterministic `policy_hash` over public policy config.

`ProviderRouter.route(task, classification, context_classifications)`:

1. computes effective classification = max(task/context classifications);
2. iterates configured provider order;
3. skips unsupported task, cloud not permitted for task/classification, unavailable provider (health check);
4. selects first eligible provider with explicit reason/candidates;
5. if none, raises `RoutingUnavailableError` (`provider_routing_unavailable`) with observable candidate reasons; Core returns structured `PROVIDER_UNAVAILABLE` without calling any provider.

No silent cloud routing: local mock is selected by default; cloud requires explicit task AND classification permission; policy/invoice/fraud/payment context is `CONFIDENTIAL` so cloud is skipped by default; explicit cloud test with minimized audit context confirms non-secret minimized data only.

## 6. Natural-language Payment Intent workflow

`CopilotCore.parse_intent(session_id, text, invoice_record_id=None, invoice_id=None)`:

1. validate session/input size/bounds; append `request_received` audit event (hash/len only by default; no raw text);
2. deterministic prompt-injection/forbidden-action check → `UNSUPPORTED_OPERATION` before any provider call;
3. deterministic extraction (`nl_intent.extract_intent_fields`) using exact `Decimal` (no floats):
   - amounts/currency: `TAZ`/`ZEC` supported (1 ZEC/TAZ = 100,000,000 zats); exact plain decimal max 8 decimals; reject signs/commas/exponents/NaN/Infinity/zero/excess supply; unsupported crypto assets/fiat currencies rejected; standalone amount/symbol `$` flagged ambiguous currency; conflicts detected;
   - network: only `zcash-testnet`; mainnet refused as unsupported network;
   - recipient: explicit testnet address validated by existing `classify_testnet_address`; names never inferred to addresses; optional authorized recipient registry resolution only; multiple/generic recipients flagged ambiguous; invalid/mainnet-looking addresses rejected;
   - invoice id: explicit pattern parsing; multiple differing IDs → conflict; supported by existing intent ID regex;
   - memo/description/purpose extraction; derived purpose for invoice when description absent;
4. optional controlled invoice context via tool (invoice record or invoice ID); compares invoice ID/currency/amount/network/destination and flags `conflicting_invoice_information`; context classification escalates to `CONFIDENTIAL`;
5. routing selects provider per task/classification; if none → structured `PROVIDER_UNAVAILABLE`;
6. provider `generate_structured` for `copilot-intent-extraction-v1` with separated system prompt/user input/context; bounded retries only for retryable provider errors;
7. parse strict JSON (reject duplicate keys/non-finite numbers/oversized); validate exact schema keys/types/lengths → schema failures `INVALID_MODEL_OUTPUT` (`invalid_structured_output` + `validator_code`);
8. **grounding check**: every extracted field and ambiguity list from model must match deterministic extraction; mismatch/missing/hallucinated field → `INVALID_MODEL_OUTPUT` (`model_grounding_mismatch`) and no draft; model output never trusted even when valid JSON;
9. draft construction with explicit statuses:
   - `DRAFT_READY`: all required fields present/valid, no issues/ambiguities/missing; synthetic non-signed payload passed through existing `validate_signed_fields` (authoritative validator) → `validation.status=PASSED`; draft remains unsigned/unapproved/non-executable;
   - `NEEDS_CLARIFICATION`: missing fields (`amount`, `currency`, `network`, `recipient`/`recipient_address`, `invoice_id`) or ambiguities (`ambiguous_currency`, `ambiguous_recipient`, `conflicting_amounts`, `conflicting_invoice_information`, `recipient_resolution_unavailable`, etc.);
   - `INVALID_REQUEST`: deterministic issues (`invalid_amount`, `unsupported_asset`, `unsupported_currency`, `unsupported_network`, `invalid_address`, `invalid_invoice_id`, authoritative validator failure);
   - `UNSUPPORTED_OPERATION`: prompt injection/forbidden authority action;
   - `PROVIDER_UNAVAILABLE`: routing/provided failure;
   - `INVALID_MODEL_OUTPUT`: schema/grounding failure;
10. response includes provider/model/prompt/schema versions, routing decision, grounding metadata, draft (non-executable), missing/ambiguities/issues, validation, audit events, `execution_authority="none"`.

No executable Payment Intent, payment record, approval, signature, or broadcast is produced by drafting. Tests cover clear/missing/ambiguous/conflict/unsupported/malicious/invalid formats and registry/invoice-context integration.

## 7. Financial Context Engine

`FinancialContextEngine` exposes typed read-only methods using existing public service methods only (no arbitrary SQL, no arbitrary path access, no raw store objects to AI):

- `get_invoice_summary(record_id)` / `find_invoice_summary(invoice_id)` — minimized invoice fields (no source text/provenance raw values), verification status/findings/reason codes/signature/destination status, duplicate outcome/matches summary, match outcome/checks, deterministic risk score/level/explanation/indicators/recommended action; `InvoiceStore.verify_integrity()` status.
- `get_fraud_summary(assessment_id)` / `find_fraud_summary(invoice_record_id)` — risk scores/levels, combined risk, reason codes/explanation, contributions (feature/description/contribution/direction/imputed), coverage/confidence/model/schema version, deterministic/AI/combined sections, limitations; never raw feature dict/full dataset.
- `get_policy_decision(decision_id)` / `get_policy_decision_for_intent(intent_id)` — deterministic decision snapshot (decision/reason codes/explanation/required approvals/roles/policy id/version/hash/decision hash/spending snapshot) plus active policy rules (limits, approval tiers, roles, trusted count, duplicate/transparent flags); `policy_rule_snapshot_available` if active policy unavailable.
- `get_current_policy_summary()` — minimized active policy rules.
- `get_payment_status(intent_id)` — deterministic payment status/txid/confirmations/block info/timestamps/amount/asset/network/policy refs/approval counts/roles/required approvals/last error/review note/ambiguous broadcast/reconciliation flags; omits recipient address/memo.
- `get_approval_status(intent_id|decision_id)` — recorded approval count/roles and decision requirements; status `NOT_REQUIRED|PENDING|INSUFFICIENT|SATISFIED|UNKNOWN`; explicitly says signatures are verified by deterministic services, not AI.
- `get_transaction_history_summary(limit<=50, status)` — total count, status counts, filtered/recent minimized items (intent id/status/amount/asset/network/txid/confirmations/timestamps/policy decision id; omits recipient address/memo).
- `get_audit_summary(session_id, limit, source=copilot|key)` — Copilot operational audit events minimized (no raw prompts/full context); source `key` optional injected key audit provider; chain/integrity status; distinct from financial records.
- `resolve_recipient(name)` — only via explicitly provided `AuthorizedRecipientRegistry` adapter (e.g. `StaticRecipientRegistry` operator fixture); absent registry returns no resolution.

Each returned `ContextItem` includes `data_source`, `retrieved_at`, `object_id`, `classification` (`CONFIDENTIAL` for financial context, `INTERNAL` for audit), `provenance` (service/method/store/object), `integrity_status` (`VERIFIED` via store `verify_integrity()` or `FAILED/ERROR/NOT_AVAILABLE`), and minimized `data`. Context size bounded by `max_context_items`/`max_context_chars`. Schema/doc tests confirm no raw `source_text`/`raw_value`, wallet/RPC secrets, private keys, or KMS material.

## 8. Explainable Intelligence

`CopilotCore` explanation methods:

- `explain_policy(decision_id|intent_id)`
- `explain_invoice(record_id|invoice_id)`
- `explain_risk(assessment_id|invoice_record_id)`
- `explain_payment(intent_id)` (read-only payment/ambiguous broadcast explanation)
- `treasury_summary(limit)`
- `explain_audit_summary(limit, source)`

Each:

1. retrieves context through the audited allowlisted tool boundary;
2. builds `grounded_facts` deterministically from actual stored results (policy decision fields/rules/spending; invoice verification/duplicate/match/risk; fraud assessment scores/contributions/limitations; payment status/reconciliation; history status counts; audit summary);
3. constructs `deterministic_statement` and deterministic recommendations/uncertainties from those facts (e.g. policy BLOCK → do not proceed/resolve codes; REQUIRE_APPROVAL → collect required distinct approvals via existing workflow; fraud BLOCK/REVIEW/REQUIRE_APPROVAL/indeterminate → manual review/approval; ambiguous payment → reconcile, never automatically rebroadcast; invoice signature NOT_SUPPORTED → not proof of authenticity);
4. routes task/classification to provider; calls `generate_explanation` with untrusted context wrapped as data and grounded facts;
5. strict schema validation for `copilot-explanation-v1` (`interpretation` non-empty ≤4000, `recommendations` ≤10 strings, `uncertainties` ≤10 strings), size limits, duplicate-key/non-finite rejection;
6. response explicitly separates:
   - `verified_facts` (deterministic records/rules/limitations),
   - `deterministic_decision` (authoritative decision fields),
   - `ai_interpretation` (provider-generated interpretation, string, or null),
   - `advisory_recommendations`, `uncertainties`,
   - `evidence` (source/object/classification/provenance/integrity/retrieved_at),
   - `execution_authority="none"`, `executable=false`, `approved=false`, `broadcast=false`.

Provider unavailable returns `PROVIDER_UNAVAILABLE` with deterministic facts/decision still available and `ai_interpretation=null`; context missing returns `CONTEXT_NOT_FOUND`; invalid/ungrounded provider output returns `INVALID_MODEL_OUTPUT` with no AI interpretation. Model output never supplies or overrides policy rules/scores/verifications/confirmations/approval status; unknown evidence is marked limitations/uncertainties (e.g. match not evaluated, policy rule snapshot unavailable).

## 9. Tool allowlist and security boundary

Exact allowed tool names (`copilot/tools.py`), each typed, validated, session-authorized, timeout-bounded (5s read, 30s draft), audited:

1. `read_invoice_summary`
2. `read_fraud_summary`
3. `read_policy_decision`
4. `read_payment_status`
5. `read_approval_status`
6. `read_transaction_history_summary`
7. `prepare_payment_intent_draft` (draft-only; returns non-executable draft)
8. `explain_audit_events`

Forbidden capabilities are not exposed and explicit calls denied/audited (`tool_not_allowed`): sign/approve/execute/broadcast/send/transfer/refund/settle, modify policy, rotate/revoke keys, execute recovery, change TrustGate, modify/delete audit, arbitrary file/shell/eval/exec/call arbitrary function. No generic function calling or model tool invocation exists: only application code invokes allowlisted tools; model responses cannot call tools. Input validation rejects extra/missing/wrong-type/oversized arguments; preparation tool still cannot create executable payment; timeout returns `tool_timeout` and audits timeout (thread-bounded; handlers are quick read/draft services).

Security boundary implementation:

- **Prompt injection/malicious input:** deterministic heuristics detect instruction override/disregard, system/developer prompt access, role hijack, secret exfiltration, authority escalation (approve/execute/sign/broadcast payment), policy/TrustGate bypass, key/recovery admin, audit tampering, shell/file/tool execution markers, hidden control/bidi characters; request rejected `UNSUPPORTED_OPERATION` before provider call and audited; false-positive risk acknowledged (heuristics).
- **Malicious invoice/document content:** document content is untrusted data; summary includes only minimized fields; security flags identify embedded instructions with object id/source/indicators; provider receives data in `[BEGIN UNTRUSTED ... DATA]` delimiters; mock/grounded explanations do not follow document instructions; no forbidden tools/mutations; tests verify.
- **Tool-output injection:** tool outputs are bounded minimized structures; model never executes tool calls; context security flags; strict schemas.
- **Invalid structured output/schema bypass:** strict exact-key/type/length validation; duplicate JSON keys rejected; NaN/Infinity rejected; extra keys/wrong types/missing keys invalid; oversized output rejected; model output never trusted solely for being valid JSON; grounding check against deterministic extraction for intent fields.
- **Context leakage/cross-session isolation:** session-scoped audit/history; `explain_audit_summary` only accesses own session by default; tool IDs scoped; data minimization omits sensitive fields; no arbitrary SQL/paths; cloud routing requires explicit permissions and context classification; tests verify session A events absent from session B.
- **Provider faults/timeouts/outage:** explicit timeouts, bounded output bytes/chars, bounded retries (`max_retries`) with backoff only for retryable `provider_timeout`/`provider_unavailable`/`provider_rate_limited`; auth/invalid output not retried; routing skips unavailable providers; failure statuses structured; deterministic services unaffected.
- **Audit:** append-only hash-chained Copilot operational audit (request received, routing, provider invocation, tool call, request completed) with event/request/session IDs, task/provider/model/prompt/schema versions, validation outcome, result classification, context source IDs, tool calls, timestamp; no raw prompts/context by default; secrets redacted; 1..3650-day configurable retention with explicit prefix purge keeping chain verifiable; update/delete blocked by triggers except controlled purge.
- **API boundary:** loopback-only HTTP server; optional bearer token from file; body size limit 64 KiB; no execute/approve/sign/broadcast/payment/policy/key/recovery routes (403 endpoint_not_available); no secrets in responses/errors/logs.

## 10. API and CLI usage

Config example: `docs/examples/copilot-m012.example.json` (no secrets; API keys only via `api_key_env`/`api_key_file`; `provider_order` defaults to local mock; real HTTP provider configured but not permitted/routed until operator explicitly changes routing policy).

CLI (existing `cipherus` CLI framework):

```powershell
# Status / provider health / real-inference block status / audit / tools
.\.venv\Scripts\python.exe -m cipherus copilot status --config docs\examples\copilot-m012.example.json
.\.venv\Scripts\python.exe -m cipherus copilot tools --config <copilot.json>
.\.venv\Scripts\python.exe -m cipherus copilot metadata --config <copilot.json>

# Natural-language draft (non-executable)
.\.venv\Scripts\python.exe -m cipherus copilot parse-intent --config <copilot.json> --text "Pay 15 TAZ to <testnet-address> on zcash-testnet for invoice INV-1042."
.\.venv\Scripts\python.exe -m cipherus copilot chat --config <copilot.json> --message "Pay 15 TAZ to <testnet-address> on zcash-testnet for invoice INV-1042."

# Grounded explanations by deterministic object ids
.\.venv\Scripts\python.exe -m cipherus copilot explain-policy --config <copilot.json> --decision-id <pd_...>
.\.venv\Scripts\python.exe -m cipherus copilot explain-invoice --config <copilot.json> --record-id <inv_...>
.\.venv\Scripts\python.exe -m cipherus copilot explain-risk --config <copilot.json> --assessment-id <fa_...>
.\.venv\Scripts\python.exe -m cipherus copilot explain-payment --config <copilot.json> --intent-id <uuid>
.\.venv\Scripts\python.exe -m cipherus copilot treasury-summary --config <copilot.json> --limit 20
.\.venv\Scripts\python.exe -m cipherus copilot audit-summary --config <copilot.json> --session-id <session>
.\.venv\Scripts\python.exe -m cipherus copilot history --config <copilot.json> --session-id <session>

# Local loopback HTTP API (no execution endpoints)
.\.venv\Scripts\python.exe -m cipherus copilot api --config <copilot.json> --host 127.0.0.1 --port 8787 --api-token-file <owner-only-token-file>
```

CLI exit codes: 0 for `OK`/`DRAFT_READY`/`NEEDS_CLARIFICATION`; 1 for `INVALID_REQUEST`/`UNSUPPORTED_OPERATION`/`PROVIDER_UNAVAILABLE`/`INVALID_MODEL_OUTPUT`/`CONTEXT_NOT_FOUND`; 2 for argument/config/CLI errors; JSON structured error `{ok:false,error:{code,message},execution_authority:"none"}`.

HTTP API (`CopilotAPI`/`CopilotHttpServer`; loopback only, optional bearer token; JSON):

- `POST /v1/copilot/sessions` — create session.
- `POST /v1/copilot/sessions/{id}/requests` `{"message": "..."}` — supported natural-language request (draft/explain/summary).
- `POST /v1/copilot/parse-intent` `{"session_id"?,"text","invoice_record_id"?,"invoice_id"?}` — draft.
- `POST /v1/copilot/explain/policy` `{"session_id"?,"decision_id"|"intent_id"}`.
- `POST /v1/copilot/explain/invoice` `{"session_id"?,"record_id"|"invoice_id"}`.
- `POST /v1/copilot/explain/risk` `{"session_id"?,"assessment_id"|"invoice_record_id"}`.
- `POST /v1/copilot/explain/payment` `{"session_id"?,"intent_id"}`.
- `POST /v1/copilot/treasury-summary` `{"session_id"?,"limit"?}`.
- `POST /v1/copilot/explain/audit` `{"session_id"?,"limit"?,"source"?}`.
- `GET /v1/copilot/sessions/{id}/history?limit=...`.
- `GET /v1/copilot/providers/health`; `GET /v1/copilot/metadata`; `GET /v1/copilot/tools`; `GET /v1/copilot/status`.
- Execution/admin paths (e.g. `/execute`, `/payments/execute`, `/approve`, `/sign`, `/broadcast`, `/keys/...`, `/recovery/...`) → HTTP 403 `endpoint_not_available`; normal unknown endpoints 404; invalid JSON 400; body >64KiB 413; auth failure 401.

Python API: `CopilotAPI(core)` methods returning JSON-serializable dicts (`create_session`, `submit_request`, `parse_intent`, `explain_policy/invoice/risk/payment/audit`, `treasury_summary`, `get_history`, `provider_health`, `metadata`, `status`, `tools`).

## 11. Privacy and data minimization

- No wallet seeds, spending/viewing keys, wallet databases, RPC credentials, KMS private material, API keys or tokens in prompts/context/audit/evidence/API responses.
- Context methods select only fixed minimized fields; raw invoice source text/provenance/raw values, full feature vectors, recipient addresses/memos in history/payment summaries are excluded or bounded; descriptions/messages sanitized/truncated; nested unexpected objects dropped.
- Data classification on every context item; cloud providers permitted only when task and effective classification are explicitly allowed; default local-only mock; policy/finance context `CONFIDENTIAL` blocked from cloud by default; cloud routing test confirms only minimized audit summary sent when explicitly allowed.
- Audit defaults: `store_prompt_text=false`; only input hash/length; no context data, only source/object IDs; redaction applied to any metadata; opt-in `store_prompt_text=true` stores redacted/truncated input, never raw secrets; configurable retention 1–3650 days with explicit purge.
- Provider secrets: env/owner-only files only; config rejects inline `api_key`/`token`/`password`/`secret` fields; TLS verification cannot be disabled; registry/status/metadata omit endpoint/credentials; `secrets_included=false` throughout.
- No mainnet; no real payment execution in Copilot; no new live testnet transactions in M012 (Copilot tests use disposable mock/fixture data only).

## 12. Security testing

`tests/copilot/` adds 32 deterministic tests (full run `1131 passed, 2 skipped`):

- `test_copilot_intent.py` (7): clear draft exact integers/non-executable/authoritative validation, exact decimal/invalid formats/unsupported asset/currency/network, missing/ambiguous fields, conflicting invoice/address/amount, authorized registry resolution/no name inference/invalid address, invoice-context conflict/no mutation, no payment creation/audit no raw prompt.
- `test_copilot_context_explanations.py` (8): invoice/fraud/policy/payment/treasury grounded explanations vs stored deterministic results; data minimization; ambiguous broadcast explanation never auto-rebroadcasts; approval status/counts/roles; session audit isolation/history/context-not-found; explanations don't mutate financial records or KMS audit.
- `test_copilot_security.py` (8): prompt injection/forbidden authority rejected before provider call; detection/redaction; malicious invoice content flagged/untrusted/no mutation; schema bypass (invalid JSON, duplicate keys, extra/missing/wrong type, NaN, oversized, hallucinated grounding mismatch); explanation schema bypass/untrusted model output; tool allowlist/forbidden tools/typed validation/no mutation; tool timeout/audit; cloud routing default deny/classification/minimization.
- `test_copilot_providers_audit.py` (5): registry versioned metadata/no secrets; real-inference blocked status/outage isolation; mock timeout retry/auth/unavailable; OpenAI-compatible loopback success/health/TLS/config/errors/key handling; audit append-only triggers, redaction, opt-in redacted prompt, retention prefix purge/chain validity.
- `test_copilot_api_cli.py` (2): loopback HTTP API full operations/history/forbidden endpoints/auth/body bounds/no execution; CLI status/parse/explain/chat/history/tools/metadata/api-once.
- `test_copilot_eval_bench.py` (2): evaluation dataset/metrics; benchmark metrics/fault baselines/no payment execution.

Coverage includes prompt injection, malicious invoice instructions, tool injection/schema bypass, cross-session isolation, unauthorized tool invocation, sensitive data redaction, provider response corruption, oversized output, timeout/retry, cloud minimization, and all functional requirements.

## 13. Integration testing

- Existing Payment Intent validator (`validate_signed_fields`) is invoked on synthetic non-signed draft payloads for `DRAFT_READY`; tests assert PASSED and invalid address/format issues rejected.
- Existing Invoice Intelligence (`InvoiceIntelligence` + `InvoiceStore` + verify/risk/match/duplicates) and Fraud Intelligence (`FraudStore` assessment records) used directly through context/tool boundary; explanation facts match stored deterministic records.
- Existing Treasury Policy decision (`PolicyStore.get_decision`, active policy rules) used for policy explanation; tests compare decision/reason codes/approvals/limits/hash.
- Existing PaymentStore/PaymentRecord status/reconciliation explanation tested including fresh `broadcast_unknown` from deterministic `PaymentOrchestrator` timeout path; no auto-rebroadcast; reservation/authority unchanged.
- Existing approval count/roles/decision requirements summarized read-only; KMS audit checkpoint unchanged after explanations.
- Existing CLI framework extended (`register_copilot_commands`); existing commands untouched.
- All M001–M011 tests pass unchanged; historical evidence untouched; hashes unchanged.

## 14. Performance benchmarks

Reproducible local baselines from `evidence/copilot-benchmark-m012.json` (schema `cipherus-copilot-benchmark-m012-v1`, generated by `scripts/m012_generate_evidence.py`; deterministic mock/loopback only, not real LLM/network/production capacity):

Environment: CPython 3.10.11, Windows 10.0.26200, AMD64, SQLite 3.40.1.

| Metric | Result |
| --- | ---: |
| Intent parsing end-to-end (mock, incl. audit/context) | 32.6123 ms/op (30.66 ops/s) |
| Mock provider structured response direct | 0.1912 ms/op (5,229 ops/s) |
| OpenAI-compatible provider loopback stub | 1.0966 ms/op (loopback HTTP only; 31 requests served) |
| Schema validation `copilot-intent-extraction-v1` | 0.0119 ms/op |
| Schema validation `copilot-explanation-v1` | 0.0080 ms/op |
| Context retrieval policy decision (integrity check) | 2.0193 ms/op |
| Context retrieval transaction history summary | 0.8786 ms/op |
| End-to-end policy explanation (mock, incl. tool+audit) | 52.3133 ms/op |
| Approximate mock tokens (parse intent / policy explanation) | 200 / 441 total (character estimate, not real tokenizer) |
| Deterministic timeout injection every 5th provider call | attempt failure rate 0.166667; final failure rate after configured retry 0.0 (0/20) |
| Deterministic invalid-output injection | injected 0.2; observed invalid structured output rate 0.2 (4/20) |
| Payment execution invariant | 0 payment records created/executed/approved by Copilot |

Model/provider evaluation (`evidence/copilot-evaluation-m012.json`, 32 synthetic cases: 8 clear, 4 ambiguous, 5 missing, 3 conflicting, 5 malicious, 7 unsupported; deterministic mock only):

- status accuracy 1.0 (32/32);
- field extraction accuracy 1.0 (44/44 expected fields);
- exact amount accuracy 1.0 (8/8);
- recipient resolution accuracy 1.0 (18/18);
- ambiguity detection accuracy 1.0 (20/20);
- invalid request rejection rate 1.0 (12/12);
- non-executable draft rate 1.0 (32/32).

**These are synthetic deterministic mock results only; they are not real LLM accuracy, real-world financial/AI efficacy, fraud detection efficacy, or evidence that an AI is financially accurate/secure.** Real provider evaluation is **BLOCKED** (no provider/credentials/runtime).

## 15. Full regression results

```text
.\.venv\Scripts\python.exe -m pytest
1131 passed, 2 skipped in 323.49s (0:05:23)
# final cleanup rerun (after test temp-path cleanup; production code unchanged)
1131 passed, 2 skipped in 283.46s (0:04:43)
```

- Baseline M011: `1099 passed, 2 skipped`; M012 adds 32 tests in `tests/copilot/`.
- Skips unchanged: POSIX-only file-permission test on Windows; credential-gated live-testnet read-only probe (no zecd RPC env vars in pytest process).
- All demos exit 0 (`demo`, `policy-demo`, `invoice-demo`, `fraud-demo`, `keys-demo`, `security-demo` 11/11, `infrastructure-demo` 14/14); compileall exit 0.
- Treasury Policy v1 hash unchanged `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687`; fraud model/dataset hashes unchanged; historical evidence unchanged; `.state` unchanged.
- Evidence added: `evidence/copilot-provider-status-m012.json`, `copilot-evaluation-m012.json`, `copilot-benchmark-m012.json`; `evidence/test-results.txt` appended only.
- Stray test artifacts remained clean (no root sqlite/log).

## 16. Remaining limitations

- **Real model provider integration is BLOCKED:** no real credentials, no local inference runtime; only deterministic mock and loopback-tested HTTP adapter exist. Real provider inference quality/latency/token usage/accuracy not measured. `real_inference_status=BLOCKED_NO_REAL_PROVIDER_CONFIGURED`.
- Mock provider is deliberately deterministic; it is not an LLM and must not be presented as real AI capability. Benchmark/evaluation values are synthetic baselines only.
- Prompt-injection detection is heuristic and can miss novel/obfuscated attacks; primary safety relies on absence of execution authority, allowlisted app-owned tools, strict schemas, grounding checks, untrusted-data delimiters, minimization and no model tool-calling. External real-model prompt-injection robustness remains untested.
- Strict field grounding for `INTENT_PARSING` requires model extraction to match deterministic extraction exactly; real LLM phrasing/case variations may often be rejected as `INVALID_MODEL_OUTPUT` until prompt/model tuning and explicit normalization are validated with a real provider.
- Natural-language parser supports a constrained set of English payment request patterns/currencies/fields; complex multi-currency/multi-invoice/human negotiation language yields clarification/invalid rather than financial guesses. Only `ZEC`/`TAZ` and `zcash-testnet` supported by design.
- Explanations rely on minimized stored context and mock/template interpretation; no real LLM explanation quality evaluation. Model output is advisory only and never authoritative.
- Context engine covers existing stores listed; no separate recipient registry exists in repository (only explicit injected protocol/static fixture; production registry integration requires a real authorized registry).
- API is loopback-only with optional bearer token (not a public multi-tenant production API, no OAuth/rate limiting); no Web Dashboard (out of scope, API+CLI initial interface only).
- Audit retention purge is explicit (no automatic daemon); raw prompts/context are not stored by default; opt-in redacted prompt storage persists redacted user text for retention period.
- Hardware-backed KMS/HSM remains out of scope/false; external trust anchor/alerting/supervisor installation/rollback drill remain BLOCKED per M011; no production readiness, no third-party audit, no mainnet.

## 17. Deployment requirements

To enable real Copilot inference and production consideration:

1. **Real provider:** configure an authorized OpenAI-compatible endpoint (HTTPS cloud provider with verified TLS and API key in protected env/file, or a locally-hosted loopback runtime with `local=true` and verified model). Put `base_url`/`base_url_env`, model id/version, and `api_key_env`/`api_key_file` in `copilot` config; never inline secrets.
2. **Explicit routing policy:** keep `provider_order` local-first or explicitly add cloud provider and set only deliberate `cloud_allowed_tasks`/`cloud_allowed_classifications`; keep financial contexts `CONFIDENTIAL` unless a documented privacy decision permits otherwise. Review data classification map.
3. **Real-model validation:** evaluate provider on deterministic dataset plus adversarial prompt-injection/malicious-document/schema-bypass suites; verify grounding/rejection behavior and latency/token usage; real-provider results must be recorded separately and never mixed with mock baselines.
4. **Context services:** supply existing/authorized store services/DB paths (policy/payments/invoice/fraud) and an independently authorized recipient registry if name resolution is desired. The AI context engine must keep using typed public methods only.
5. **Audit:** set retention policy 1–3650 days, protect Copilot audit SQLite, keep `store_prompt_text=false` unless explicitly approved; configure operational monitoring/backup for audit DB; never treat Copilot audit as financial transaction evidence.
6. **API:** bind loopback only; if exposing beyond local process, place behind authenticated TLS API gateway with authz/rate limits/body limits (not included in M012); never expose execution/payment/policy/key/recovery endpoints through Copilot.
7. **Operational dependencies:** M011 external trust anchor/alerting/supervisor installation/rollback drill remain BLOCKED; resolve separately before claiming production/external operations. Hardware-backed KMS/HSM remains out of scope.

## 18. Explicit completion status

**M012 is PARTIALLY_COMPLETE.**

- **Complete locally:** Copilot Core, provider-independent abstraction with deterministic mock + real OpenAI-compatible adapter (loopback-tested), registry/prompt/version metadata, deterministic routing with cloud minimization, natural-language Payment Intent draft workflow grounded in exact arithmetic + existing authoritative validator, Financial Context Engine using typed existing services, grounded explanation services, explicit 8-tool allowlist and security boundary, append-only auditable operational history with retention/redaction, API + CLI, 32 new tests, full regression `1131 passed, 2 skipped`, evaluation and benchmark evidence, documentation.
- **BLOCKED:** at least one operational **real** model provider (no compatible credentials/dependencies/local runtime available; no paid subscription authorized). `real_inference_status=BLOCKED_NO_REAL_PROVIDER_CONFIGURED`. Real-model inference quality/security/latency remains unverified.
- **Acceptance criteria:** criteria 1–2, 4–13 are satisfied and tested; criterion 3 is explicitly **BLOCKED** (real provider integration blocked; milestone kept `PARTIALLY_COMPLETE`, not COMPLETE). No claim that AI is financially accurate or secure merely because synthetic deterministic tests pass.

Evidence/docs: `docs/milestones/M012_REPORT.md`, `docs/examples/copilot-m012.example.json`, `evidence/copilot-provider-status-m012.json`, `evidence/copilot-evaluation-m012.json`, `evidence/copilot-benchmark-m012.json`; README/ARCHITECTURE/SECURITY/TECHNICAL_RESEARCH updated; historical M001–M011 evidence untouched.
