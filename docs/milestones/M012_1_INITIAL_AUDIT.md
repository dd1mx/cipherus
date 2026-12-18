# CIPHERUS Milestone 012.1 — Initial Audit (Real Inference Integration & Evaluation)

Date: 2026-12-16
Scope: read-only audit performed before any M012.1 code or evidence was modified.
Baseline: M012 Copilot Foundation (`PARTIALLY_COMPLETE`, real inference BLOCKED).

## 1. Audit method and safety constraints

- Read `docs/milestones/M012_REPORT.md`, the complete `cipherus/copilot/` package, Copilot tests/helpers, M012 example configuration and evidence.
- Inspected provider, routing, schema, grounding, security, audit, context, tool, API, CLI, evaluation and benchmark modules.
- Checked local inference runtime availability by name/path/loopback-port presence only.
- Checked environment variable **names** only for known AI/provider integrations. No values were read, printed, logged, stored or compared.
- Performed no installs, downloads, cloud API calls, wallet/RPC calls, transactions or state mutations. Temporary audit/context stores are created only inside tests/evidence jobs under OS temp directories.

## 2. Existing M012 capabilities (reusable, unchanged authority)

| Area | Existing implementation | M012.1 reuse / gap |
| --- | --- | --- |
| Provider interface | `providers.ModelProvider`, `GenerateRequest`, `ProviderResult`, `ProviderCapabilities`, `ProviderHealth`, `DeterministicMockProvider`, `OpenAICompatibleProvider` (`/chat/completions`, `/models`) | Reuse. Gap: no explicit `REAL_PROVIDER`/`LOCAL_PROVIDER`/`MOCK_PROVIDER`/`PROVIDER_UNAVAILABLE` classification; no request-byte limit; no local-runtime probe; failure categories only implicit in error codes. |
| OpenAI-compatible adapter | HTTPS required outside loopback; loopback HTTP allowed only with `local=True`; `verify=False` rejected; API key from env or file only; inline secret config rejected; timeout, response size bounds, strict response shape, error taxonomy (`timeout`, `auth`, `rate_limited`, `5xx`, invalid JSON/response, oversized) | Reuse and extend. Gap: response body was not streamed/read under a bounded reader; health endpoint/body limits need tightening; request size must be bounded before POST. |
| Registry / prompts | Versioned registry (`copilot-prompt-v1`), schema versions (`copilot-intent-extraction-v1`, `copilot-explanation-v1`, `copilot-audit-event-v1`), config hashes; no keys/endpoints | Reuse unchanged. |
| Routing | Deterministic `ProviderRouter` by task, effective classification (`max_classification`), provider order, availability, cloud task/classification allowlists (default empty); structured `PROVIDER_UNAVAILABLE` | Reuse. Gap: classifications were `PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED` only; need explicit `SECRET` that is never routed to any provider; health snapshot only showed providers in `provider_order`, not all configured providers. |
| Schemas / strict parsing | Exact JSON keys, duplicate-key rejection, NaN/Infinity rejection, bounded strings/lists, strict JSON parser with max chars | Reuse; model output remains untrusted input. |
| Grounding | Deterministic `nl_intent.extract_intent_fields` with exact `Decimal`, only ZEC/TAZ and `zcash-testnet`, explicit/registry recipients only; model extraction compared field-by-field to deterministic extraction; mismatch → `INVALID_MODEL_OUTPUT`; draft passed through existing `validate_signed_fields`; drafts always non-executable/unapproved | Reuse. Gap: deterministic parser/security heuristics were English-only; M012.1 needs Russian requests/attacks in evaluation. |
| Financial Context Engine | Typed read-only methods for invoice/fraud/policy/payment/approval/history/audit summary; minimized data; CONFIDENTIAL financial context, INTERNAL audit context; provenance/integrity/classification | Reuse. Add `SECRET` classification support; no financial context source returns SECRET. |
| Tool boundary | Exact 8-tool allowlist; typed args; forbidden tools denied/audited; no model tool-calling; timeouts; session auth | Reuse unchanged. |
| Audit | Append-only hash-chained SQLite `copilot_audit_events`; session/request IDs, task/provider/model/prompt/schema, validation outcome, classification, context IDs, tool calls, timestamp; default no raw prompt/context; redaction; retention prefix purge preserving chain | Reuse and extend metadata with provider type/class, latency, token usage/availability, grounding outcome, data classification, failure category. Keep schema/hash-chain and raw-data minimization. |
| API / CLI | Loopback-only JSON HTTP API (`sessions`, `requests`, `parse-intent`, `explain/*`, `treasury-summary`, history, provider health/metadata/status/tools); forbidden execution/admin paths HTTP 403; `cipherus copilot ...` CLI | Reuse. Add CLI provider-health, evaluate, compare and report generation. No execution/admin endpoints. |
| Evaluation / benchmark | M012 `evaluation.py`: 32 English-ish synthetic cases, mock provider only, 7 metrics; `bench.py`: mock/loopback timings and deterministic fault baselines | Preserve untouched. Add separate M012.1 120-case bilingual evaluation, comparison runner and benchmarks/security evidence. |

Existing Copilot tests: 32 tests in `tests/copilot/` (intent, context/explanations, security, providers/audit, API/CLI, eval/bench). M012 full suite: `1131 passed, 2 skipped`.

## 3. Integration gaps identified before M012.1

1. Real/local provider distinction is only implicit (`provider_type`, `local`, `real_inference`, `available`); no canonical four-class label, and health output does not show all configured providers or local runtime availability.
2. No explicit `SECRET` data classification and no unconditional router guard preventing SECRET data from reaching local or cloud providers.
3. Provider adapter lacks a configurable request-size limit and bounded streaming read of HTTP response bodies.
4. Audit events contain provider/call/validation metadata, but not consistently provider class, latency, token-usage availability, grounding outcome, data classification and normalized failure category at the request-completion level.
5. Natural-language extraction and prompt-injection/secret-exfiltration detection support English patterns only. Russian financial requests and Russian adversarial instructions cannot be evaluated reliably.
6. M012 evaluation dataset is 32 cases, mostly English, with no explicit Russian set, no 15-case ambiguity/malformed/injection/hallucination families, no provider comparison and no cost/token-availability separation.
7. No checked-in read-only local-runtime availability probe; no M012.1 provider-health command or evaluation/comparison CLI commands.

## 4. Non-negotiable constraints verified in existing architecture

- Copilot has no execution authority: no calls into approval/sign/execute/broadcast/policy mutation/key rotation/recovery/TrustGate modification paths.
- Financial context is `CONFIDENTIAL` and excluded from cloud providers by default (cloud allowlists empty by default; cloud requires explicit task AND classification permission).
- No model tool-calling; only allowlisted read/draft tools are executed by application code.
- Model output is untrusted: strict schema, duplicate/non-finite/oversize rejection, deterministic grounding, existing authoritative `validate_signed_fields` for ready drafts.
- `broadcast_unknown` explanations preserve reconciliation guidance and never recommend automatic rebroadcast (existing context/explanation tests).
- M011 external tasks remain BLOCKED; hardware-backed KMS is out of scope/`false`; no mainnet or real payment execution.

## 5. Environment availability audit (M012.1 start)

Availability checks only; no values or credential material inspected:

- AI/provider environment variable names matching OpenAI/Anthropic/Claude/Gemini/Google/Azure/Ollama/Llama/LM Studio/Mistral/Cohere/Groq/Together/OpenRouter/HuggingFace/LLM/Copilot patterns: **none present**.
- Local inference tools on `PATH`: `ollama`, `llama-cli`, `llama-server`, `lmstudio`, `lms`, `openai` — **all missing**.
- Common local runtime directories (`%LOCALAPPDATA%\Programs\Ollama`, `%LOCALAPPDATA%\LM-Studio`, `%USERPROFILE%\.ollama`, `%USERPROFILE%\.lmstudio`): **none present**.
- Loopback inference ports (11434, 1234, 8080, 5000, 8000, 3000) listening: **none**.

Conclusion: no real provider credentials and no usable local inference runtime exist in this environment. Real inference and local inference must remain explicitly **BLOCKED** unless an operator later supplies an authorized provider or local runtime through non-secret configuration. M012.1 implementations and tests will use the existing deterministic mock and loopback OpenAI-compatible HTTP stub only, and evidence will label them as such.

## 6. M012.1 implementation plan derived from audit

1. Add `SECRET` classification; unconditional router exclusion from every provider; `provider_class` distinction and all-provider health snapshot; read-only local runtime probe.
2. Extend `OpenAICompatibleProvider` with bounded request bytes, bounded streaming response reads, explicit TLS/security guards, and normalized failure categories; keep no silent mock fallback.
3. Extend audit metadata and provider/request responses without storing raw prompts/secrets; preserve hash-chain and retention.
4. Add Russian support to deterministic NL intent extraction and injection/secret-exfiltration heuristics; preserve all English M012 behavior.
5. Add separate M012.1 120-case synthetic bilingual dataset, evaluation metrics, provider comparison runner, security test suite, CLI commands and evidence generator.
6. Add M012.1 tests, evidence files and report; run targeted + full regression, demos, compile checks, invariant/hash checks and secret scans.
7. Completion status: if no real/local runtime is configured, report `PARTIALLY_COMPLETE` / `BLOCKED_REAL_INFERENCE`; never label mock/stub tests as real inference.
