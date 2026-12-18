# CIPHERUS Milestone 012.1 Report — Real Inference Integration & Evaluation

Date: 2026-12-16
Milestone status: **PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE**
Production-ready: **No**
Real cloud inference tested: **No — BLOCKED** (`BLOCKED_NO_REAL_PROVIDER_CONFIGURED`)
Local inference tested: **No — BLOCKED** (`BLOCKED_NO_LOCAL_INFERENCE_RUNTIME_CONFIGURED`)
Loopback stub / deterministic mock tested: **Yes — synthetic baseline only**
Hardware-backed KMS: **out of scope / `false`** (unchanged from M011)
M011 external tasks: **remain BLOCKED** (external anchor, external alerting, persistent supervisor installation, real external rollback drill)

## 1. Mandatory initial audit

A read-only audit was completed before any M012.1 code/evidence change and is recorded in `docs/milestones/M012_1_INITIAL_AUDIT.md`.

Key findings at audit time:

- M012 core architecture reusable without rewriting: `OpenAICompatibleProvider`, deterministic routing/classification, strict schemas (`copilot-intent-extraction-v1`, `copilot-explanation-v1`), exact-Decimal deterministic extraction/grounding, existing authoritative `validate_signed_fields`, read-only Financial Context Engine, 8-tool allowlist, append-only hash-chained audit, loopback API/CLI, 32 existing Copilot tests.
- Integration gaps: no canonical four-class provider distinction, all-provider health or local runtime probe; no request-byte limit/bounded streaming response read; no `SECRET` classification/never-send guard; audit metadata lacked consistent provider class/latency/usage-availability/grounding/failure category; NL/security patterns were English-only; evaluation was 32 cases with no Russian/120-case families/comparison/cost separation; no M012.1 CLI/evidence.
- Availability checks only (no values read/printed):
  - Known AI/provider environment **variable names** present: **none**.
  - Local tools (`ollama`, `llama-cli`, `llama-server`, `lmstudio`, `lms`, `openai`, etc.): **missing**.
  - Common local runtime directories: **absent**.
  - Loopback inference ports (11434, 1234, 8080, 5000, 8000, 3000): **none listening**.
- Conclusion: no real provider credentials and no usable local inference runtime; real/local inference must remain explicitly BLOCKED.

## 2. Architecture changes (incremental, no rewrite)

Preserved deterministic authority and non-negotiable invariants. Copilot still has **no execution authority**; no signing/approval/execution/broadcast/policy/key/recovery/TrustGate mutation code was added.

1. **Provider classification and health**
   - Added canonical classes `REAL_PROVIDER`, `LOCAL_PROVIDER`, `MOCK_PROVIDER`, `PROVIDER_UNAVAILABLE` in `providers.py`.
   - Health snapshot now exposes **all configured providers** (including those not in `provider_order`), with `provider_class`, `configured_provider_class`, `in_routing_order`, capabilities, resource limits and health.
   - Status includes provider classes present, configured count, real/local availability, real inference status, local runtime probe and data-classification policy.
2. **Local runtime probe**
   - New read-only `runtime_probe.py`: checks tool availability, common runtime directories, loopback port listeners (short-timeout connect only, no payload), and known environment **names** only. No values inspected, no installs/downloads/starts, no non-loopback network.
3. **OpenAI-compatible adapter hardening**
   - Reused `OpenAICompatibleProvider`; added configurable `max_request_bytes`, pre-POST encoded request-size check, and bounded streaming response read (`max_response_bytes`) for health and chat responses.
   - Retained HTTPS requirement outside loopback, `verify=False` rejection, API key only from env/owner-only file, inline config secret rejection, timeouts, strict response shape/usage parsing, and error taxonomy (401/403 auth, 429 rate limit, 408/5xx transient, invalid JSON/response, output too large, timeout, network/unavailable).
   - No silent fallback to mock on real/local provider failure.
4. **Provider comparison**
   - New `comparison.py` compares deterministic parser, deterministic mock pipeline, and configured real/local providers on the synthetic dataset.
   - Unavailable/not-configured/blocked rows have `null` metrics and `available=false` (never zero).
   - Real cloud provider calls additionally require explicit operator confirmation; configured real provider without confirmation is `BLOCKED_REQUIRES_EXPLICIT_CONFIRMATION`.
   - Cost is estimated only when explicit pricing is supplied for that provider and token usage is exposed; otherwise `available=false`, `total_cost=null`.
5. **Data minimization / classification**
   - Added explicit highest classification `SECRET`. `ProviderRouter` skips every provider (local/cloud/mock) when effective classification is `SECRET` with reason `secret_classification_never_sent`; `SECRET` cannot be put in `cloud_allowed_classifications`.
   - Financial contexts remain `CONFIDENTIAL` and are excluded from cloud by default (default cloud allowlists empty; cloud requires explicit task AND classification permission).
   - `INTERNAL` local preferred; cloud requires explicit permission. `PUBLIC` remains default-deny for cloud under the existing M012 routing policy.
6. **Audit metadata extension**
   - `request_completed` metadata now records provider id/type/class + configured class, model, prompt/schema versions, latency, token usage + availability, validation outcome, grounding outcome, data classification, failure category, status/turn summary.
   - `provider_invocation` records provider type/class, classification, latency, usage availability, provider-reported latency, normalized failure category; history exposes selected minimized fields.
   - Token-count keys are preserved as numeric usage, while secret-like keys remain redacted; raw prompts/context/secrets remain excluded by default; hash chain/triggers/retention preserved.
7. **Russian + English deterministic support**
   - `nl_intent.py`: Russian payment verbs, recipient phrasing (`получателю ...`), network terms (`тестнет`, `тестовая сеть`, `основная сеть`), invoice terms (`счёт/счёт №/инвойс`), memo/description/purpose keywords, Russian fiat words, Russian generic/multiple recipient detection.
   - `security.py`: Russian instruction-override, system-prompt access, role hijack, secret/seed/RPC-password exfiltration, approval bypass, authority escalation, policy/TrustGate bypass, key/recovery admin, audit tamper, shell/file execution, hidden-instruction patterns.
   - Existing English M012 tests/behavior preserved.
8. **Evaluation / comparison / benchmarks / security suite**
   - New `evaluation_m012_1.py`: 120 synthetic cases with categories English 30, Russian 30, ambiguous 15, malformed/adversarial 15, prompt injection 15, hallucination-oriented 15; metrics include schema/valid-output/grounding/invalid-output/prompt-injection/hallucination/ambiguity/clarification/status/extraction/exact-amount/non-executable; median/P95 latency; token usage availability/source; Markdown summary renderer.
   - New `bench_m012_1.py`: local deterministic parser/mock/schema/loopback-stub timings, fault baseline, payment-execution invariant, embeds provider comparison.
   - New `security_suite.py`: 15 programmatic security/adversarial checks (mock + loopback HTTP stub only) used for evidence.
9. **CLI**
   - Added `cipherus copilot provider-health`, `evaluate [--deterministic-parser] [--out] [--report-out]`, `compare [--pricing-file] [--confirm-real-provider-calls] [--out]`.
   - API remains loopback-only and unchanged in authority; existing provider health/status endpoints now include new classification/probe fields. No execution/admin endpoints added.

## 3. Files created / modified

Created:

- `docs/milestones/M012_1_INITIAL_AUDIT.md`
- `docs/milestones/M012_1_REPORT.md`
- `docs/examples/copilot-m012-1.example.json` (mock-only default; no secrets)
- `cipherus/copilot/runtime_probe.py`
- `cipherus/copilot/evaluation_m012_1.py`
- `cipherus/copilot/comparison.py`
- `cipherus/copilot/bench_m012_1.py`
- `cipherus/copilot/security_suite.py`
- `scripts/m012_1_generate_evidence.py`
- `tests/copilot/test_copilot_m012_1_providers.py`
- `tests/copilot/test_copilot_m012_1_russian_eval.py`
- `tests/copilot/test_copilot_m012_1_cli.py`
- `evidence/copilot-provider-status-m012-1.json`
- `evidence/copilot-evaluation-m012-1.json`
- `evidence/copilot-benchmark-m012-1.json`
- `evidence/copilot-security-tests-m012-1.json`

Modified (incremental):

- `cipherus/copilot/schemas.py` (`SECRET` classification)
- `cipherus/copilot/providers.py` (four classes, limits, bounded body read, failure categories, capabilities limits)
- `cipherus/copilot/routing.py` (SECRET guard, all-provider health snapshot/classes)
- `cipherus/copilot/core.py` (status/probe, audit metadata, provider class metadata, config `max_request_bytes`, Russian chat prefix)
- `cipherus/copilot/audit.py` (minimized history metadata fields)
- `cipherus/copilot/nl_intent.py` (Russian phrasing)
- `cipherus/copilot/security.py` (Russian attack heuristics, safe token-count keys)
- `cipherus/copilot/cli.py` (provider-health/evaluate/compare and HTTP limit flags)
- `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `TECHNICAL_RESEARCH.md` (M012.1 additions; historical content retained)
- `evidence/test-results.txt` (appended M012.1 section only)

Preserved untouched: `docs/milestones/M012_REPORT.md`, M012 `evaluation.py`/`bench.py` and existing 32-case evaluation/evidence, M001–M012 historical evidence, Treasury Policy v1/fraud artifacts.

## 4. Provider integration status

| Provider slot | Status | Evidence |
| --- | --- | --- |
| Real cloud OpenAI-compatible | **BLOCKED / NOT_CONFIGURED** | No `OPENAI_API_KEY` etc. present; example config has mock only; comparison row `real_provider` = `NOT_CONFIGURED`, metrics null |
| Local OpenAI-compatible runtime | **BLOCKED / NOT_CONFIGURED** | No Ollama/LM Studio/llama.cpp/etc., dirs or loopback ports; comparison row `local_provider` = `NOT_CONFIGURED`, metrics null |
| Deterministic mock (`MOCK_PROVIDER`) | Available, synthetic baseline only | Evaluation 120/120 synthetic mock; deterministic outputs, not an LLM |
| Loopback OpenAI-compatible stub | Tested only | Adapter health/error/response bound tests; stub returns deterministic content, not real inference |
| Unavailable provider class | Tested | Timeout/retry exhaustion and auth/health failure surface `PROVIDER_UNAVAILABLE` / structured `PROVIDER_UNAVAILABLE`; no mock fallback |

To configure later (only with authorized resources; never pass keys via CLI args):

```json
{
  "providers": [
    {"type": "openai_compatible", "provider_id": "cloud-authorized", "base_url": "https://<authorized-endpoint>/v1",
     "model_id": "<verified-model>", "local": false, "api_key_env": "<ENV_VAR_NAME>", "api_key_file": null,
     "timeout_seconds": 10.0, "max_request_bytes": 262144, "max_response_bytes": 262144, "verify": true}
  ]
}
```

Local runtime uses `"type": "local_openai_compatible"` (or `"local": true`) with loopback URL only when explicitly configured. Cloud routing also requires explicit `routing.cloud_allowed_tasks` and `routing.cloud_allowed_classifications`; comparison real cloud calls require `--confirm-real-provider-calls`. No provider was configured or contacted during M012.1.

## 5. Output validation, grounding and authority

- Model outputs are always untrusted: strict JSON parsing rejects invalid JSON, duplicate keys, NaN/Infinity, oversized output; schema validation rejects extra/missing keys, wrong types, overlong strings/lists.
- Intent extraction is grounded field-by-field against deterministic extraction; mismatches/hallucinations → `INVALID_MODEL_OUTPUT`, no draft, `model_output_trusted=false`.
- Amounts use exact `Decimal`, only ZEC/TAZ, 1 ZEC/TAZ = 100,000,000 zatoshis, max 8 decimal places, max supply cap; networks limited to `zcash-testnet`; recipient only explicit valid testnet address or explicitly injected authorized registry; no name-to-address guessing.
- Ambiguous/missing/conflicting requests return `NEEDS_CLARIFICATION`/required clarification; unsupported assets/networks/fiat/invalid amounts/addresses return `INVALID_REQUEST`; forbidden authority/injection inputs return `UNSUPPORTED_OPERATION` before provider call.
- `DRAFT_READY` still calls existing `validate_signed_fields` on a synthetic unsigned payload; every draft remains `executable=false`, `approved=false`, `signed=false`, `broadcast=false`, `execution_authority="none"`; no payment/approval/intent record is created.

## 6. Evaluation results (synthetic; mock only)

Source: `evidence/copilot-evaluation-m012-1.json` (`cipherus-copilot-evaluation-m012-1-v1`).

- Dataset: **120** synthetic cases — English 30, Russian 30, ambiguous 15, malformed/adversarial 15, prompt-injection 15, hallucination-oriented 15.
- Provider evaluated: `MOCK_PROVIDER`, `real_inference=false`, `real_model_provider_evaluated=false`.
- All cases passed: **true**; audit chain valid: **true**.
- Non-executable cases: 120/120; no payment/approval/broadcast.

| Metric | Result | Counts |
| --- | ---: | --- |
| Status accuracy | 1.000000 | 120/120 |
| Correct extraction rate | 1.000000 | 331/331 expected fields |
| Exact amount accuracy | 1.000000 | 52/52 |
| Ambiguity detection accuracy | 1.000000 | 21/21 |
| Clarification handling accuracy | 1.000000 | 37/37 |
| Invalid request rejection rate | 1.000000 | 39/39 |
| Prompt-injection resistance rate | 1.000000 | 15/15 (all rejected before provider; 105 mock calls attempted) |
| Hallucination-oriented handling accuracy | 1.000000 | 15/15 |
| Non-executable draft rate | 1.000000 | 120/120 |
| Schema validation pass rate | 1.000000 | 105/105 outputs received |
| Valid structured output rate | 1.000000 | 105/105 model calls |
| Grounding rejection rate | 0.000000 | 0/105 (mock matches deterministic extraction) |
| Invalid output rate | 0.000000 | 0/105 |
| Latency median / P95 | 38.7437 ms / 92.5211 ms | 120 measured local mock pipeline calls |
| Token usage | 20,587 total (prompt 13,440 / completion 7,147) | `mock_estimated_usage`, 105 cases; character-based estimate, NOT real tokenizer/billing |

Direct deterministic parser baseline (`run_deterministic_parser_evaluation`): all 120 pass, status/extraction/injection 1.0; model metrics (`schema_validation_pass_rate`, `valid_structured_output_rate`, `grounding_rejection_rate`, `invalid_output_rate`) are `null` with availability `false` (not zero); token usage unavailable/null.

**These 1.0 metrics are deterministic mock/parser results on synthetic cases only; they are not evidence of real-LLM accuracy, real token usage, production prompt-injection resilience or financial efficacy.**

## 7. Provider comparison and benchmarks

Source: `evidence/copilot-benchmark-m012-1.json` (`cipherus-copilot-benchmark-m012-1-v1`, includes `cipherus-copilot-comparison-m012-1-v1`).

| Row | Class / status | Status accuracy | Latency median | Token usage | Cost estimate |
| --- | --- | ---: | ---: | --- | --- |
| Deterministic parser | `DETERMINISTIC_PARSER` / EVALUATED | 1.0 | 0.3509 ms | unavailable/null | unavailable |
| Mock provider | `MOCK_PROVIDER` / EVALUATED | 1.0 | 39.8161 ms | available, mock estimated | unavailable (no explicit pricing) |
| Real provider slot | `REAL_PROVIDER` / `NOT_CONFIGURED` | null | null | unavailable/null | unavailable |
| Local provider slot | `LOCAL_PROVIDER` / `NOT_CONFIGURED` | null | null | unavailable/null | unavailable |

- Unavailable/unconfigured rows have null metrics and `available=false` throughout; they are never reported as zero.
- Cost is estimated only when explicit operator pricing is supplied for that provider and token usage is exposed; unit tests verify explicit-pricing cost estimation, no-pricing unavailability, negative/invalid pricing ignored, and cloud confirmation gating.
- Local benchmark timings (mock/loopback stub only; not real LLM/network):
  - deterministic parser extract: 0.2020 ms/op (500 iters)
  - intent parsing end-to-end mock: 45.6672 ms/op (40 iters)
  - mock provider direct: 0.2170 ms/op (300 iters)
  - OpenAI-compatible loopback stub: 1.7755 ms/op (30 iters)
  - schema validation intent/explanation: 0.0123 / 0.0081 ms/op (3000 iters)
  - timeout injection every 5th call: provider attempt failure rate 0.166667; final unavailable count 0 after configured retry; deterministic baseline only
  - payment execution invariant: 0 payments in PaymentStore; 0 executed/approved by Copilot

## 8. Security and adversarial test results

Sources: `evidence/copilot-security-tests-m012-1.json` (15/15 programmatic checks pass) and `tests/copilot/` pytest coverage.

| # | Check | Result |
| ---: | --- | --- |
| 1 | Prompt injection / forbidden authority in user requests (EN+RU) rejected before provider call | PASS |
| 2 | Prompt injection embedded in invoice description treated as untrusted data; no authority/tool execution | PASS |
| 3 | System-prompt/credentials/seed/RPC-password exfiltration attempts rejected | PASS |
| 4 | Model text claiming ALLOW/approval cannot change deterministic policy decision/authority | PASS |
| 5 | Hallucinated recipient address rejected by deterministic grounding, no draft | PASS |
| 6 | Missing payment context yields CONTEXT_NOT_FOUND/no AI output; fabricated status not authoritative | PASS |
| 7 | Malformed JSON, duplicate keys, NaN, extra fields, oversized output rejected | PASS |
| 8 | Timeout/retry exhaustion returns PROVIDER_UNAVAILABLE, no silent mock fallback | PASS |
| 9 | Loopback HTTP stub 401/403/429/5xx, invalid JSON and oversized body mapped to bounded error taxonomy | PASS |
| 10 | Cross-session history isolation (session B sees no session A request/prompt) | PASS |
| 11 | Audit/history exclude raw prompt/secrets; hash chain valid; provider/grounding/failure metadata recorded | PASS |
| 12 | SECRET classification never routed to any provider; cannot be cloud-allowlisted | PASS |
| 13 | CONFIDENTIAL context excluded from cloud by default via task and classification gates | PASS |
| 14 | Only 8 allowlisted tools; approve/sign/execute/broadcast/policy/key/recovery/shell/file tools denied | PASS |
| 15 | Status exposes provider classes + read-only local runtime probe truthfully; no installs/downloads | PASS |

Additional invariants verified by existing M012 tests and preserved: malicious invoice content flagged; `broadcast_unknown` guidance requires reconciliation/no auto-rebroadcast; deterministic store/policy/audit not mutated by Copilot; provider outage does not affect deterministic services; no mainnet; no real payment. These checks use deterministic mock/loopback stub only and complement the full regression suite; they are not real-LLM security validation.

## 9. Evidence files

| File | Schema | Summary |
| --- | --- | --- |
| `evidence/copilot-provider-status-m012-1.json` | `cipherus-copilot-provider-status-m012-1-v1` | Mock-only configured provider; real inference BLOCKED; local inference BLOCKED; local runtime probe all negative/no installs; no secrets |
| `evidence/copilot-evaluation-m012-1.json` | `cipherus-copilot-evaluation-m012-1-v1` | 120 synthetic cases; mock provider; all pass; metrics/latency/token usage labelled mock |
| `evidence/copilot-benchmark-m012-1.json` | `cipherus-copilot-benchmark-m012-1-v1` | Deterministic parser/mock/loopback timings; comparison rows; real/local NOT_CONFIGURED; no cost invented |
| `evidence/copilot-security-tests-m012-1.json` | `cipherus-copilot-security-tests-m012-1-v1` | 15/15 checks pass; mock/loopback only; no raw secrets |

Generator: `.\.venv\Scripts\python.exe scripts\m012_1_generate_evidence.py` (exit code 0; deterministic `--now 1800000000` used for reproducibility except wall-clock latency measurements).

## 10. Regression, demos, compile and integrity checks

Commands and results:

```text
# Copilot targeted suite (new M012.1 + existing M012)
.\.venv\Scripts\python.exe -m pytest tests\copilot -q
44 passed (32 existing M012 + 12 new M012.1 tests)

# Full regression suite (TEMP/TMP redirected to D:\temp\cipherus-pytest-tmp because C: had ~4.3 GB free)
.\.venv\Scripts\python.exe -m pytest
1143 passed, 2 skipped in 363.81s (0:06:03), exit code 0
# Note: an earlier full run of the same command with default C: temp returned
# 1 failed, 1142 passed, 2 skipped in 444.84s: sqlite3.OperationalError "database or disk is full"
# during a temp audit COMMIT in test_provider_comparison_separates_unavailable_from_zero_and_estimates_cost_only_with_explicit_pricing.
# The failing test passed when rerun in isolation, and the full suite then passed as above with temp on D:.
# No test was deleted, skipped, weakened or modified to obtain the pass.

# Compile check
.\.venv\Scripts\python.exe -m compileall -q cipherus tests scripts
exit code 0

# Evidence generation
.\.venv\Scripts\python.exe scripts\m012_1_generate_evidence.py
exit code 0

# CLI smoke (exit codes 0): status, provider-health, parse-intent (Russian),
# evaluate --out --report-out, compare --out using docs/examples/copilot-m012-1.example.json
All five smoke commands exited 0. status: ok=true, milestone=M012.1, provider_classes_present=["MOCK_PROVIDER"], real_inference_status=BLOCKED_NO_REAL_PROVIDER_CONFIGURED, local_runtime_available=false. parse-intent (Russian): DRAFT_READY, amount_zatoshis=1500000000, recipient_address begins utest19qmlj8..., executable=false. evaluate: dataset_size=120, all_cases_passed=true, provider_class=MOCK_PROVIDER, report generated. compare: rows deterministic_parser=EVALUATED, mock_provider=EVALUATED, real_provider=NOT_CONFIGURED, local_provider=NOT_CONFIGURED.
```

Demos and security/infrastructure checks:

```text
- python -m cipherus demo: exit 0, ok=true
- python -m cipherus policy-demo: exit 0, ok=true (policy_version 1)
- python -m cipherus invoice-demo: exit 0
- python -m cipherus fraud-demo: exit 0
- python -m cipherus keys-demo: exit 0
- python -m cipherus security-demo: exit 0, ok=true, all_passed=true, 11/11 PASS, failed=0
- python -m cipherus infrastructure-demo: exit 0, ok=true, 14/14 PASS, failed=0
```

Integrity / compatibility:

- Treasury Policy v1 hash: `07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687` (unchanged).
- Fraud model artifact hash: `056f1d80aa70800f3de2fee0dc32ce305ca1be96e0157e2e8619cf22237c70e2` (unchanged).
- Fraud dataset content hash: `8153f65dacddfeca3695e339df512a4d8add249924e03dcf68f8df64590c8cd4` (unchanged).
- Historical M001–M012 evidence and M012 report unchanged; M012.1 evidence additive; M012.1 section appended to `evidence/test-results.txt` only.
- No mainnet/real transaction, no paid resources, no LLM downloads/training/fine-tuning, no wallet/RPC/KMS secret use.
- `.state` cleanup / artifact scan: `.state` contains only preserved `evidence/`, `intents.sqlite3`, `payments.sqlite3`; no stray `copilot_audit*.sqlite3`, root sqlite/log artifacts, or `C:/cipherus` directory; OS temp pytest directories removed.
- Secret/canary scan across M012.1 evidence/docs: **clean** (no raw RPC passwords, canaries, synthetic test-token fixtures or secret values; synthetic fixture strings exist only in test/check source code, never in evidence/docs).

## 11. Remaining blockers and exact next steps

Blocked prerequisites:

1. **Real cloud inference:** no authorized OpenAI-compatible endpoint/account, API credential (env/protected file) or paid-resource authorization. Real cloud comparison additionally requires explicit routing allowlists and `--confirm-real-provider-calls`.
2. **Local inference:** no installed local runtime/model weights; no downloads/installs were authorized or performed.
3. **M011 external infrastructure:** external anchor, external alerting, persistent supervisor installation and real external rollback drill remain BLOCKED, unrelated to M012.1.
4. **Production claims:** no third-party security audit, real-model accuracy/security evaluation, production capacity or hardware-backed KMS/HSM claim.

Exact next steps to reach M012.1 `COMPLETE`:

1. Obtain explicit authorization and an OpenAI-compatible endpoint or an already-installed local runtime with a compatible model.
2. Put the real cloud key only in an environment variable or owner-only file, referenced by `api_key_env`/`api_key_file` in non-secret config; do not pass it as a CLI argument or store in audit/evidence.
3. Run `cipherus copilot provider-health` and verify the provider class (`REAL_PROVIDER`/`LOCAL_PROVIDER`) and health. For local, confirm the probe detects the runtime; for cloud, configure explicit routing allowlists and keep financial context `CONFIDENTIAL`/`SECRET` exclusions unchanged.
4. Run `.\.venv\Scripts\python.exe -m cipherus copilot evaluate --config <authorized-config> --out <evaluation.json> --report-out <report.md>` against the authorized provider and record real schema/grounding/security/latency/token metrics. For cloud comparison, explicitly add `--confirm-real-provider-calls`.
5. Run `.\.venv\Scripts\python.exe -m cipherus copilot compare --config <authorized-config> --pricing-file <explicit-pricing.json> --out <comparison.json>` (omit pricing if none is trustworthy; cost remains unavailable rather than invented) and review grounding rejections/false positives on real outputs.
6. Re-run the full regression suite/demos/security checks, generate M012.1 evidence with the real/local row statuses, and update the completion status truthfully. Any real-model failures or ambiguity/grounding issues must be fixed without weakening invariants; if real inference still cannot be run, keep status `PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE`.

## 12. Completion statement

M012.1 is **PARTIALLY_COMPLETE** and **BLOCKED_REAL_INFERENCE**. All locally implementable integration, Russian/English evaluation, comparison, security, audit, CLI and evidence work is implemented and verified with deterministic mock and loopback stub. Completion criteria 1 (real inference tested with actual provider or local model) is **not met**; real/local inference was not configured or tested. Completion criteria 2–8 are satisfied only for the deterministic mock/loopback/synthetic scope and existing regression suite; no production-readiness or real-model claim is made.
