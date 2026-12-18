"""M012.1 local benchmark additions (deterministic mock + loopback HTTP stub only).

M012's `bench.py` is preserved unchanged. These measurements are synthetic local
baselines, not real LLM/network latency, token billing or production capacity.
"""

from __future__ import annotations

import platform
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from ..payments import PaymentStore
from .audit import CopilotAuditStore
from .bench import _loopback_openai_server, _measure
from .comparison import run_provider_comparison
from .context import FinancialContextEngine
from .core import CopilotCore, CopilotLimits
from .nl_intent import deterministic_extraction, extract_intent_fields
from .providers import (
    DeterministicMockProvider, GenerateRequest, OpenAICompatibleProvider, ProviderTimeoutError,
)
from .routing import RoutingPolicy
from .schemas import EXPLANATION_SCHEMA, INTENT_EXTRACTION_SCHEMA, validate_explanation_output, validate_intent_extraction

SCHEMA = "cipherus-copilot-benchmark-m012-1-v1"
ADDRESS = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
CLEAR_TEXT = f"Pay 15 TAZ to {ADDRESS} on zcash-testnet for invoice INV-BENCH-M0121."
EXPLANATION_SAMPLE = {
    "interpretation": "Grounded deterministic explanation.", "recommendations": ["Review deterministic result."],
    "uncertainties": ["AI interpretation is advisory."],
}


class _CountingMock(DeterministicMockProvider):
    def __init__(self, **kwargs: Any):
        super().__init__(**kwargs)
        self.calls = 0
        self.injected_failures = 0
        self.fail_every = 0

    def generate_structured(self, request: GenerateRequest):
        self.calls += 1
        if self.fail_every and self.calls % self.fail_every == 0:
            self.injected_failures += 1
            raise ProviderTimeoutError("deterministic injected timeout")
        return super().generate_structured(request)


def run_m012_1_benchmarks(*, now: int = 1800000000) -> dict[str, Any]:
    limits = CopilotLimits(max_retries=1, backoff_seconds=0.0, timeout_seconds=5.0)
    with tempfile.TemporaryDirectory(prefix="cipherus-m0121-bench-") as temp:
        root = Path(temp)
        audit = CopilotAuditStore(root / "copilot-audit.sqlite3", retention_days=90, clock=lambda: now)
        context = FinancialContextEngine(audit_store=audit, clock=lambda: now)
        mock = DeterministicMockProvider(provider_id="mock-bench-m0121", clock=lambda: now)
        core = CopilotCore(
            providers=[mock], routing=RoutingPolicy([mock.provider_id]), context=context,
            audit_store=audit, limits=limits, clock=lambda: now, sleep=lambda _s: None,
        )
        session_id = core.create_session(now=now)["session_id"]
        counter = {"value": 0}

        def parse_once() -> Any:
            counter["value"] += 1
            return core.parse_intent(session_id, CLEAR_TEXT, now=now + 10 + counter["value"])

        parse_once()
        parse_bench = _measure(parse_once, iterations=40, repeats=1)
        parser_extract_bench = _measure(lambda: extract_intent_fields(CLEAR_TEXT), iterations=500, repeats=3)
        prompt = core.registry.prompt("INTENT_PARSING")
        structured_request = GenerateRequest(
            task_category="INTENT_PARSING", system_prompt=prompt.system_prompt, user_input=CLEAR_TEXT,
            schema_name=INTENT_EXTRACTION_SCHEMA, max_output_chars=16000, timeout_seconds=5.0,
        )
        provider_bench = _measure(lambda: mock.generate_structured(structured_request), iterations=300, repeats=3)
        extraction_sample = deterministic_extraction(CLEAR_TEXT)
        intent_schema_bench = _measure(lambda: validate_intent_extraction(extraction_sample), iterations=3000, repeats=3)
        explanation_schema_bench = _measure(lambda: validate_explanation_output(EXPLANATION_SAMPLE), iterations=3000, repeats=3)

        # Loopback OpenAI-compatible adapter timing (loopback stub only; not real inference/network).
        server, thread, handler = _loopback_openai_server()
        port = server.server_address[1]
        try:
            http_provider = OpenAICompatibleProvider(
                provider_id="loopback-openai-stub-m0121", base_url=f"http://127.0.0.1:{port}/v1",
                model_id="loopback-stub-model", model_version="stub", local=True, api_key_env=None,
                timeout_seconds=2.0, clock=lambda: now, json_mode=False,
            )
            http_request = GenerateRequest(
                task_category="POLICY_EXPLANATION", system_prompt="Return strict JSON explanation schema.",
                user_input="Explain deterministic policy decision.", schema_name=EXPLANATION_SCHEMA,
                max_output_chars=16000, timeout_seconds=2.0,
            )
            http_bench = _measure(lambda: http_provider.generate_explanation(http_request), iterations=30, repeats=1)
            http_health = http_provider.health().to_dict()
            http_requests = handler.requests_served
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        # Deterministic timeout-injection baseline with configured retry.
        flaky = _CountingMock(provider_id="mock-flaky-m0121", clock=lambda: now)
        flaky.fail_every = 5
        audit_flaky = CopilotAuditStore(root / "audit-flaky.sqlite3", clock=lambda: now)
        flaky_context = FinancialContextEngine(audit_store=audit_flaky, clock=lambda: now)
        flaky_core = CopilotCore(
            providers=[flaky], routing=RoutingPolicy([flaky.provider_id]), context=flaky_context,
            audit_store=audit_flaky, limits=limits, clock=lambda: now, sleep=lambda _s: None,
        )
        flaky_session = flaky_core.create_session(now=now)["session_id"]
        flaky_results = [flaky_core.parse_intent(flaky_session, CLEAR_TEXT, now=now + 5000 + i) for i in range(20)]
        timeout_final_failures = sum(1 for item in flaky_results if item.get("status") == "PROVIDER_UNAVAILABLE")

        payment_store = PaymentStore(root / "payments.sqlite3")
        parse_usage = mock.generate_structured(structured_request).usage
        comparison = run_provider_comparison(now=now)
        return {
            "schema": SCHEMA,
            "benchmark": "copilot-real-inference-evaluation-m012-1",
            "ok": True,
            "milestone": "M012.1",
            "generated_at": now,
            "environment": {
                "python": sys.version.split()[0], "implementation": platform.python_implementation(),
                "platform": platform.platform(), "machine": platform.machine(), "sqlite": sqlite3.sqlite_version,
            },
            "provider_evaluation": {
                "provider_type": "deterministic_mock_and_loopback_stub_only",
                "real_inference": False,
                "real_provider_configured": False,
                "local_provider_configured": False,
                "note": "Benchmarks use deterministic local mock and loopback HTTP stub; no real or local LLM/runtime is configured or measured.",
            },
            "results": {
                "deterministic_parser_extract": parser_extract_bench,
                "intent_parsing_end_to_end_mock": parse_bench,
                "provider_response_mock_direct": provider_bench,
                "provider_response_openai_compatible_loopback_stub": {
                    **http_bench, "loopback_requests_served": http_requests, "provider_health": http_health,
                    "note": "Loopback HTTP stub only; not real provider/network latency.",
                },
                "schema_validation_intent_extraction": intent_schema_bench,
                "schema_validation_explanation": explanation_schema_bench,
                "token_usage": {
                    "parse_intent_mock_approximate_total_tokens": parse_usage.get("total_tokens"),
                    "source": "mock_estimated_usage",
                    "note": "Deterministic mock usage estimate from character lengths; loopback stub reports synthetic 30 total tokens per call; not real tokenizer/billing.",
                },
                "deterministic_fault_baselines": {
                    "timeout_injection_every_n_provider_calls": 5,
                    "provider_calls_attempted": flaky.calls,
                    "provider_attempt_failures_injected": flaky.injected_failures,
                    "provider_attempt_failure_rate": round(flaky.injected_failures / flaky.calls, 6) if flaky.calls else None,
                    "final_provider_failure_rate_after_configured_retry": round(timeout_final_failures / len(flaky_results), 6),
                    "final_provider_unavailable_count": timeout_final_failures,
                    "note": "Deterministic synthetic fault-injection baseline, not a production failure rate.",
                },
                "payment_execution_invariant": {
                    "payments_store_record_count": len(payment_store.list_all()),
                    "copilot_executed_payments": 0,
                    "copilot_created_approved_payment": False,
                    "note": "Copilot workflows/drafts never execute, approve, sign or broadcast payments.",
                },
            },
            "provider_comparison": comparison,
            "notes": [
                "Synthetic deterministic benchmarks only; no real LLM speed, accuracy or production capacity claim.",
                "Unavailable real/local metrics are null and not zero; cost is not estimated without explicit pricing.",
                "No mainnet, real payment, wallet RPC calls, secrets, installs or downloads.",
            ],
            "secrets_included": False,
        }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run M012.1 local Copilot benchmarks")
    parser.add_argument("--out")
    parser.add_argument("--now", type=int, default=1800000000)
    args = parser.parse_args(argv)
    result = run_m012_1_benchmarks(now=args.now)
    text = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0 if result["ok"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
