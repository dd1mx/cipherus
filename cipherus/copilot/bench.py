"""Reproducible local Copilot performance/fault baselines (M012).

All numbers use deterministic local mock inference, a loopback OpenAI-compatible HTTP stub,
synthetic in-memory/disposable data and temporary SQLite audit/context stores. They are not
real LLM/network latency, production capacity or real-world fraud/AI efficacy.
"""

from __future__ import annotations

import json
import os
import platform
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from ..address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from ..payment_intent import IssuerKeyPair, create_payment_intent
from ..payments import PaymentStore
from ..policies import TreasuryPolicy
from ..policy import PolicyEngine
from ..policy_store import PolicyStore
from .audit import CopilotAuditStore
from .context import FinancialContextEngine
from .core import CopilotCore, CopilotLimits
from .nl_intent import deterministic_extraction
from .providers import (
    DeterministicMockProvider, GenerateRequest, OpenAICompatibleProvider, ProviderTimeoutError,
)
from .routing import RoutingPolicy
from .schemas import EXPLANATION_SCHEMA, INTENT_EXTRACTION_SCHEMA, validate_explanation_output, validate_intent_extraction

ADDRESS = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
CLEAR_TEXT = f"Pay 15 TAZ to {ADDRESS} on zcash-testnet for invoice INV-BENCH-1."
EXPLANATION_SAMPLE = {"interpretation": "Grounded deterministic explanation.", "recommendations": ["Review deterministic result."], "uncertainties": ["AI interpretation is advisory."]}


def _measure(func: Callable[[], Any], *, iterations: int, repeats: int = 1) -> dict[str, Any]:
    totals: list[float] = []
    for _ in range(repeats):
        started = time.perf_counter()
        for _index in range(iterations):
            func()
        totals.append(time.perf_counter() - started)
    median_seconds = statistics.median(totals)
    return {
        "iterations": iterations,
        "repeats": repeats,
        "median_total_seconds": round(median_seconds, 6),
        "mean_ms_per_operation": round((median_seconds / iterations) * 1000.0, 4),
        "ops_per_second": round(iterations / median_seconds, 2) if median_seconds > 0 else None,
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


def _loopback_openai_server():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        requests_served = 0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            Handler.requests_served += 1
            if self.path.rstrip("/") == "/v1/models":
                self._send(200, {"data": [{"id": "loopback-stub-model"}]})
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            Handler.requests_served += 1
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if self.path.rstrip("/") == "/v1/chat/completions":
                self._send(200, {
                    "id": "loopback-request",
                    "choices": [{"message": {"content": json.dumps(EXPLANATION_SAMPLE)}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
                })
            else:
                self._send(404, {"error": "not_found"})

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            return

    server = Quiet(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, Handler


def run_copilot_benchmarks(*, now: int = 1800000000) -> dict[str, Any]:
    limits = CopilotLimits(max_retries=1, backoff_seconds=0.01, timeout_seconds=5.0)
    with tempfile.TemporaryDirectory(prefix="cipherus-m012-bench-") as temp:
        root = Path(temp)
        policy_store = PolicyStore(root / "policy.sqlite3")
        policy_store.add_policy(TreasuryPolicy(), now=now)
        issuer = IssuerKeyPair.generate()
        intent = create_payment_intent(
            issuer, recipient_address=ADDRESS, amount=100_000_000, invoice_id="INV-BENCH-POLICY",
            purpose="Copilot benchmark policy decision", now=now, ttl_seconds=3600,
        )
        engine = PolicyEngine(policy_store, clock=lambda: now)
        engine.evaluate(intent, now=now)
        decision = policy_store.list_decisions(limit=10)[-1]
        payment_store = PaymentStore(root / "payments.sqlite3")
        audit_store = CopilotAuditStore(root / "copilot-audit.sqlite3", retention_days=90, clock=lambda: now)
        context = FinancialContextEngine(
            policy_store=policy_store, payment_store=payment_store, audit_store=audit_store,
            clock=lambda: now, max_context_chars=12000,
        )
        mock = _CountingMock(provider_id="mock-bench-local", clock=lambda: now)
        routing = RoutingPolicy([mock.provider_id])
        core = CopilotCore(
            providers=[mock], routing=routing, context=context, audit_store=audit_store,
            limits=limits, clock=lambda: now, sleep=lambda _s: None,
        )
        session_id = core.create_session(now=now)["session_id"]

        # Basic parsing and provider/schema/context timings.
        parse_iter = {"value": 0}

        def parse_once() -> Any:
            parse_iter["value"] += 1
            return core.parse_intent(session_id, CLEAR_TEXT, now=now + 10 + parse_iter["value"])

        parse_first = parse_once()
        parse_bench = _measure(parse_once, iterations=30, repeats=1)
        prompt = core.registry.prompt("INTENT_PARSING")
        structured_request = GenerateRequest(
            task_category="INTENT_PARSING", system_prompt=prompt.system_prompt, user_input=CLEAR_TEXT,
            schema_name=INTENT_EXTRACTION_SCHEMA, max_output_chars=16000, timeout_seconds=5.0,
        )
        provider_bench = _measure(lambda: mock.generate_structured(structured_request), iterations=200, repeats=3)
        extraction_sample = deterministic_extraction(CLEAR_TEXT)
        intent_schema_bench = _measure(lambda: validate_intent_extraction(extraction_sample), iterations=2000, repeats=3)
        explanation_schema_bench = _measure(lambda: validate_explanation_output(EXPLANATION_SAMPLE), iterations=2000, repeats=3)
        policy_context_bench = _measure(lambda: context.get_policy_decision(decision.decision_id, now=now), iterations=50, repeats=1)
        history_context_bench = _measure(lambda: context.get_transaction_history_summary(limit=20, now=now), iterations=100, repeats=2)
        explain_iter = {"value": 0}

        def explain_once() -> Any:
            explain_iter["value"] += 1
            return core.explain_policy(session_id, decision_id=decision.decision_id, now=now + 1000 + explain_iter["value"])

        explain_first = explain_once()
        explain_bench = _measure(explain_once, iterations=20, repeats=1)

        # Loopback OpenAI-compatible adapter timing (clearly loopback test stub only).
        server, thread, handler = _loopback_openai_server()
        port = server.server_address[1]
        try:
            http_provider = OpenAICompatibleProvider(
                provider_id="loopback-openai-stub", base_url=f"http://127.0.0.1:{port}/v1",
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

        # Deterministic provider fault injection baselines.
        flaky = _CountingMock(provider_id="mock-flaky", clock=lambda: now)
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

        invalid_provider = DeterministicMockProvider(provider_id="mock-invalid-injection", clock=lambda: now)
        audit_invalid = CopilotAuditStore(root / "audit-invalid.sqlite3", clock=lambda: now)
        invalid_context = FinancialContextEngine(audit_store=audit_invalid, clock=lambda: now)
        invalid_core = CopilotCore(
            providers=[invalid_provider], routing=RoutingPolicy([invalid_provider.provider_id]),
            context=invalid_context, audit_store=audit_invalid, limits=limits, clock=lambda: now, sleep=lambda _s: None,
        )
        invalid_session = invalid_core.create_session(now=now)["session_id"]
        invalid_results = []
        for i in range(20):
            invalid_provider.override_response = json.dumps({"amount": 15, "currency": "TAZ", "unexpected": True}) if i % 5 == 0 else None
            invalid_results.append(invalid_core.parse_intent(invalid_session, CLEAR_TEXT, now=now + 7000 + i))
        observed_invalid = sum(1 for item in invalid_results if item.get("status") == "INVALID_MODEL_OUTPUT")

        parse_usage = parse_first.get("usage", {}) if isinstance(parse_first, dict) else {}
        explain_usage = explain_first.get("usage", {}) if isinstance(explain_first, dict) else {}
        return {
            "schema": "cipherus-copilot-benchmark-m012-v1",
            "benchmark": "copilot-foundation-m012",
            "ok": True,
            "milestone": "M012",
            "generated_at": now,
            "environment": {
                "python": sys.version.split()[0], "implementation": platform.python_implementation(),
                "platform": platform.platform(), "machine": platform.machine(),
                "processor": platform.processor(), "sqlite": sqlite3.sqlite_version,
            },
            "provider_evaluation": {
                "provider_type": "deterministic_mock",
                "real_inference": False,
                "real_provider_configured": False,
                "note": "All Copilot benchmark timings use deterministic local mock or loopback HTTP stub; no real LLM/remote provider is configured or measured.",
            },
            "results": {
                "intent_parsing_end_to_end_mock": parse_bench,
                "provider_response_mock_direct": provider_bench,
                "provider_response_openai_compatible_loopback_stub": {
                    **http_bench, "loopback_requests_served": http_requests, "provider_health": http_health,
                    "note": "Loopback HTTP stub only; not real provider/network latency.",
                },
                "schema_validation_intent_extraction": intent_schema_bench,
                "schema_validation_explanation": explanation_schema_bench,
                "context_retrieval_policy_decision": policy_context_bench,
                "context_retrieval_transaction_history": history_context_bench,
                "end_to_end_policy_explanation_mock": explain_bench,
                "token_usage": {
                    "parse_intent_mock_approximate_total_tokens": parse_usage.get("total_tokens"),
                    "policy_explanation_mock_approximate_total_tokens": explain_usage.get("total_tokens"),
                    "note": "Deterministic mock usage estimates from character lengths; not a real tokenizer or billing measurement.",
                },
                "deterministic_fault_baselines": {
                    "timeout_injection_every_n_provider_calls": 5,
                    "provider_calls_attempted": flaky.calls,
                    "provider_attempt_failures_injected": flaky.injected_failures,
                    "provider_attempt_failure_rate": round(flaky.injected_failures / flaky.calls, 6) if flaky.calls else None,
                    "final_provider_failure_rate_after_configured_retry": round(timeout_final_failures / len(flaky_results), 6),
                    "final_provider_unavailable_count": timeout_final_failures,
                    "invalid_output_injection_rate": 0.2,
                    "observed_invalid_structured_output_rate": round(observed_invalid / len(invalid_results), 6),
                    "invalid_structured_output_count": observed_invalid,
                    "note": "Rates are deterministic synthetic fault-injection baselines, not production failure rates.",
                },
                "payment_execution_invariant": {
                    "payments_store_record_count": len(payment_store.list_all()),
                    "copilot_executed_payments": 0,
                    "copilot_created_approved_payment": False,
                    "note": "Copilot workflows never call PaymentOrchestrator approve/execute or Zcash broadcast; drafts remain non-executable.",
                },
            },
            "notes": [
                "Synthetic deterministic benchmarks only; no claim of real LLM speed, real-world accuracy, fraud efficacy or production capacity.",
                "Provider outage does not affect deterministic CIPHERUS financial services.",
                "No mainnet, no real payment, no wallet RPC calls, no secrets in evidence.",
            ],
            "secrets_included": False,
        }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run local Copilot benchmarks")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    result = run_copilot_benchmarks()
    text = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
