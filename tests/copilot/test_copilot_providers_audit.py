"""Milestone 012: provider abstraction, routing, registry and audit tests."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cipherus.copilot.audit import AuditError, CopilotAuditStore
from cipherus.copilot.core import build_copilot_from_config
from cipherus.copilot.nl_intent import deterministic_extraction
from cipherus.copilot.providers import (
    DeterministicMockProvider, GenerateRequest, OpenAICompatibleProvider, ProviderAuthError,
    ProviderInvalidResponseError, ProviderOutputTooLargeError, ProviderTimeoutError, ProviderUnavailableError,
)
from cipherus.copilot.registry import ModelPromptRegistry
from cipherus.copilot.routing import RoutingPolicy, RoutingUnavailableError, ProviderRouter
from cipherus.copilot.schemas import EXPLANATION_SCHEMA, INTENT_EXTRACTION_SCHEMA
from copilot_helpers import (
    ADDRESS_A, CLEAR_TEXT, FlakyMockProvider, NOW, audit_events_for, core_with_env, make_core, make_state_env,
)


class _LoopbackOpenAI:
    def __init__(self, *, token: str = "test-loopback-token", mode: str = "ok"):
        self.state = {"mode": mode, "requests": []}
        self.token = token
        server_state = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def _send(self, status, payload):
                body = json.dumps(payload).encode("utf-8") if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _auth_ok(self):
                return server_state.token is None or self.headers.get("Authorization") == f"Bearer {server_state.token}"

            def do_GET(self):  # noqa: N802
                server_state.state["requests"].append(("GET", self.path, None))
                mode = server_state.state["mode"]
                if mode == "health_401":
                    self._send(401, {"error": "unauthorized"}); return
                if mode == "health_500":
                    self._send(500, {"error": "server_error"}); return
                if not self._auth_ok():
                    self._send(401, {"error": "unauthorized"}); return
                if self.path.rstrip("/") == "/v1/models":
                    self._send(200, {"data": [{"id": "loopback-model"}]})
                else:
                    self._send(404, {"error": "not_found"})

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                payload = json.loads(raw.decode("utf-8")) if raw else {}
                server_state.state["requests"].append(("POST", self.path, {"headers": dict(self.headers), "json": payload}))
                mode = server_state.state["mode"]
                if mode == "auth_401":
                    self._send(401, {"error": "bad_credentials"}); return
                if mode == "rate_429":
                    self._send(429, {"error": "rate_limited"}); return
                if mode == "server_500":
                    self._send(500, {"error": "server_error"}); return
                if mode == "invalid_json":
                    body = b"not-json"
                    self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                if mode == "bad_shape":
                    self._send(200, {"choices": []}); return
                if mode == "timeout":
                    time.sleep(0.25)
                if not self._auth_ok():
                    self._send(401, {"error": "unauthorized"}); return
                if mode == "oversized":
                    content = '{"interpretation":"' + "x" * 300 + '","recommendations":[],"uncertainties":[]}'
                else:
                    content = None
                    user_text = ""
                    for message in payload.get("messages", []):
                        if isinstance(message, dict) and message.get("role") == "user":
                            user_text = str(message.get("content", ""))
                    is_intent_request = "OUTPUT_SCHEMA_NAME: copilot-intent-extraction-v1" in user_text
                    if is_intent_request:
                        user_text = user_text.split("USER REQUEST:\n", 1)[1].split("\n\n", 1)[0].strip()
                        content = json.dumps(deterministic_extraction(user_text))
                    else:
                        content = json.dumps({"interpretation": "Grounded explanation from deterministic facts.", "recommendations": ["Review deterministic result."], "uncertainties": ["AI interpretation is advisory."]})
                self._send(200, {
                    "id": "loopback-response-1",
                    "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17},
                })

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                return

        self.server = Quiet(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _request(task="INTENT_PARSING", text=CLEAR_TEXT, schema=INTENT_EXTRACTION_SCHEMA, max_chars=16000):
    return GenerateRequest(
        task_category=task, system_prompt="Return strict JSON.", user_input=text,
        schema_name=schema, max_output_chars=max_chars, timeout_seconds=1.0,
    )


def test_registry_metadata_versioned_and_provider_agnostic_without_secrets():
    registry = ModelPromptRegistry()
    mock = DeterministicMockProvider(provider_id="mock-local")
    reg1 = mock.register(registry, public_config={"note": "public"})
    assert reg1.provider_id == "mock-local" and reg1.model_id == "cipherus-copilot-mock" and reg1.model_version == "mock-1.0"
    assert reg1.prompt_versions["INTENT_PARSING"] == "copilot-prompt-v1"
    assert reg1.output_schema_versions["INTENT_PARSING"] == INTENT_EXTRACTION_SCHEMA
    assert len(reg1.config_hash) == 64 and reg1.local is True and reg1.deterministic is True and reg1.real_inference is False
    meta = registry.metadata("mock-local", "INTENT_PARSING")
    assert meta["prompt_version"] == "copilot-prompt-v1" and meta["output_schema_version"] == INTENT_EXTRACTION_SCHEMA
    assert meta["config_hash"] == reg1.config_hash
    snapshot = json.dumps(registry.snapshot())
    assert "api_key" not in snapshot.lower() and "password" not in snapshot.lower() and "super-secret" not in snapshot.lower()
    # A real HTTP adapter registers metadata without storing endpoint/key in the registry; key value never appears.
    provider = OpenAICompatibleProvider(
        provider_id="http-local", base_url="http://127.0.0.1:9/v1", model_id="local-model",
        model_version="2026-12", local=True, api_key_env="M012_TEST_KEY", timeout_seconds=1.0,
    )
    reg2 = provider.register(registry, public_config={"type": "openai_compatible", "local": True})
    assert reg2.model_id == "local-model" and reg2.local is True and reg2.real_inference is True and reg2.uses_network is True
    assert reg2.config_hash != reg1.config_hash
    rendered = json.dumps(registry.snapshot()) + repr(provider)
    assert "M012_TEST_KEY" not in rendered and "127.0.0.1" not in rendered


def test_real_inference_status_is_blocked_with_only_mock_and_outage_isolated_from_deterministic_services(tmp_path):
    core = make_core(tmp_path)
    status = core.status(now=NOW)
    assert status["ok"] is True and status["execution_authority"] == "none"
    assert status["deterministic_mock_available"] is True and status["real_inference_available"] is False
    assert status["real_inference_status"] == "BLOCKED_NO_REAL_PROVIDER_CONFIGURED" and status["real_inference_blocked"] is True
    assert status["audit"]["chain_valid"] is True and status["secrets_included"] is False
    assert len(status["tools"]) == 8
    metadata = core.metadata()
    assert metadata["task_categories"] == ["INTENT_PARSING", "INVOICE_EXPLANATION", "RISK_EXPLANATION", "POLICY_EXPLANATION", "TREASURY_SUMMARY", "AUDIT_SUMMARY"]
    assert all("system_prompt" not in prompt for prompt in metadata["prompts"])
    # Provider outage does not break deterministic stores/context; Copilot returns structured unavailable.
    state = make_state_env(tmp_path)
    core2 = core_with_env(tmp_path, state, providers=[DeterministicMockProvider(provider_id="mock-offline", available=False, clock=lambda: NOW)])
    parse = core2.parse_intent(None, CLEAR_TEXT, now=NOW + 10)
    assert parse["status"] == "PROVIDER_UNAVAILABLE" and parse["error"]["code"] == "provider_routing_unavailable"
    assert parse["draft"] is None and parse["executable"] is False
    explanation = core2.explain_policy(None, decision_id=state["env"].decision_id, now=NOW + 11)
    assert explanation["status"] == "PROVIDER_UNAVAILABLE" and explanation["ai_interpretation"] is None
    assert explanation["deterministic_decision"]["decision_id"] == state["env"].decision_id
    # Existing deterministic store/policy/audit chain unchanged and readable without provider.
    from cipherus.policy_store import PolicyStore
    from cipherus.payments import PaymentStore
    assert PolicyStore(state["env"].policy_db).get_decision(state["env"].decision_id).decision in ("ALLOW", "REQUIRE_APPROVAL", "BLOCK")
    assert len(PaymentStore(state["env"].payments_db).list_all()) >= 1


def test_mock_provider_timeout_retry_auth_and_unavailable_semantics(tmp_path):
    # One timeout retried once succeeds; two consecutive failures exceed max_retries and return unavailable.
    provider = FlakyMockProvider(provider_id="flaky", fail_next=1, clock=lambda: NOW)
    core = make_core(tmp_path / "retry", providers=[provider], limits={"max_retries": 1, "backoff_seconds": 0.0})
    session = core.create_session(now=NOW)["session_id"]
    response = core.parse_intent(session, CLEAR_TEXT, now=NOW + 1)
    assert response["status"] == "DRAFT_READY" and response["provider_attempts"] == 2
    invocation = [e for e in audit_events_for(core, session) if e["event_type"] == "provider_invocation"][-1]
    assert invocation["metadata"]["attempts"] == 2 and invocation["metadata"]["error_code"] is None
    provider.fail_next = 2
    failed = core.parse_intent(session, CLEAR_TEXT, now=NOW + 2)
    assert failed["status"] == "PROVIDER_UNAVAILABLE" and failed["error"]["code"] == "provider_timeout"
    assert failed["provider_attempts"] == 2 and failed["draft"] is None and failed["executable"] is False
    # Non-retryable auth failure stops after one attempt.
    provider.failure_mode = "auth"
    provider.fail_next = 5
    auth_failed = core.parse_intent(session, CLEAR_TEXT, now=NOW + 3)
    assert auth_failed["status"] == "PROVIDER_UNAVAILABLE" and auth_failed["error"]["code"] == "provider_auth_failed"
    assert auth_failed["provider_attempts"] == 1
    # Explicit unavailable provider is skipped by routing with observable candidate reason.
    provider.available = False
    unavailable = core.parse_intent(session, CLEAR_TEXT, now=NOW + 4)
    assert unavailable["status"] == "PROVIDER_UNAVAILABLE" and unavailable["error"]["code"] == "provider_routing_unavailable"
    assert any(item["reason"] == "provider_unavailable" for item in unavailable["error"]["candidates"])


def test_openai_compatible_provider_loopback_success_health_errors_and_config_guards(monkeypatch, tmp_path):
    server = _LoopbackOpenAI(token=None)
    try:
        provider = OpenAICompatibleProvider(
            provider_id="loopback-openai", base_url=server.base_url, model_id="loopback-model",
            model_version="test-v1", local=True, api_key_env=None, timeout_seconds=0.1, json_mode=False,
            clock=lambda: NOW,
        )
        caps = provider.capabilities().to_dict()
        assert caps["provider_type"] == "openai_compatible" and caps["local"] is True and caps["real_inference"] is True and caps["uses_network"] is True
        assert "test-loopback-token" not in json.dumps(caps) and "127.0.0.1" not in json.dumps(caps)
        assert provider.health().available is True
        direct = provider.generate_explanation(_request("POLICY_EXPLANATION", "Explain policy.", EXPLANATION_SCHEMA))
        assert json.loads(direct.text)["interpretation"] == "Grounded explanation from deterministic facts."
        assert direct.usage == {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}
        assert direct.provider_request_id == "loopback-response-1" and direct.finish_reason == "stop"
        # End-to-end core with loopback OpenAI-compatible provider; clearly loopback test only.
        audit = CopilotAuditStore(tmp_path / "loopback-audit.sqlite3", clock=lambda: NOW)
        from cipherus.copilot.context import FinancialContextEngine
        from cipherus.copilot.core import CopilotCore, CopilotLimits
        core = CopilotCore(
            providers=[provider], routing=RoutingPolicy([provider.provider_id]),
            context=FinancialContextEngine(audit_store=audit, clock=lambda: NOW), audit_store=audit,
            limits=CopilotLimits(max_retries=0, timeout_seconds=1.0), clock=lambda: NOW, sleep=lambda _s: None,
        )
        parse = core.parse_intent(None, CLEAR_TEXT, now=NOW + 10)
        assert parse["status"] == "DRAFT_READY" and parse["provider"]["provider_type"] == "openai_compatible"
        assert parse["provider"]["real_inference"] is True and parse["provider"]["local"] is True
        assert parse["draft"]["amount_zatoshis"] == 1_500_000_000 and parse["executable"] is False
        # Loopback stub received system/user messages; context/facts are separate wrapped sections.
        post = [entry for entry in server.state["requests"] if entry[0] == "POST" and entry[1] == "/v1/chat/completions"]
        assert post and post[-1][2]["json"]["messages"][0]["role"] == "system"
        # Error mappings.
        for mode, exc_type, code in (
            ("auth_401", ProviderAuthError, "provider_auth_failed"),
            ("rate_429", ProviderUnavailableError, "provider_rate_limited"),
            ("server_500", ProviderUnavailableError, "provider_unavailable"),
            ("invalid_json", ProviderInvalidResponseError, "provider_invalid_json"),
            ("bad_shape", ProviderInvalidResponseError, "provider_invalid_response"),
        ):
            server.state["mode"] = mode
            with pytest.raises(exc_type) as exc:
                provider.generate_explanation(_request("POLICY_EXPLANATION", "Explain policy.", EXPLANATION_SCHEMA))
            assert exc.value.code == code
        server.state["mode"] = "timeout"
        with pytest.raises(ProviderTimeoutError) as exc:
            provider.generate_explanation(_request("POLICY_EXPLANATION", "Explain policy.", EXPLANATION_SCHEMA))
        assert exc.value.code == "provider_timeout"
        server.state["mode"] = "oversized"
        with pytest.raises(ProviderOutputTooLargeError) as exc:
            provider.generate_explanation(_request("POLICY_EXPLANATION", "Explain policy.", EXPLANATION_SCHEMA, max_chars=100))
        assert exc.value.code == "provider_output_too_large"
        for mode in ("health_401", "health_500"):
            server.state["mode"] = mode
            health = provider.health()
            assert health.available is False and health.detail in ("provider_auth_failed", "provider_http_error:500")
        server.state["mode"] = "ok"
        # Auth header secret is sent as header only; result/exception messages never include it.
        server.token = "super-secret-openai-key"
        auth_provider = OpenAICompatibleProvider(
            provider_id="loopback-auth", base_url=server.base_url, model_id="loopback-model",
            local=True, api_key_env="M012_LOOPBACK_KEY", timeout_seconds=1.0, json_mode=False,
        )
        monkeypatch.setenv("M012_LOOPBACK_KEY", "super-secret-openai-key")
        auth_provider.generate_explanation(_request("POLICY_EXPLANATION", "Explain policy.", EXPLANATION_SCHEMA))
        sent_headers = [entry[2]["headers"] for entry in server.state["requests"] if entry[0] == "POST"][-1]
        assert sent_headers.get("Authorization") == "Bearer super-secret-openai-key"
        assert "super-secret-openai-key" not in json.dumps(auth_provider.health().to_dict()) + repr(auth_provider)
    finally:
        server.close()
    # Config validation guards.
    with pytest.raises(ValueError):
        OpenAICompatibleProvider(provider_id="x", base_url="http://example.com/v1", model_id="m", local=True)
    with pytest.raises(ValueError):
        OpenAICompatibleProvider(provider_id="x", base_url="http://127.0.0.1:9/v1", model_id="m", local=True, verify=False)
    with pytest.raises(Exception) as exc:
        build_copilot_from_config({"audit": {"db_path": str(tmp_path / "invalid-config-audit.sqlite3")}, "providers": [{"type": "openai_compatible", "provider_id": "x", "base_url": "https://example.com/v1", "model_id": "m", "api_key": "inline-secret"}]})
    assert getattr(exc.value, "code", None) == "invalid_copilot_config"
    with pytest.raises(Exception) as exc:
        build_copilot_from_config({"audit": {"db_path": str(tmp_path / "invalid-config-audit-2.sqlite3")}, "providers": [{"type": "openai_compatible", "provider_id": "x", "base_url": "http://example.com/v1", "model_id": "m", "local": True}]})
    assert getattr(exc.value, "code", None) == "invalid_copilot_config"
    # Cloud provider missing API key is unavailable (not silently anonymous).
    keyless = OpenAICompatibleProvider(provider_id="cloud", base_url="https://provider.example.invalid/v1", model_id="m", local=False, api_key_env="M012_MISSING_KEY", timeout_seconds=1.0)
    health = keyless.health()
    assert health.available is False and health.detail == "provider_auth_failed"


def test_audit_append_only_chain_redaction_and_retention(tmp_path):
    store = CopilotAuditStore(tmp_path / "audit-default.sqlite3", retention_days=90, store_prompt_text=False, clock=lambda: NOW)
    core = make_core(tmp_path / "core", audit_store=store)
    session = core.create_session(now=NOW)["session_id"]
    text = "Pay 1 TAZ to " + ADDRESS_A + " on testnet for invoice INV-AUDIT memo: token=abc123 password=hunter2"
    response = core.parse_intent(session, text, now=NOW + 1)
    assert response["status"] == "DRAFT_READY"
    events = store.list_events(session_id=session, limit=100)
    serialized = json.dumps(events)
    assert text not in serialized and "abc123" not in serialized and "hunter2" not in serialized
    assert "user_text_redacted" not in serialized and "memo" not in serialized.lower()
    assert all("prompt_text" not in event["metadata"] for event in events)
    chain = store.verify_chain()
    assert chain["valid"] is True and chain["event_count"] == len(events)
    # Event UPDATE/DELETE blocked by triggers.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE copilot_audit_events SET event_type = 'tampered' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM copilot_audit_events WHERE seq = 1")
    finally:
        conn.close()
    # Opt-in redacted prompt storage.
    opt_in = CopilotAuditStore(tmp_path / "audit-optin.sqlite3", retention_days=1, store_prompt_text=True, clock=lambda: NOW)
    core2 = make_core(tmp_path / "core2", audit_store=opt_in)
    session2 = core2.create_session(now=NOW)["session_id"]
    core2.parse_intent(session2, text, now=NOW + 2)
    received = [e for e in opt_in.list_events(session_id=session2) if e["event_type"] == "request_received"][-1]
    stored_text = received["metadata"]["user_text_redacted"]
    assert "abc123" not in stored_text and "hunter2" not in stored_text and "[REDACTED]" in stored_text
    assert received["metadata"]["prompt_persisted"] is True
    # Explicit retention purge removes oldest prefix and keeps retained hash-chain verifiable.
    retention = CopilotAuditStore(tmp_path / "audit-retention.sqlite3", retention_days=1, clock=lambda: NOW + 100000)
    sess = retention.create_session(now=100)["session_id"]
    retention.append_event("old_event", session_id=sess, now=200, result_classification="OK")
    retention.append_event("new_event", session_id=sess, now=5000, result_classification="OK")
    before = retention.verify_chain()
    assert before["valid"] is True and before["event_count"] == 3
    purged = retention.enforce_retention(now=100000)
    assert purged["purged"] >= 2
    after = retention.verify_chain()
    assert after["valid"] is True and after["event_count"] < before["event_count"]
    assert after["prefix_hash"] != "0" * 64
    remaining_types = [e["event_type"] for e in retention.list_events(limit=100)]
    assert "audit_retention_purged" in remaining_types
    status = retention.status(now=100001)
    assert status["secrets_included"] is False and status["chain_valid"] is True
    assert status["eligible_for_purge"] == 0
