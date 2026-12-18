"""Milestone 012.1: real-provider classification, limits, data minimization and audit metadata tests."""

from __future__ import annotations

import json

import pytest

from cipherus.copilot.core import CopilotLimits, build_copilot_from_config
from cipherus.copilot.providers import (
    PROVIDER_CLASS_LOCAL, PROVIDER_CLASS_MOCK, PROVIDER_CLASS_REAL, PROVIDER_CLASS_UNAVAILABLE,
    DeterministicMockProvider, GenerateRequest, OpenAICompatibleProvider, ProviderRequestTooLargeError,
    ProviderTimeoutError, failure_category_for_code, provider_class_from_capabilities, provider_class_for,
)
from cipherus.copilot.routing import ProviderRouter, RoutingPolicy, RoutingUnavailableError
from cipherus.copilot.runtime_probe import probe_local_inference_runtimes
from cipherus.copilot.schemas import EXPLANATION_SCHEMA, INTENT_EXTRACTION_SCHEMA
from copilot_helpers import (
    ADDRESS_A, CLEAR_TEXT, FakeCloudProvider, NOW, audit_events_for, make_core,
)


def test_provider_four_class_distinction_and_all_configured_health(tmp_path):
    cloud = FakeCloudProvider(provider_id="cloud-real-class")
    mock = DeterministicMockProvider(provider_id="mock-local", clock=lambda: NOW)
    offline = FakeCloudProvider(provider_id="cloud-offline", available=False)
    # cloud-real-class is not in provider_order but must still be exposed by health.
    core = make_core(
        tmp_path, providers=[cloud, offline, mock], routing=RoutingPolicy(["cloud-real-class", "mock-local"]),
    )
    status = core.status(now=NOW)
    assert status["copilot_version"] == "m012.1-copilot-v1" and status["milestone"] == "M012.1"
    by_id = {item["provider_id"]: item for item in status["providers"]}
    assert set(by_id) == {"cloud-real-class", "cloud-offline", "mock-local"}
    assert by_id["cloud-real-class"]["provider_class"] == PROVIDER_CLASS_REAL
    assert by_id["cloud-real-class"]["configured_provider_class"] == PROVIDER_CLASS_REAL
    assert by_id["cloud-real-class"]["in_routing_order"] is True
    assert by_id["cloud-offline"]["provider_class"] == PROVIDER_CLASS_UNAVAILABLE
    assert by_id["cloud-offline"]["configured_provider_class"] == PROVIDER_CLASS_REAL
    assert by_id["cloud-offline"]["in_routing_order"] is False
    assert by_id["mock-local"]["provider_class"] == PROVIDER_CLASS_MOCK
    assert status["all_configured_providers_exposed"] if "all_configured_providers_exposed" in status else True
    assert status["provider_classes_present"] == sorted([PROVIDER_CLASS_REAL, PROVIDER_CLASS_UNAVAILABLE, PROVIDER_CLASS_MOCK])
    assert status["real_inference_available"] is True and status["real_inference_blocked"] is False
    assert status["real_inference_status"] == "AVAILABLE_CONFIGURED"
    health = core.provider_health(now=NOW)
    assert health["all_configured_providers_exposed"] is True
    assert health["configured_provider_count"] == 3
    assert health["unavailable_provider_ids"] == ["cloud-offline"]
    assert "local_runtime_probe" in health and health["environment_values_inspected"] is False
    # Helper-level class mapping.
    assert provider_class_for(cloud) == PROVIDER_CLASS_REAL
    offline_caps = offline.capabilities()
    assert provider_class_from_capabilities(offline_caps, available=False) == PROVIDER_CLASS_UNAVAILABLE
    local_caps = DeterministicMockProvider().capabilities().__class__(
        provider_id="local-real", provider_type="openai_compatible", local=True, uses_network=True,
        deterministic=False, real_inference=True, models=("m",), supported_task_categories=("INTENT_PARSING",),
    )
    assert provider_class_from_capabilities(local_caps) == PROVIDER_CLASS_LOCAL
    # Default mock-only configuration remains explicitly BLOCKED for real/local inference.
    default_core = build_copilot_from_config({"audit": {"db_path": str(tmp_path / "default-audit.sqlite3")}}, clock=lambda: NOW)
    default_status = default_core.status(now=NOW)
    assert default_status["provider_classes_present"] == [PROVIDER_CLASS_MOCK]
    assert default_status["real_inference_status"] == "BLOCKED_NO_REAL_PROVIDER_CONFIGURED"
    assert default_status["real_inference_blocked"] is True


def test_secret_classification_never_routed_to_any_provider_and_cannot_be_allowlisted(tmp_path):
    mock = DeterministicMockProvider(provider_id="mock-secret", clock=lambda: NOW)
    router = ProviderRouter([mock], RoutingPolicy([mock.provider_id]))
    with pytest.raises(RoutingUnavailableError) as exc:
        router.route("INTENT_PARSING", "SECRET")
    assert exc.value.candidates == [{
        "provider_id": "mock-secret", "provider_type": "mock", "provider_class": "MOCK_PROVIDER",
        "configured_provider_class": "MOCK_PROVIDER", "local": True, "selected": False,
        "reason": "secret_classification_never_sent",
    }]
    assert mock._request_counter == 0
    with pytest.raises(ValueError):
        RoutingPolicy(["mock-secret"], cloud_allowed_classifications=["SECRET"])
    # SECRET context escalation also blocks a local-only route.
    with pytest.raises(RoutingUnavailableError) as exc2:
        router.route("INTENT_PARSING", "INTERNAL", context_classifications=["SECRET"])
    assert any(c["reason"] == "secret_classification_never_sent" for c in exc2.value.candidates)
    # Core surfaces structured PROVIDER_UNAVAILABLE for a SECRET task classification without invoking provider.
    core = make_core(tmp_path, providers=[mock], routing=RoutingPolicy([mock.provider_id], task_classifications={"INTENT_PARSING": "SECRET"}))
    response = core.parse_intent(None, CLEAR_TEXT, now=NOW + 1)
    assert response["status"] == "PROVIDER_UNAVAILABLE" and response["draft"] is None
    assert any(c.get("reason") == "secret_classification_never_sent" for c in response["error"]["candidates"])
    assert mock._request_counter == 0


def test_confidential_financial_context_excluded_from_cloud_by_default(tmp_path):
    cloud = FakeCloudProvider(provider_id="fake-cloud-minimization")
    mock = DeterministicMockProvider(provider_id="mock-local", clock=lambda: NOW)
    core = make_core(
        tmp_path, providers=[cloud, mock],
        routing=RoutingPolicy([cloud.provider_id, mock.provider_id], cloud_allowed_tasks=["POLICY_EXPLANATION"],
                              cloud_allowed_classifications=["PUBLIC", "INTERNAL"]),
    )
    decision = core.router.route("POLICY_EXPLANATION", "CONFIDENTIAL", context_classifications=["CONFIDENTIAL"])
    assert decision.selected_provider_id == "mock-local"
    assert decision.classification == "CONFIDENTIAL"
    assert next(c for c in decision.candidates if c["provider_id"] == cloud.provider_id)["reason"] == "cloud_not_permitted_for_classification"
    # POLICY_EXPLANATION/POLICY context is CONFIDENTIAL; default policy has no cloud allows at all.
    default_decision_core = make_core(tmp_path / "default", providers=[cloud, mock], routing=RoutingPolicy([cloud.provider_id, mock.provider_id]))
    parsed = default_decision_core.parse_intent(None, CLEAR_TEXT, now=NOW + 1)
    assert parsed["provider"]["provider_id"] == "mock-local" and cloud.structured_calls == 0 and cloud.explanation_calls == 0
    assert default_decision_core.provider_health(now=NOW)["data_classification_policy"]["CONFIDENTIAL"].startswith("never sent to cloud by default")
    assert default_decision_core.provider_health(now=NOW)["data_classification_policy"]["SECRET"].startswith("never sent to any model provider")


def test_openai_request_and_response_limits_and_tls_guards():
    # Oversized request is rejected locally before any HTTP call (loopback URL, no key needed with local=True).
    provider = OpenAICompatibleProvider(
        provider_id="local-limit", base_url="http://127.0.0.1:9/v1", model_id="m", local=True,
        api_key_env=None, max_request_bytes=1024, max_response_bytes=1024, timeout_seconds=0.1, clock=lambda: NOW,
    )
    caps = provider.capabilities().to_dict()
    assert caps["resource_limits"]["max_request_bytes"] == 1024
    assert caps["resource_limits"]["max_response_bytes"] == 1024
    assert caps["resource_limits"]["tls_verification"] is True
    big_request = GenerateRequest(
        task_category="INTENT_PARSING", system_prompt="S" * 2000, user_input=CLEAR_TEXT,
        schema_name=INTENT_EXTRACTION_SCHEMA, max_output_chars=16000, timeout_seconds=1.0,
    )
    with pytest.raises(ProviderRequestTooLargeError) as exc:
        provider.generate_structured(big_request)
    assert exc.value.code == "provider_request_too_large"
    with pytest.raises(ValueError):
        OpenAICompatibleProvider(provider_id="bad", base_url="http://127.0.0.1:9/v1", model_id="m", local=True, max_request_bytes=10)
    # Non-loopback plain HTTP cannot be enabled even with local=True; verify=False rejected.
    with pytest.raises(ValueError):
        OpenAICompatibleProvider(provider_id="bad-http", base_url="http://provider.example.invalid/v1", model_id="m", local=True)
    with pytest.raises(ValueError):
        OpenAICompatibleProvider(provider_id="bad-tls", base_url="https://provider.example.invalid/v1", model_id="m", local=False, verify=False)
    # Oversized response body is bounded on loopback stub.
    from cipherus.copilot.security_suite import _LoopbackOpenAI
    stub = _LoopbackOpenAI()
    try:
        stub.mode = "oversized"
        loop_provider = OpenAICompatibleProvider(
            provider_id="loopback-limit", base_url=stub.base_url, model_id="stub", local=True, api_key_env=None,
            timeout_seconds=0.5, json_mode=False, max_response_bytes=1024, clock=lambda: NOW,
        )
        req = GenerateRequest(
            task_category="POLICY_EXPLANATION", system_prompt="Return JSON.", user_input="Explain.",
            schema_name=EXPLANATION_SCHEMA, max_output_chars=16000, timeout_seconds=0.5,
        )
        with pytest.raises(Exception) as exc2:
            loop_provider.generate_explanation(req)
        assert getattr(exc2.value, "code", None) == "provider_output_too_large"
    finally:
        stub.close()


def test_local_runtime_probe_is_read_only_and_never_exposes_environment_values(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ollama").mkdir(parents=True)
    result = probe_local_inference_runtimes(
        now=NOW, home=home, env={"OPENAI_API_KEY": "value-must-not-appear", "PATH": "x"},
        which=lambda name: "/fake/bin/ollama" if name == "ollama" else None,
        connect=lambda addr, timeout: (_ for _ in ()).throw(OSError("closed")),
        ports=(11434, 1234),
    )
    assert result["checked_at"] == NOW and result["local_runtime_available"] is True
    assert result["tools_available"] == ["ollama"]
    assert result["runtime_directories_present"] == [str(home / ".ollama")]
    assert result["loopback_inference_ports_listening"] == []
    assert result["provider_environment_variable_names_present"] == ["OPENAI_API_KEY"]
    assert result["environment_values_inspected"] is False
    assert result["installation_attempted"] is False and result["downloads_attempted"] is False
    assert "value-must-not-appear" not in json.dumps(result)
    # No tools/dirs/listeners => unavailable (not inferred from empty env).
    empty = probe_local_inference_runtimes(
        now=NOW, home=tmp_path / "empty-home", env={}, which=lambda name: None,
        connect=lambda addr, timeout: (_ for _ in ()).throw(OSError("closed")), ports=(11434,),
    )
    assert empty["local_runtime_available"] is False and empty["secrets_included"] is False


def test_audit_records_provider_class_latency_tokens_grounding_classification_and_failure_category(tmp_path):
    core = make_core(tmp_path, limits=CopilotLimits(max_retries=1, backoff_seconds=0.0))
    provider = core.providers["mock-local"]
    session = core.create_session(now=NOW)["session_id"]
    ok = core.parse_intent(session, CLEAR_TEXT, now=NOW + 1)
    assert ok["status"] == "DRAFT_READY"
    assert ok["provider"]["provider_class"] == PROVIDER_CLASS_MOCK
    assert ok["provider"]["configured_provider_class"] == PROVIDER_CLASS_MOCK
    completed = audit_events_for(core, session, "request_completed")[-1]
    meta = completed["metadata"]
    assert meta["provider_id"] == "mock-local" and meta["provider_type"] == "mock"
    assert meta["provider_class"] == PROVIDER_CLASS_MOCK
    assert meta["data_classification"] == "INTERNAL"
    assert meta["validation_outcome"] == "validated" and meta["grounding_outcome"] == "grounded"
    assert meta["failure_category"] is None and meta["usage_available"] is True
    assert isinstance(meta["latency_ms"], (int, float)) and meta["usage"]["total_tokens"] > 0
    invocation = audit_events_for(core, session, "provider_invocation")[-1]["metadata"]
    assert invocation["provider_type"] == "mock" and invocation["provider_class"] == PROVIDER_CLASS_MOCK
    assert invocation["configured_provider_class"] == PROVIDER_CLASS_MOCK
    assert invocation["data_classification"] == "INTERNAL" and invocation["failure_category"] is None
    assert invocation["usage_available"] is True and invocation["latency_ms"] >= 0
    # Failure path records PROVIDER_UNAVAILABLE class and normalized failure category, without fallback.
    provider.fail_next = 2
    provider.failure_mode = "timeout"
    failed = core.parse_intent(session, CLEAR_TEXT, now=NOW + 2)
    assert failed["status"] == "PROVIDER_UNAVAILABLE" and failed["error"]["code"] == "provider_timeout"
    assert failed["provider"]["provider_class"] == PROVIDER_CLASS_UNAVAILABLE
    assert failed["provider"]["configured_provider_class"] == PROVIDER_CLASS_MOCK
    failed_completed = audit_events_for(core, session, "request_completed")[-1]["metadata"]
    assert failed_completed["provider_class"] == PROVIDER_CLASS_UNAVAILABLE
    assert failed_completed["failure_category"] == "timeout"
    assert failed_completed["grounding_outcome"] == "not_validated" and failed_completed["usage_available"] is False
    failed_invocation = audit_events_for(core, session, "provider_invocation")[-1]["metadata"]
    assert failed_invocation["failure_category"] == "timeout"
    assert failed_invocation["provider_class"] == PROVIDER_CLASS_UNAVAILABLE
    assert failed_invocation["configured_provider_class"] == PROVIDER_CLASS_MOCK
    # Raw prompt/secrets are still excluded from audit; chain remains valid.
    serialized = json.dumps(audit_events_for(core, session))
    assert CLEAR_TEXT not in serialized and ADDRESS_A not in serialized
    assert core.audit_store.verify_chain()["valid"] is True
    assert failure_category_for_code("provider_auth_failed") == "authentication"
    assert failure_category_for_code("provider_output_too_large") == "output_too_large"
    assert failure_category_for_code(None) is None
