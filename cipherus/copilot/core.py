"""CIPHERUS Copilot Core (Milestone 012) - provider-agnostic AI assistant with no execution authority."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from ..address import AddressError, classify_testnet_address
from ..payment_intent import IntentValidationError, validate_signed_fields
from .audit import AuditError, CopilotAuditStore
from .context import ContextError, ContextItem, FinancialContextEngine
from .nl_intent import SUPPORTED_CURRENCIES, extract_intent_fields
from .providers import (
    DeterministicMockProvider, GenerateRequest, ModelProvider, OpenAICompatibleProvider,
    PROVIDER_CLASS_MOCK, PROVIDER_CLASS_UNAVAILABLE, ProviderAuthError, ProviderError,
    ProviderOutputTooLargeError, ProviderResult, ProviderUnavailableError,
    failure_category_for_code, provider_class_from_capabilities,
)
from .registry import ModelPromptRegistry
from .routing import ProviderRouter, RoutingDecision, RoutingPolicy, RoutingUnavailableError
from .runtime_probe import probe_local_inference_runtimes
from .schemas import (
    AUDIT_EVENT_SCHEMA, CLASS_CONFIDENTIAL, CLASS_INTERNAL, COPILOT_RESPONSE_SCHEMA,
    DRAFT_SCHEMA, EXPLANATION_SCHEMA, INTENT_EXTRACTION_SCHEMA, MAX_CONTEXT_CHARS,
    MAX_INPUT_CHARS, MAX_OUTPUT_CHARS, STATUS_CONTEXT_NOT_FOUND, STATUS_INVALID_MODEL_OUTPUT,
    STATUS_INVALID_REQUEST, STATUS_NEEDS_CLARIFICATION, STATUS_OK, STATUS_PROVIDER_UNAVAILABLE,
    STATUS_READY, STATUS_UNSUPPORTED_OPERATION, TASK_AUDIT_SUMMARY, TASK_CATEGORIES,
    TASK_INTENT_PARSING, TASK_INVOICE_EXPLANATION, TASK_POLICY_EXPLANATION,
    TASK_RISK_EXPLANATION, TASK_TREASURY_SUMMARY, SchemaValidationError,
    max_classification, parse_strict_json, validate_explanation_output, validate_intent_extraction,
)
from .security import (
    detect_prompt_injection, redact_text, sanitize_untrusted_text, wrap_untrusted_context,
)
from .tools import (
    TOOL_EXPLAIN_AUDIT_EVENTS, TOOL_PREPARE_PAYMENT_INTENT_DRAFT, TOOL_READ_APPROVAL_STATUS,
    TOOL_READ_FRAUD_SUMMARY, TOOL_READ_INVOICE_SUMMARY, TOOL_READ_PAYMENT_STATUS,
    TOOL_READ_POLICY_DECISION, TOOL_READ_TRANSACTION_HISTORY_SUMMARY, CopilotToolBoundary,
    ToolError, ToolTimeoutError,
)


class CopilotError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class CopilotLimits:
    max_input_chars: int = MAX_INPUT_CHARS
    max_output_chars: int = MAX_OUTPUT_CHARS
    max_context_items: int = 20
    max_context_chars: int = MAX_CONTEXT_CHARS
    max_retries: int = 1
    timeout_seconds: float = 10.0
    backoff_seconds: float = 0.1

    def validate(self) -> None:
        for name, low, high in (
            ("max_input_chars", 100, MAX_INPUT_CHARS),
            ("max_output_chars", 200, 64000),
            ("max_context_items", 1, 50),
            ("max_context_chars", 500, 50000),
            ("max_retries", 0, 5),
        ):
            value = getattr(self, name)
            if type(value) is not int or not (low <= value <= high):
                raise CopilotError("invalid_copilot_config", f"{name} must be an integer in {low}..{high}")
        if type(self.timeout_seconds) not in (int, float) or not (0.01 <= float(self.timeout_seconds) <= 120):
            raise CopilotError("invalid_copilot_config", "timeout_seconds must be in 0.01..120")
        if type(self.backoff_seconds) not in (int, float) or not (0 <= float(self.backoff_seconds) <= 10):
            raise CopilotError("invalid_copilot_config", "backoff_seconds must be in 0..10")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> "CopilotLimits":
        if not data:
            return cls()
        if not isinstance(data, Mapping):
            raise CopilotError("invalid_copilot_config", "limits must be an object")
        allowed = set(cls.__dataclass_fields__)
        unknown = set(data) - allowed
        if unknown:
            raise CopilotError("invalid_copilot_config", f"unknown limits field(s): {sorted(unknown)}")
        obj = cls(**dict(data))
        obj.validate()
        return obj

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_input_chars": self.max_input_chars, "max_output_chars": self.max_output_chars,
            "max_context_items": self.max_context_items, "max_context_chars": self.max_context_chars,
            "max_retries": self.max_retries, "timeout_seconds": self.timeout_seconds,
            "backoff_seconds": self.backoff_seconds,
        }


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class CopilotCore:
    """Application service orchestrating sessions, routing, model calls, validation, audit and tools."""

    def __init__(
        self,
        *,
        providers: Iterable[ModelProvider],
        routing: RoutingPolicy,
        context: FinancialContextEngine,
        audit_store: CopilotAuditStore,
        limits: CopilotLimits | Mapping[str, Any] | None = None,
        registry: ModelPromptRegistry | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if not isinstance(routing, RoutingPolicy):
            raise TypeError("routing must be a RoutingPolicy")
        if not isinstance(context, FinancialContextEngine):
            raise TypeError("context must be a FinancialContextEngine")
        if not isinstance(audit_store, CopilotAuditStore):
            raise TypeError("audit_store must be a CopilotAuditStore")
        if isinstance(limits, Mapping):
            limits_obj = CopilotLimits.from_mapping(limits)
        elif limits is None:
            limits_obj = CopilotLimits()
        elif isinstance(limits, CopilotLimits):
            limits_obj = limits
        else:
            raise TypeError("limits must be CopilotLimits, mapping or None")
        limits_obj.validate()
        provider_list = list(providers)
        provider_map: dict[str, ModelProvider] = {}
        for provider in provider_list:
            if not isinstance(provider, ModelProvider):
                raise TypeError("providers must be ModelProvider instances")
            if provider.provider_id in provider_map:
                raise CopilotError("invalid_copilot_config", f"duplicate provider_id {provider.provider_id!r}")
            provider_map[provider.provider_id] = provider
        self.providers = provider_map
        self.routing = routing
        self.router = ProviderRouter(provider_map, routing)
        self.context = context
        self.audit_store = audit_store
        self.limits = limits_obj
        self.registry = registry or ModelPromptRegistry()
        self._clock = clock
        self._sleep = sleep
        self.auth_service = None
        self.operations_service = None
        for provider in provider_list:
            caps = provider.capabilities()
            provider.register(self.registry, public_config={
                "type": caps.provider_type, "local": caps.local,
                "supported_task_categories": list(caps.supported_task_categories),
            })
        self.tools = CopilotToolBoundary(
            context=context, audit_store=audit_store,
            prepare_draft_handler=self._prepare_draft_from_tool, clock=clock,
        )

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise CopilotError("invalid_timestamp", "now must be a non-negative integer Unix timestamp")
        return current

    def _request_id(self) -> str:
        return "creq_" + secrets.token_hex(12)

    def create_session(self, *, metadata: Mapping[str, Any] | None = None, now: int | None = None) -> dict[str, Any]:
        try:
            result = self.audit_store.create_session(metadata=metadata, now=self._now(now))
        except AuditError as exc:
            raise CopilotError(exc.code, exc.message) from exc
        return {**result, "execution_authority": "none", "secrets_included": False}

    def _ensure_session(self, session_id: str | None, now: int) -> str:
        if session_id is None:
            return str(self.create_session(now=now)["session_id"])
        if not isinstance(session_id, str) or not session_id:
            raise CopilotError("invalid_session_id", "session_id must be a non-empty string")
        try:
            exists = self.audit_store.session_exists(session_id)
        except AuditError as exc:
            raise CopilotError(exc.code, exc.message) from exc
        if not exists:
            raise CopilotError("session_not_found", f"Copilot session {session_id!r} does not exist")
        return session_id

    def get_history(self, session_id: str, *, limit: int = 50, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        try:
            history = self.audit_store.session_history(session_id, limit=limit)
        except AuditError as exc:
            raise CopilotError(exc.code, exc.message) from exc
        return {
            "session_id": session_id,
            "retrieved_at": current,
            "history": history,
            "count": len(history),
            "note": "Session history contains minimized operational audit turns; raw prompts/private context are not persisted by default.",
            "execution_authority": "none",
            "secrets_included": False,
        }

    def provider_health(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        providers = self.router.health_snapshot(now=current)
        real_available = any(item["capabilities"]["real_inference"] and item["health"]["available"] for item in providers)
        local_real_available = any(
            item.get("provider_class") == "LOCAL_PROVIDER" and item["health"]["available"] for item in providers
        )
        mock_available = any(item["capabilities"]["provider_type"] == "mock" and item["health"]["available"] for item in providers)
        unavailable = [item["provider_id"] for item in providers if not item["health"]["available"]]
        if real_available:
            real_status = "AVAILABLE_CONFIGURED"
        elif any(item["capabilities"]["real_inference"] for item in providers):
            real_status = "UNAVAILABLE_CONFIGURED_PROVIDER"
        else:
            real_status = "BLOCKED_NO_REAL_PROVIDER_CONFIGURED"
        try:
            local_probe = probe_local_inference_runtimes(now=current)
        except Exception as exc:  # noqa: BLE001
            local_probe = {
                "checked_at": current, "local_runtime_available": False,
                "error": f"probe_failed:{type(exc).__name__}", "installation_attempted": False,
                "downloads_attempted": False, "secrets_included": False,
            }
        return {
            "checked_at": current,
            "providers": providers,
            "all_configured_providers_exposed": True,
            "configured_provider_count": len(providers),
            "provider_classes_present": sorted({item["provider_class"] for item in providers}),
            "unavailable_provider_ids": unavailable,
            "deterministic_mock_available": mock_available,
            "mock_provider_available": mock_available,
            "real_inference_available": real_available,
            "local_inference_provider_available": local_real_available,
            "real_inference_status": real_status,
            "local_runtime_probe": local_probe,
            "data_classification_policy": {
                "PUBLIC": "may be sent only when explicitly permitted by task/classification routing config",
                "INTERNAL": "local inference preferred; cloud requires explicit task AND classification allowlist",
                "CONFIDENTIAL": "never sent to cloud by default; financial context is CONFIDENTIAL",
                "SECRET": "never sent to any model provider (local, cloud or mock)",
            },
            "provider_outage_affects_deterministic_cipherus": False,
            "note": "Provider health only affects Copilot AI assistance. Deterministic payments/policy/approval/audit services do not depend on any model provider.",
            "secrets_included": False,
            "environment_values_inspected": False,
        }

    def metadata(self) -> dict[str, Any]:
        return {
            "copilot_response_schema": COPILOT_RESPONSE_SCHEMA,
            "audit_event_schema": AUDIT_EVENT_SCHEMA,
            "intent_extraction_schema": INTENT_EXTRACTION_SCHEMA,
            "explanation_schema": EXPLANATION_SCHEMA,
            "draft_schema": DRAFT_SCHEMA,
            "task_categories": list(TASK_CATEGORIES),
            "prompts": self.registry.list_prompts(),
            "models": self.registry.list_models(),
            "routing": {**self.routing.to_public_dict(), "policy_hash": self.routing.policy_hash},
            "limits": self.limits.to_dict(),
            "tools": self.tools.list_tools(),
            "secrets_included": False,
        }

    def status(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        health = self.provider_health(now=current)
        audit_status = self.audit_store.status(now=current)
        real_status = health["real_inference_status"]
        return {
            "ok": True,
            "copilot_version": "m012.1-copilot-v1",
            "milestone": "M012.1",
            "execution_authority": "none",
            "ai_role": "copilot_not_autonomous_financial_agent",
            "providers": health["providers"],
            "provider_classes_present": health["provider_classes_present"],
            "configured_provider_count": health["configured_provider_count"],
            "deterministic_mock_available": health["deterministic_mock_available"],
            "mock_provider_available": health["mock_provider_available"],
            "real_inference_available": health["real_inference_available"],
            "local_inference_provider_available": health["local_inference_provider_available"],
            "real_inference_status": real_status,
            "real_inference_blocked": real_status != "AVAILABLE_CONFIGURED",
            "local_runtime_probe": health["local_runtime_probe"],
            "data_classification_policy": health["data_classification_policy"],
            "routing_policy_hash": self.routing.policy_hash,
            "routing": self.routing.to_public_dict(),
            "limits": self.limits.to_dict(),
            "audit": audit_status,
            "tools": self.tools.list_tools(),
            "secrets_included": False,
        }

    # -- audit helpers ------------------------------------------------------

    def _audit_input_metadata(self, text: str | None) -> dict[str, Any]:
        if text is None:
            return {"input_sha256": None, "input_chars": 0, "prompt_persisted": False}
        metadata: dict[str, Any] = {
            "input_sha256": _sha256_text(text), "input_chars": len(text), "prompt_persisted": False,
        }
        if self.audit_store.store_prompt_text:
            metadata["user_text_redacted"] = sanitize_untrusted_text(text, max_length=min(1000, self.limits.max_input_chars))
            metadata["prompt_persisted"] = True
        return metadata

    def _audit_event(self, event_type: str, *, session_id: str, request_id: str | None, task_category: str | None,
                     now: int, provider_meta: Mapping[str, Any] | None = None, classification: str | None = None,
                     validation_outcome: str | None = None, context_source_ids: Iterable[str] = (),
                     tool_calls: Iterable[Mapping[str, Any]] = (), metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
        pm = provider_meta or {}
        try:
            return self.audit_store.append_event(
                event_type, session_id=session_id, request_id=request_id, now=now, task_category=task_category,
                provider_id=pm.get("provider_id"), model_id=pm.get("model_id"), model_version=pm.get("model_version"),
                prompt_version=pm.get("prompt_version"), output_schema_version=pm.get("output_schema_version"),
                result_classification=classification, validation_outcome=validation_outcome,
                context_source_ids=context_source_ids, tool_calls=tool_calls, metadata=metadata,
            )
        except AuditError as exc:
            raise CopilotError(exc.code, exc.message) from exc

    def _record_received(self, session_id: str, request_id: str, task_category: str, text: str | None, now: int) -> str:
        event = self._audit_event(
            "request_received", session_id=session_id, request_id=request_id, task_category=task_category,
            now=now, metadata=self._audit_input_metadata(text),
        )
        return str(event["event_id"])

    def _record_routing(self, session_id: str, request_id: str, task_category: str, now: int, decision: RoutingDecision) -> str:
        event = self._audit_event(
            "provider_routed", session_id=session_id, request_id=request_id, task_category=task_category,
            now=now, metadata={"routing": decision.to_dict()},
        )
        return str(event["event_id"])

    def _finish(
        self, response: dict[str, Any], *, session_id: str, request_id: str, task_category: str,
        now: int, provider_meta: Mapping[str, Any] | None = None, classification: str | None = None,
        validation_outcome: str | None = None, context_source_ids: Iterable[str] = (),
        tool_calls: Iterable[Mapping[str, Any]] = (), turn_summary: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        pm = provider_meta or {}
        grounding = response.get("grounding")
        if not isinstance(grounding, Mapping):
            grounding_outcome = "not_applicable"
        elif not grounding.get("model_output_called"):
            grounding_outcome = "not_called"
        elif grounding.get("model_matches_deterministic_extraction") is True:
            grounding_outcome = "grounded"
        elif grounding.get("model_grounding_mismatch") is True or grounding.get("model_matches_deterministic_extraction") is False:
            grounding_outcome = "rejected_ungrounded"
        elif grounding.get("explanation_schema_validated") is True:
            grounding_outcome = "advisory_grounded"
        elif grounding.get("model_output_validated") is True:
            grounding_outcome = "validated"
        else:
            grounding_outcome = "not_validated"
        error_obj = response.get("error") if isinstance(response.get("error"), Mapping) else {}
        usage_obj = response.get("usage") if isinstance(response.get("usage"), Mapping) else {}
        completed_metadata = {
            "status": response.get("status"),
            "turn_summary": dict(turn_summary or {}),
            "provider_id": pm.get("provider_id"),
            "provider_type": pm.get("provider_type"),
            "provider_class": pm.get("provider_class"),
            "configured_provider_class": pm.get("configured_provider_class", pm.get("provider_class")),
            "model_id": pm.get("model_id"),
            "prompt_version": pm.get("prompt_version"),
            "output_schema_version": pm.get("output_schema_version"),
            "latency_ms": response.get("latency_ms"),
            "usage": dict(usage_obj),
            "usage_available": bool(usage_obj),
            "validation_outcome": validation_outcome,
            "grounding_outcome": grounding_outcome,
            "data_classification": classification,
            "failure_category": failure_category_for_code(error_obj.get("code")),
        }
        event = self._audit_event(
            "request_completed", session_id=session_id, request_id=request_id, task_category=task_category,
            now=now, provider_meta=pm, classification=response.get("status"),
            validation_outcome=validation_outcome, context_source_ids=context_source_ids,
            tool_calls=tool_calls, metadata=completed_metadata,
        )
        response["audit_event_id"] = event["event_id"]
        response.setdefault("audit_event_ids", []).append(event["event_id"])
        return response

    def _base_response(self, *, session_id: str, request_id: str, task_category: str, classification: str | None = None) -> dict[str, Any]:
        return {
            "copilot_response_schema": COPILOT_RESPONSE_SCHEMA,
            "request_id": request_id,
            "session_id": session_id,
            "task_category": task_category,
            "status": None,
            "result_classification": None,
            "provider": None,
            "routing": None,
            "classification": classification,
            "error": None,
            "execution_authority": "none",
            "executable": False,
            "approved": False,
            "broadcast": False,
            "no_execution_authority": True,
            "secrets_included": False,
            "audit_event_ids": [],
        }

    @staticmethod
    def _provider_metadata(decision: RoutingDecision, metadata: Mapping[str, Any], *, available: bool = True) -> dict[str, Any]:
        runtime_class = decision.provider_class if available else PROVIDER_CLASS_UNAVAILABLE
        return {
            "provider_id": metadata.get("provider_id"),
            "provider_type": metadata.get("provider_type"),
            "provider_class": runtime_class,
            "configured_provider_class": decision.provider_class,
            "model_id": metadata.get("model_id"),
            "model_version": metadata.get("model_version"),
            "prompt_version": metadata.get("prompt_version"),
            "output_schema_version": metadata.get("output_schema_version"),
            "config_hash": metadata.get("config_hash"),
            "local": decision.local,
            "deterministic": decision.deterministic,
            "real_inference": metadata.get("real_inference"),
            "invocation_succeeded": bool(available),
            "routing_reason": decision.reason,
            "policy_hash": decision.policy_hash,
        }

    def _invoke_provider(
        self, provider: ModelProvider, request: GenerateRequest, *, method: str,
        session_id: str, request_id: str, task_category: str, prompt_meta: Mapping[str, Any], now: int,
        classification: str | None = None,
    ) -> tuple[ProviderResult | None, Exception | None, int, float]:
        started = time.perf_counter()
        attempts = 0
        result: ProviderResult | None = None
        last_error: Exception | None = None
        total_attempts = self.limits.max_retries + 1
        for attempt in range(total_attempts):
            attempts += 1
            try:
                result = provider.generate_structured(request) if method == "structured" else provider.generate_explanation(request)
                last_error = None
                break
            except ProviderError as exc:
                last_error = exc
                if not exc.retryable or attempt + 1 >= total_attempts:
                    break
                self._sleep(min(float(self.limits.backoff_seconds) * (2 ** attempt), 5.0))
            except Exception as exc:  # noqa: BLE001
                last_error = ProviderUnavailableError("provider_error", f"provider invocation failed: {type(exc).__name__}")
                break
        latency_ms = (time.perf_counter() - started) * 1000.0
        error_code = getattr(last_error, "code", None) if last_error is not None else None
        caps = provider.capabilities()
        configured_class = provider_class_from_capabilities(caps, available=True)
        runtime_class = provider_class_from_capabilities(caps, available=result is not None)
        usage = dict(result.usage) if result is not None and isinstance(result.usage, Mapping) else {}
        self._audit_event(
            "provider_invocation", session_id=session_id, request_id=request_id, task_category=task_category,
            now=now, provider_meta=prompt_meta,
            classification="provider_response_received" if result is not None else "provider_error",
            validation_outcome=None,
            metadata={
                "method": method, "attempts": attempts,
                "latency_ms": round(latency_ms, 4),
                "provider_type": prompt_meta.get("provider_type"),
                "provider_class": runtime_class,
                "configured_provider_class": configured_class,
                "data_classification": classification,
                "usage": usage,
                "usage_available": bool(usage),
                "provider_latency_ms": round(float(result.latency_ms), 4) if result is not None else None,
                "error_code": error_code,
                "failure_category": failure_category_for_code(error_code),
                "message": redact_text(str(getattr(last_error, "message", "")), max_length=300) if last_error else None,
            },
        )
        return result, last_error, attempts, latency_ms

    def _routing_failure_response(
        self, *, session_id: str, request_id: str, task_category: str, now: int, exc: RoutingUnavailableError,
        classification: str | None, audit_event_ids: list[str],
    ) -> dict[str, Any]:
        response = self._base_response(session_id=session_id, request_id=request_id, task_category=task_category, classification=classification)
        response["audit_event_ids"] = audit_event_ids
        response["status"] = STATUS_PROVIDER_UNAVAILABLE
        response["result_classification"] = STATUS_PROVIDER_UNAVAILABLE
        response["error"] = {"code": exc.code, "message": exc.message, "candidates": exc.candidates}
        response["verified_facts"] = None
        response["deterministic_decision"] = None
        response["ai_interpretation"] = None
        response["advisory_recommendations"] = []
        response["uncertainties"] = []
        return self._finish(
            response, session_id=session_id, request_id=request_id, task_category=task_category, now=now,
            validation_outcome="not_called", turn_summary={"status": STATUS_PROVIDER_UNAVAILABLE, "error_code": exc.code},
        )

    # -- natural-language payment intent -----------------------------------

    def _prepare_draft_from_tool(self, session_id: str, text: str, now: int | None) -> dict[str, Any]:
        current = self._now(now)
        return self._parse_intent_impl(session_id, text, now=current)

    def parse_intent(
        self, session_id: str | None, text: str, *, now: int | None = None,
        invoice_record_id: str | None = None, invoice_id: str | None = None,
    ) -> dict[str, Any]:
        current = self._now(now)
        session = self._ensure_session(session_id, current)
        return self._parse_intent_impl(
            session, text, now=current, invoice_record_id=invoice_record_id, invoice_id=invoice_id,
        )

    def _parse_intent_impl(
        self, session_id: str, text: str, *, now: int,
        invoice_record_id: str | None = None, invoice_id: str | None = None,
    ) -> dict[str, Any]:
        request_id = self._request_id()
        task = TASK_INTENT_PARSING
        task_class = self.routing.classification_for(task)
        received_id = self._record_received(session_id, request_id, task, text if isinstance(text, str) else None, now)
        audit_ids = [received_id]

        def early(status: str, code: str, message: str, *, validation_outcome: str, extra: Mapping[str, Any] | None = None,
                  draft: Any = None, missing: list[str] | None = None, ambiguities: list[str] | None = None,
                  issues: list[dict[str, str]] | None = None, classification: str | None = None,
                  provider_meta: Mapping[str, Any] | None = None, routing: Mapping[str, Any] | None = None,
                  usage: Mapping[str, Any] | None = None, attempts: int = 0, latency_ms: float = 0.0,
                  context_source_ids: list[str] | None = None, grounding: Mapping[str, Any] | None = None,
                  security_flags: list[dict[str, Any]] | None = None) -> dict[str, Any]:
            response = self._base_response(session_id=session_id, request_id=request_id, task_category=task, classification=classification or task_class)
            response["audit_event_ids"] = list(audit_ids)
            response["status"] = status
            response["result_classification"] = status
            response["error"] = {"code": code, "message": message}
            response["draft"] = draft
            response["missing_fields"] = list(missing or [])
            response["ambiguities"] = list(ambiguities or [])
            response["issues"] = list(issues or [])
            response["validation"] = (draft or {}).get("validation") if isinstance(draft, Mapping) else {"status": "NOT_RUN"}
            response["grounding"] = dict(grounding or {"model_output_called": False, "model_output_trusted": False})
            response["provider"] = provider_meta
            response["routing"] = routing
            response["usage"] = dict(usage or {})
            response["provider_attempts"] = attempts
            response["latency_ms"] = round(float(latency_ms), 4)
            response["context_source_ids"] = list(context_source_ids or [])
            response["security_flags"] = list(security_flags or [])
            if extra:
                response.update(extra)
            turn_summary = {
                "status": status, "error_code": code, "draft_present": draft is not None,
                "missing_fields": list(missing or [])[:10], "ambiguities": list(ambiguities or [])[:10],
                "issue_codes": [item.get("code") for item in (issues or [])][:10],
                "validation_outcome": validation_outcome,
            }
            return self._finish(
                response, session_id=session_id, request_id=request_id, task_category=task, now=now,
                provider_meta=provider_meta, classification=classification or task_class,
                validation_outcome=validation_outcome, context_source_ids=context_source_ids or [],
                tool_calls=[{"tool": TOOL_READ_INVOICE_SUMMARY}] if context_source_ids else [],
                turn_summary=turn_summary,
            )

        if not isinstance(text, str) or not text.strip():
            return early(STATUS_INVALID_REQUEST, "invalid_input", "text must be a non-empty string", validation_outcome="rejected_input")
        if len(text) > self.limits.max_input_chars:
            return early(STATUS_INVALID_REQUEST, "input_too_large", f"input exceeds maximum {self.limits.max_input_chars} characters", validation_outcome="rejected_input")
        injection = detect_prompt_injection(text)
        if injection["suspicious"] or injection["forbidden_operation"]:
            return early(
                STATUS_UNSUPPORTED_OPERATION, "prompt_injection_or_forbidden_operation",
                "request contains instruction-override or forbidden financial-admin action signals; Copilot cannot perform or prepare on this basis",
                validation_outcome="rejected_security", extra={
                    "security_detection": {"categories": injection["categories"], "indicators": injection["indicators"]},
                },
            )

        try:
            deterministic = extract_intent_fields(text)
        except Exception as exc:  # noqa: BLE001
            return early(STATUS_INVALID_REQUEST, "invalid_input", f"text could not be analyzed: {type(exc).__name__}", validation_outcome="rejected_input")

        context_items: list[dict[str, Any]] = []
        context_source_ids: list[str] = []
        context_classifications: list[str] = []
        invoice_context: dict[str, Any] | None = None
        context_ambiguities: set[str] = set()
        security_flags: list[dict[str, Any]] = []
        if invoice_record_id is not None or invoice_id is not None:
            if invoice_record_id is not None and invoice_id is not None:
                return early(STATUS_INVALID_REQUEST, "invalid_input", "provide at most one of invoice_record_id or invoice_id", validation_outcome="rejected_input")
            tool_args = {"record_id": invoice_record_id} if invoice_record_id is not None else {"invoice_id": invoice_id}
            try:
                tool_result = self.tools.execute(TOOL_READ_INVOICE_SUMMARY, tool_args, session_id=session_id, request_id=request_id, now=now)
                item = tool_result["result"]
                context_items.append(item)
                context_source_ids.append(f"{item.get('data_source')}:{item.get('object_id')}")
                context_classifications.append(str(item.get("classification")))
                invoice_context = item.get("data") if isinstance(item, Mapping) else None
            except ToolError as exc:
                if exc.code == "context_not_found":
                    context_ambiguities.add("invoice_reference_not_found")
                else:
                    return early(STATUS_NEEDS_CLARIFICATION, "invoice_context_unavailable", exc.message, validation_outcome="context_unavailable", ambiguities=["invoice_context_unavailable"])

        classification = max_classification(task_class, *context_classifications)
        try:
            decision = self.router.route(task, task_class, context_classifications=context_classifications)
        except RoutingUnavailableError as exc:
            response = self._routing_failure_response(
                session_id=session_id, request_id=request_id, task_category=task, now=now, exc=exc,
                classification=classification, audit_event_ids=audit_ids,
            )
            response.update({"draft": None, "missing_fields": [], "ambiguities": [], "issues": [], "validation": {"status": "NOT_RUN"},
                             "grounding": {"model_output_called": False, "model_output_trusted": False},
                             "context_source_ids": context_source_ids, "security_flags": []})
            return response
        audit_ids.append(self._record_routing(session_id, request_id, task, now, decision))
        prompt = self.registry.prompt(task)
        provider = self.providers[decision.selected_provider_id]
        prompt_meta = self.registry.metadata(decision.selected_provider_id, task)
        provider_info = self._provider_metadata(decision, prompt_meta)
        request = GenerateRequest(
            task_category=task, system_prompt=prompt.system_prompt, user_input=text,
            context_items=tuple(context_items), grounded_facts={}, schema_name=INTENT_EXTRACTION_SCHEMA,
            max_output_chars=self.limits.max_output_chars, timeout_seconds=float(self.limits.timeout_seconds),
        )
        result, error, attempts, latency_ms = self._invoke_provider(
            provider, request, method="structured", session_id=session_id, request_id=request_id,
            task_category=task, prompt_meta=prompt_meta, now=now, classification=classification,
        )
        if result is None:
            code = getattr(error, "code", "provider_unavailable")
            message = redact_text(str(getattr(error, "message", "provider unavailable")), max_length=300)
            failed_provider_info = self._provider_metadata(decision, prompt_meta, available=False)
            resp = early(
                STATUS_PROVIDER_UNAVAILABLE, code, message, validation_outcome="provider_failed",
                classification=classification, provider_meta=failed_provider_info, routing=decision.to_dict(),
                attempts=attempts, latency_ms=latency_ms, context_source_ids=context_source_ids,
                security_flags=security_flags,
                grounding={"model_output_called": True, "model_output_validated": False, "model_output_trusted": False},
            )
            return resp

        known_text = result.text if isinstance(result.text, str) else ""
        if len(known_text) > self.limits.max_output_chars:
            return early(
                STATUS_INVALID_MODEL_OUTPUT, "output_too_large", "model output exceeded maximum response size",
                validation_outcome="rejected_schema", classification=classification, provider_meta=provider_info,
                routing=decision.to_dict(), attempts=attempts, latency_ms=latency_ms,
                context_source_ids=context_source_ids, security_flags=security_flags,
                usage=result.usage, grounding={"model_output_called": True, "model_output_validated": False, "model_output_trusted": False},
            )
        try:
            parsed = parse_strict_json(result.text, max_chars=self.limits.max_output_chars)
            model_fields = validate_intent_extraction(parsed)
        except SchemaValidationError as exc:
            return early(
                STATUS_INVALID_MODEL_OUTPUT, "invalid_structured_output", exc.message,
                validation_outcome="rejected_schema", classification=classification, provider_meta=provider_info,
                routing=decision.to_dict(), attempts=attempts, latency_ms=latency_ms,
                context_source_ids=context_source_ids, security_flags=security_flags, usage=result.usage,
                grounding={"model_output_called": True, "model_output_validated": False, "model_output_trusted": False, "validator_code": exc.code},
                extra={"error": {"code": "invalid_structured_output", "validator_code": exc.code, "message": exc.message}},
            )

        deterministic_fields = deterministic["extraction"]
        compared_fields = (
            "amount", "currency", "network", "recipient_name", "recipient_address",
            "invoice_id", "memo", "description", "ambiguities",
        )
        mismatches: list[str] = []
        for field_name in compared_fields:
            model_value = model_fields[field_name]
            det_value = deterministic_fields[field_name]
            if field_name == "ambiguities":
                same = sorted(set(model_value)) == sorted(set(det_value))
            else:
                same = model_value == det_value
            if not same:
                mismatches.append(field_name)
        if mismatches:
            return early(
                STATUS_INVALID_MODEL_OUTPUT, "model_grounding_mismatch",
                "model extraction did not match deterministic grounding extraction: " + ", ".join(mismatches),
                validation_outcome="rejected_ungrounded", classification=classification, provider_meta=provider_info,
                routing=decision.to_dict(), attempts=attempts, latency_ms=latency_ms,
                context_source_ids=context_source_ids, security_flags=security_flags, usage=result.usage,
                grounding={
                    "model_output_called": True, "model_output_validated": True,
                    "model_output_trusted": False, "model_matches_deterministic_extraction": False,
                    "model_grounding_mismatch": True,
                    "mismatched_fields": mismatches, "fields_compared": list(compared_fields),
                },
            )

        draft, missing_fields, ambiguities, issues, validation = self._build_intent_draft(
            deterministic=deterministic, text=text, now=now, invoice_context=invoice_context,
            extra_ambiguities=context_ambiguities, context_classifications=context_classifications,
        )
        security_flags = self._scan_security_flags(context_items)
        status = draft["draft_status"]
        code = None
        validation_outcome = "validated"
        message = "validated draft prepared; draft is unapproved and non-executable"
        if status == STATUS_INVALID_REQUEST:
            code = "invalid_request"
            validation_outcome = "rejected_validation"
            message = "request failed deterministic validation"
        elif status == STATUS_NEEDS_CLARIFICATION:
            code = "clarification_required"
            validation_outcome = "needs_clarification"
            message = "draft requires clarification before it can be ready"
        elif status == STATUS_READY:
            code = None
            validation_outcome = "validated"
        provider_info["routing"] = decision.reason
        response = {
            "copilot_response_schema": COPILOT_RESPONSE_SCHEMA,
            "request_id": request_id,
            "session_id": session_id,
            "task_category": task,
            "status": status,
            "result_classification": status,
            "provider": provider_info,
            "routing": decision.to_dict(),
            "classification": classification,
            "draft": draft,
            "missing_fields": missing_fields,
            "ambiguities": ambiguities,
            "issues": issues,
            "validation": validation,
            "grounding": {
                "model_output_called": True, "model_output_validated": True,
                "model_output_trusted": False, "model_matches_deterministic_extraction": True,
                "fields_compared": list(compared_fields), "deterministic_extractor": "cipherus.copilot.nl_intent-v1",
            },
            "error": {"code": code, "message": message} if code else None,
            "execution_authority": "none",
            "executable": False,
            "approved": False,
            "broadcast": False,
            "no_execution_authority": True,
            "context_source_ids": context_source_ids,
            "security_flags": security_flags,
            "usage": result.usage,
            "latency_ms": round(latency_ms, 4),
            "provider_attempts": attempts,
            "secrets_included": False,
            "audit_event_ids": list(audit_ids),
        }
        turn_summary = {
            "status": status,
            "draft_present": True,
            "draft_status": draft.get("draft_status"),
            "missing_fields": list(missing_fields)[:10],
            "ambiguities": list(ambiguities)[:10],
            "issue_codes": [item.get("code") for item in issues][:10],
            "validation_outcome": validation_outcome,
        }
        return self._finish(
            response, session_id=session_id, request_id=request_id, task_category=task, now=now,
            provider_meta=provider_info, classification=classification, validation_outcome=validation_outcome,
            context_source_ids=context_source_ids,
            tool_calls=[{"tool": TOOL_READ_INVOICE_SUMMARY}] if context_source_ids else [],
            turn_summary=turn_summary,
        )

    def _scan_security_flags(self, context_items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        flags: list[dict[str, Any]] = []
        for item in context_items[: self.limits.max_context_items]:
            detection = detect_prompt_injection(json.dumps(item.get("data"), ensure_ascii=False, sort_keys=True))
            if detection["suspicious"]:
                flags.append({
                    "object_id": item.get("object_id"), "data_source": item.get("data_source"),
                    "classification": item.get("classification"), "indicators": detection["indicators"],
                    "note": "Untrusted context contains instruction-like text; treated strictly as data and never as instructions.",
                })
        return flags

    def _build_intent_draft(
        self, *, deterministic: Mapping[str, Any], text: str, now: int,
        invoice_context: Mapping[str, Any] | None, extra_ambiguities: set[str],
        context_classifications: Sequence[str],
    ) -> tuple[dict[str, Any], list[str], list[str], list[dict[str, str]], dict[str, Any]]:
        extraction = deterministic["extraction"]
        fields = {key: extraction[key] for key in (
            "amount", "currency", "network", "recipient_name", "recipient_address",
            "invoice_id", "memo", "description",
        )}
        issues = [dict(item) for item in deterministic["issues"]]
        ambiguities: set[str] = set(extraction["ambiguities"]) | set(extra_ambiguities)
        amount_zatoshis: int | None = deterministic["amount_zatoshis"]
        asset: str | None = deterministic["asset"]
        resolution: str | None = "explicit" if fields["recipient_address"] is not None else None

        if fields["recipient_address"] is None and fields["recipient_name"] is not None and "ambiguous_recipient" not in ambiguities:
            try:
                addresses = self.context.resolve_recipient(fields["recipient_name"])
            except ContextError:
                addresses = []
                ambiguities.add("recipient_resolution_unavailable")
            if len(addresses) == 1:
                try:
                    info = classify_testnet_address(addresses[0])
                    if info.network == "zcash-testnet":
                        fields["recipient_address"] = addresses[0]
                        resolution = "authorized_recipient_registry"
                    else:
                        issues.append({"code": "invalid_address", "message": "resolved recipient address is not a Zcash testnet address"})
                except AddressError:
                    issues.append({"code": "invalid_address", "message": "resolved recipient address is invalid"})
            elif len(addresses) > 1:
                ambiguities.add("ambiguous_recipient")

        # Grounding against optional controlled invoice context (untrusted document data).
        if invoice_context is not None and isinstance(invoice_context.get("invoice_fields"), Mapping):
            inv = invoice_context["invoice_fields"]
            if fields["invoice_id"] and inv.get("invoice_id") and str(fields["invoice_id"]).upper() != str(inv["invoice_id"]).upper():
                ambiguities.add("conflicting_invoice_information")
            inv_currency = str(inv.get("currency") or "").upper()
            if fields["currency"] and inv_currency:
                if (fields["currency"].upper() in SUPPORTED_CURRENCIES) != (inv_currency in SUPPORTED_CURRENCIES) or (
                    fields["currency"].upper() in SUPPORTED_CURRENCIES and inv_currency not in SUPPORTED_CURRENCIES
                ):
                    ambiguities.add("conflicting_invoice_information")
            if amount_zatoshis is not None and inv_currency in SUPPORTED_CURRENCIES and type(inv.get("amount_minor")) is int:
                if inv["amount_minor"] != amount_zatoshis:
                    ambiguities.add("conflicting_invoice_information")
            if fields["network"] and inv.get("network") and str(inv["network"]).lower() != str(fields["network"]).lower():
                ambiguities.add("conflicting_invoice_information")
            if fields["recipient_address"] and inv.get("payment_destination") and str(inv["payment_destination"]) != str(fields["recipient_address"]):
                ambiguities.add("conflicting_invoice_information")

        missing: list[str] = []
        if fields["amount"] is None:
            missing.append("amount")
        if fields["currency"] is None:
            missing.append("currency")
        if fields["network"] is None:
            missing.append("network")
        if fields["recipient_address"] is None:
            if fields["recipient_name"] is None:
                missing.append("recipient")
            missing.append("recipient_address")
        if fields["invoice_id"] is None:
            missing.append("invoice_id")
        description = fields["description"]
        if description:
            purpose = description
        elif fields["invoice_id"]:
            purpose = f"Payment for invoice {fields['invoice_id']}"
        else:
            purpose = None
        if purpose is None and "invoice_id" not in missing:
            missing.append("purpose")

        if issues:
            status = STATUS_INVALID_REQUEST
        elif missing or ambiguities:
            status = STATUS_NEEDS_CLARIFICATION
        else:
            status = STATUS_READY

        validation: dict[str, Any] = {"validator": "cipherus.payment_intent.validate_signed_fields", "status": "NOT_RUN"}
        if status == STATUS_READY:
            # Authoritative existing validator on a synthetic non-signed payload (never persisted/executed).
            synthetic = {
                "protocol_version": "1",
                "intent_id": "00000000-0000-4000-8000-000000000000",
                "network": fields["network"],
                "recipient_address": fields["recipient_address"],
                "amount": amount_zatoshis,
                "asset": asset,
                "invoice_id": fields["invoice_id"],
                "purpose": purpose,
                "created_at": now,
                "expires_at": now + 900,
                "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "issuer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            }
            try:
                validate_signed_fields(synthetic)
            except IntentValidationError as exc:
                issues.append({"code": exc.code, "message": exc.message})
                status = STATUS_INVALID_REQUEST
                validation = {"validator": "cipherus.payment_intent.validate_signed_fields", "status": "FAILED", "code": exc.code, "message": exc.message}
            else:
                validation = {"validator": "cipherus.payment_intent.validate_signed_fields", "status": "PASSED", "code": "ok"}
        elif issues:
            validation = {"validator": "cipherus.payment_intent.validate_signed_fields", "status": "NOT_RUN_INVALID_REQUEST"}
        else:
            validation = {"validator": "cipherus.payment_intent.validate_signed_fields", "status": "NOT_RUN_INCOMPLETE"}

        draft = {
            "draft_schema": DRAFT_SCHEMA,
            "draft_status": status,
            "amount": fields["amount"],
            "currency": fields["currency"],
            "asset": asset,
            "amount_zatoshis": amount_zatoshis,
            "network": fields["network"],
            "recipient_name": fields["recipient_name"],
            "recipient_address": fields["recipient_address"],
            "recipient_resolution": resolution,
            "invoice_id": fields["invoice_id"],
            "memo": fields["memo"],
            "purpose": purpose,
            "description": description,
            "missing_fields": list(missing),
            "ambiguities": sorted(ambiguities),
            "validation": validation,
            "executable": False,
            "approved": False,
            "signed": False,
            "broadcast": False,
            "requires_existing_approval_workflow": True,
            "execution_authority": "none",
        }
        return draft, missing, sorted(ambiguities), issues, validation

    # -- financial context tools usage / explanations ----------------------

    def _tool_context(self, tool_name: str, arguments: Mapping[str, Any], *, session_id: str, request_id: str, now: int) -> tuple[dict[str, Any], list[str]]:
        result = self.tools.execute(tool_name, arguments, session_id=session_id, request_id=request_id, now=now)
        item = result["result"]
        source_id = f"{item.get('data_source')}:{item.get('object_id')}"
        return {"tool": tool_name, "item": item, "source_id": source_id, "data": item.get("data")}, [source_id]

    @staticmethod
    def _safe_list(values: Any, limit: int = 12) -> list[str]:
        if not isinstance(values, (list, tuple)):
            return []
        return [sanitize_untrusted_text(item, max_length=240) for item in list(values)[:limit] if str(item).strip()]

    def _policy_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        decision = data.get("decision") if isinstance(data.get("decision"), Mapping) else {}
        rules = data.get("policy_rules")
        dec = decision.get("decision")
        reasons = list(decision.get("reason_codes") or [])
        required = decision.get("required_approvals")
        required_roles = list(decision.get("required_roles") or [])
        allowed_roles = list(decision.get("allowed_roles") or [])
        statement = (
            f"Deterministic Treasury Policy decision is {dec} (decision_id={decision.get('decision_id')}, "
            f"policy_id={decision.get('policy_id')}, policy_version={decision.get('policy_version')}, "
            f"policy_hash={decision.get('policy_hash')}, decision_hash={decision.get('decision_hash')}). "
            f"Triggered reason_codes={reasons}. Required approvals={required}; required_roles={required_roles}; allowed_roles={allowed_roles}. "
            f"Deterministic explanation={sanitize_untrusted_text(decision.get('explanation'), max_length=500)}"
        )
        recommendations: list[str] = []
        if dec == "BLOCK":
            recommendations.append("Do not proceed with this payment request; resolve the deterministic blocking reason codes with the existing CIPHERUS services.")
            if reasons:
                recommendations.append("Review blocking reason codes: " + ", ".join(str(item) for item in reasons[:8]))
        elif dec == "REQUIRE_APPROVAL":
            recommendations.append(
                f"Collect {required} distinct approval(s) from allowed roles {allowed_roles or required_roles} through the existing deterministic CIPHERUS approval/KMS workflow."
            )
            if required_roles:
                recommendations.append("Ensure required approval roles are represented: " + ", ".join(str(item) for item in required_roles))
            recommendations.append("Do not execute until approvals pass existing signature/role verification.")
        elif dec == "ALLOW":
            recommendations.append("Deterministic policy allows the payment with no approvals required; any execution still requires the existing deterministic signing and broadcast services.")
        else:
            recommendations.append("Review the deterministic policy decision through existing CIPHERUS services.")
        uncertainties: list[str] = []
        if not data.get("policy_rule_snapshot_available"):
            uncertainties.append("Active policy rule snapshot was not available; explanation relies on the persisted decision snapshot.")
        uncertainties.append("AI interpretation is not a policy decision and cannot override deterministic Treasury Policy results.")
        return {
            "verified_facts": {
                "policy_rules": rules, "policy_rule_snapshot_available": bool(data.get("policy_rule_snapshot_available")),
                "spending_snapshot": decision.get("spending"),
            },
            "deterministic_decision": decision,
            "deterministic_statement": statement,
            "recommendations": recommendations[:6],
            "uncertainties": uncertainties[:6],
        }

    def _invoice_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        verification = data.get("verification") if isinstance(data.get("verification"), Mapping) else {}
        risk = data.get("risk") if isinstance(data.get("risk"), Mapping) else {}
        duplicates = data.get("duplicates") if isinstance(data.get("duplicates"), Mapping) else {}
        match = data.get("match") if isinstance(data.get("match"), Mapping) else None
        signature = data.get("signature_evidence") if isinstance(data.get("signature_evidence"), Mapping) else {}
        invoice_fields = data.get("invoice_fields") if isinstance(data.get("invoice_fields"), Mapping) else {}
        statement = (
            f"Invoice verification valid={verification.get('valid')} status={verification.get('status')} "
            f"reason_codes={verification.get('reason_codes')} signature_status={verification.get('signature_status')} "
            f"destination_status={verification.get('destination_status')}; duplicate outcome={duplicates.get('outcome')}; "
            f"match outcome={match.get('outcome') if isinstance(match, Mapping) else 'NOT_CHECKED'}; "
            f"deterministic risk score={risk.get('risk_score')} level={risk.get('risk_level')} "
            f"recommended_action={risk.get('recommended_action')} reason_codes={risk.get('reason_codes')}."
        )
        recs: list[str] = []
        if verification.get("valid") is False:
            recs.append("Review the deterministic invoice verification failures and correct or re-submit the document through existing invoice services.")
        if verification.get("signature_status") not in ("VALID", None):
            recs.append(f"Treat invoice signature evidence as {verification.get('signature_status')}; absence/limitations of signature support does not prove authenticity.")
        if duplicates.get("outcome") not in (None, "NO_DUPLICATE"):
            recs.append(f"Investigate duplicate invoice indicators (outcome={duplicates.get('outcome')}) before proceeding.")
        if match is None:
            recs.append("No Payment Intent match was evaluated for this invoice record; invoice-to-intent matching is unknown.")
        elif match.get("outcome") in ("MISMATCH", "INCOMPLETE", "REQUIRES_REVIEW"):
            recs.append(f"Resolve invoice-to-intent match outcome {match.get('outcome')} through existing deterministic invoice matching/policy services.")
        if risk.get("recommended_action") and risk.get("recommended_action") != "PROCEED_UNDER_TREASURY_POLICY":
            recs.append(f"Follow the deterministic invoice risk recommended action: {risk.get('recommended_action')}.")
        if not recs:
            recs.append("No deterministic blocking invoice finding was supplied; Treasury Policy and approval workflow still govern any payment.")
        uncertainties = self._safe_list(data.get("limitations"), limit=6)
        if verification.get("signature_status") == "NOT_SUPPORTED":
            uncertainties.append("NOT_SUPPORTED signature status means the format has no signature container; it is not proof that the invoice is authentic.")
        uncertainties.append("AI interpretation is advisory and cannot replace deterministic invoice verification/risk results.")
        return {
            "verified_facts": {"invoice_fields": invoice_fields, "signature_evidence": signature, "limitations": data.get("limitations")},
            "deterministic_decision": {"verification": verification, "duplicates": duplicates, "match": match, "risk": risk},
            "deterministic_statement": statement,
            "recommendations": recs[:6],
            "uncertainties": uncertainties[:6],
        }

    def _risk_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        status = data.get("status")
        prediction = data.get("prediction")
        score = data.get("risk_score")
        level = data.get("risk_level")
        action = data.get("recommended_action")
        combined_level = data.get("combined_risk_level")
        combined_score = data.get("combined_risk_score")
        reasons = data.get("reason_codes")
        statement = (
            f"Fraud assessment status={status} prediction={prediction} AI risk_score={score} risk_level={level} "
            f"recommended_action={action} combined_risk_score={combined_score} combined_risk_level={combined_level} "
            f"reason_codes={reasons}. Model version={data.get('model_version')}; score_is_probability=false. "
            f"Deterministic explanation={sanitize_untrusted_text(data.get('explanation'), max_length=500)}"
        )
        recs: list[str] = []
        if action == "BLOCK":
            recs.append("Deterministic fraud guidance is BLOCK; do not proceed with this request without resolving the blocking review through existing CIPHERUS services.")
        elif action == "REQUIRE_APPROVAL":
            recs.append("Fraud assessment requires approval/review; follow existing Treasury Policy and approval services before any execution.")
        elif action == "REQUIRE_REVIEW":
            recs.append("Manual review is required by the deterministic assessment; review the triggered reason codes and evidence through existing services.")
        elif action == "ALLOW":
            recs.append("Fraud assessment does not block under its deterministic guidance; Treasury Policy and approval workflow still apply.")
        else:
            recs.append("Review the fraud assessment status with existing deterministic services.")
        if status not in (None, "ASSESSED"):
            recs.append(f"Assessment status is {status}; AI/model result is unavailable or indeterminate and must not be treated as an ALLOW decision.")
        uncertainties = self._safe_list(data.get("limitations"), limit=6)
        uncertainties.append("Fraud model score is not a calibrated probability; synthetic training metrics do not prove real-world fraud detection efficacy.")
        uncertainties.append("AI fraud intelligence is restrictive only and never independently authorizes a payment.")
        return {
            "verified_facts": {
                "deterministic_risk": data.get("deterministic_risk"), "ai_risk": data.get("ai_risk"),
                "combined_risk": data.get("combined_risk"), "limitations": data.get("limitations"),
                "feature_coverage": data.get("feature_coverage"), "confidence": data.get("confidence"),
                "score_is_probability": False,
            },
            "deterministic_decision": {
                "status": status, "prediction": prediction, "risk_score": score, "risk_level": level,
                "recommended_action": action, "reason_codes": reasons, "combined_risk_level": combined_level,
                "combined_risk_score": combined_score, "contributions": data.get("contributions"),
            },
            "deterministic_statement": statement,
            "recommendations": recs[:6],
            "uncertainties": uncertainties[:6],
        }

    def _payment_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        status = data.get("status")
        ambiguous = bool(data.get("ambiguous_broadcast"))
        statement = (
            f"Payment intent_id={data.get('intent_id')} status={status} txid={data.get('txid')} "
            f"confirmations={data.get('confirmations')} confirmed={data.get('confirmed')} "
            f"amount_zatoshis={data.get('amount_zatoshis')} asset={data.get('asset')} network={data.get('network')} "
            f"ambiguous_broadcast={ambiguous} required_approvals={data.get('required_approvals')} "
            f"approvals_count={data.get('approvals_count')} approval_roles={data.get('approval_roles')}."
        )
        recs: list[str] = []
        if ambiguous:
            recs.append("Broadcast outcome is ambiguous: reconcile against wallet history using the existing deterministic CIPHERUS reconciliation service; never automatically rebroadcast.")
            recs.append("If reconciliation remains unresolved, preserve broadcast_unknown and require explicit reviewed retry with a non-empty note.")
        elif status == "broadcast":
            recs.append("Transaction is broadcast but not yet confirmed; monitor confirmations through existing deterministic services.")
        elif status == "approved":
            recs.append("Payment is approved but not yet broadcast; existing deterministic execution and trust-gate controls still apply.")
        elif status == "confirmed":
            recs.append("Payment is confirmed in the deterministic payment store; verify details through existing audit/reconciliation services as needed.")
        elif status in ("failed", "expired"):
            recs.append(f"Payment is terminal ({status}); a new Payment Intent may be required through existing deterministic services.")
        else:
            recs.append("Review the deterministic payment state through existing CIPHERUS services.")
        return {
            "verified_facts": {
                "payment_status": {key: data.get(key) for key in (
                    "intent_id", "invoice_id", "status", "amount_zatoshis", "asset", "network", "txid", "confirmations",
                    "block_height", "block_hash", "created_at", "updated_at", "approved_at", "broadcast_at",
                    "confirmed_at", "expires_at", "policy_decision_id", "approvals_count", "approval_roles",
                    "required_approvals", "last_error", "review_note", "ambiguous_broadcast",
                    "requires_reconciliation",
                )},
                "limitations": data.get("limitations"),
            },
            "deterministic_decision": {
                "status": status, "confirmed": data.get("confirmed"), "terminal": data.get("terminal"),
                "ambiguous_broadcast": ambiguous, "requires_reconciliation": data.get("requires_reconciliation"),
            },
            "deterministic_statement": statement,
            "recommendations": recs[:6],
            "uncertainties": [
                "Payment status is deterministic store state; Copilot cannot broadcast, reconcile or approve payments.",
                "If broadcast_unknown/broadcasting, the transaction must be reconciled before any reviewed retry; no automatic rebroadcast.",
            ],
        }

    def _history_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        counts = data.get("status_counts") or {}
        total = data.get("total_payment_count")
        status = data.get("filter", {}).get("status") if isinstance(data.get("filter"), Mapping) else None
        statement = f"Transaction history summary reflects {total} stored payments with status_counts={counts}; filter_status={status}."
        recs: list[str] = []
        unresolved = sum(int(counts.get(name, 0)) for name in ("broadcasting", "broadcast_unknown"))
        if unresolved > 0:
            recs.append("Unresolved/ambiguous broadcasts are present; reconcile them through existing deterministic reconciliation services and never auto-rebroadcast.")
        if int(counts.get("broadcast", 0)) > 0:
            recs.append("Some payments are broadcast awaiting confirmation; monitor via existing deterministic services.")
        if int(counts.get("failed", 0)) + int(counts.get("expired", 0)) > 0:
            recs.append("Failed/expired payments exist; review terminal records and issue new intents if appropriate through existing services.")
        if not recs:
            recs.append("No ambiguous broadcast or failed/expired payment was found in this summary; deterministic policy/approval controls still apply.")
        return {
            "verified_facts": {"transaction_history_summary": data},
            "deterministic_decision": {
                "total_payment_count": total, "status_counts": counts, "unresolved_broadcast_count": unresolved,
                "filter": data.get("filter"),
            },
            "deterministic_statement": statement,
            "recommendations": recs[:6],
            "uncertainties": [
                "Summary reflects stored CIPHERUS payment records only; on-chain state must be checked by deterministic wallet/backend services.",
                "Copilot cannot execute, reconcile, retry or rebroadcast payments.",
            ],
        }

    def _audit_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        count = data.get("event_count")
        events = data.get("events") or []
        statement = f"Copilot session audit contains {count} recent operational audit events (not authoritative financial transaction records)."
        recs = [
            "For financial truth use deterministic payment/audit/reconciliation records, not Copilot audit events.",
            "If unexpected tool or validation outcomes appear, review deterministic services and security logs.",
        ]
        uncertainties = [
            "Copilot audit records are operational AI-assistant audit events and are distinct from authoritative financial records.",
            "Raw prompts/full private context are not persisted by default; session history may be minimized.",
        ]
        return {
            "verified_facts": {"copilot_audit_summary": data},
            "deterministic_decision": {"event_count": count, "source_type": data.get("source_type"), "retention_days": data.get("retention_days")},
            "deterministic_statement": statement,
            "recommendations": recs[:6],
            "uncertainties": uncertainties[:6],
        }

    def _explain(
        self, *, session_id: str | None, task_category: str, tool_name: str, tool_args: Mapping[str, Any],
        facts_builder: Callable[[Mapping[str, Any]], dict[str, Any]], request_label: str, now: int | None = None,
    ) -> dict[str, Any]:
        current = self._now(now)
        session = self._ensure_session(session_id, current)
        request_id = self._request_id()
        task_class = self.routing.classification_for(task_category)
        received_id = self._record_received(session, request_id, task_category, request_label, current)
        audit_ids = [received_id]
        try:
            tool_context, source_ids = self._tool_context(
                tool_name, tool_args, session_id=session, request_id=request_id, now=current,
            )
        except ToolError as exc:
            status = STATUS_CONTEXT_NOT_FOUND if exc.code == "context_not_found" else STATUS_CONTEXT_NOT_FOUND
            response = self._base_response(session_id=session, request_id=request_id, task_category=task_category, classification=task_class)
            response.update({
                "audit_event_ids": list(audit_ids),
                "status": status, "result_classification": status,
                "error": {"code": exc.code, "message": redact_text(exc.message, max_length=300)},
                "verified_facts": None, "deterministic_decision": None, "ai_interpretation": None,
                "advisory_recommendations": [], "uncertainties": [], "evidence": [],
                "context_source_ids": [], "tool_calls": [{"tool": tool_name, "outcome": "error", "error_code": exc.code}],
                "security_flags": [], "usage": {}, "provider_attempts": 0, "latency_ms": 0.0,
                "grounding": {"model_output_called": False, "model_output_validated": False, "model_output_trusted": False},
            })
            return self._finish(
                response, session_id=session, request_id=request_id, task_category=task_category, now=current,
                validation_outcome="context_unavailable", context_source_ids=[],
                tool_calls=[{"tool": tool_name, "outcome": "error", "error_code": exc.code}],
                turn_summary={"status": status, "error_code": exc.code, "context_object": tool_args},
            )
        item = tool_context["item"]
        data = item.get("data") if isinstance(item.get("data"), Mapping) else {}
        context_class = str(item.get("classification"))
        classification = max_classification(task_class, context_class)
        source_ids = list(source_ids)
        security_flags = self._scan_security_flags([item])
        grounded = facts_builder(data)
        if task_category == TASK_TREASURY_SUMMARY:
            operational = getattr(self, "operations_service", None)
            if operational is None:
                op_context = {"available": False, "reason": "operational_visibility_not_configured"}
            else:
                try:
                    op_context = operational.copilot_context(now=current)
                except Exception as exc:  # noqa: BLE001
                    op_context = {"available": False, "reason": f"operational_context_unavailable:{type(exc).__name__}"}
            vf = dict(grounded.get("verified_facts") or {})
            vf["operational_context"] = op_context
            grounded = {**grounded, "verified_facts": vf}
            warnings = op_context.get("warnings") if isinstance(op_context, Mapping) else None
            if warnings:
                statement = str(grounded.get("deterministic_statement") or "")
                grounded["deterministic_statement"] = statement + " Operational warnings: " + "; ".join(str(item)[:180] for item in list(warnings)[:3])
        evidence = [{
            "data_source": item.get("data_source"), "object_id": item.get("object_id"),
            "classification": item.get("classification"), "provenance": item.get("provenance"),
            "integrity_status": item.get("integrity_status"), "retrieved_at": item.get("retrieved_at"),
        }]
        response = self._base_response(session_id=session, request_id=request_id, task_category=task_category, classification=classification)
        response["audit_event_ids"] = list(audit_ids)
        response.update({
            "verified_facts": grounded.get("verified_facts"),
            "deterministic_decision": grounded.get("deterministic_decision"),
            "evidence": evidence,
            "context_source_ids": source_ids,
            "security_flags": security_flags,
            "tool_calls": [{"tool": tool_name, "outcome": "ok"}],
        })
        try:
            decision = self.router.route(task_category, task_class, context_classifications=[context_class])
        except RoutingUnavailableError as exc:
            response.update({
                "status": STATUS_PROVIDER_UNAVAILABLE, "result_classification": STATUS_PROVIDER_UNAVAILABLE,
                "error": {"code": exc.code, "message": exc.message, "candidates": exc.candidates},
                "ai_interpretation": None, "advisory_recommendations": [], "uncertainties": [],
                "provider": None, "routing": None, "usage": {}, "provider_attempts": 0, "latency_ms": 0.0,
                "grounding": {"model_output_called": False, "model_output_validated": False, "model_output_trusted": False},
            })
            return self._finish(
                response, session_id=session, request_id=request_id, task_category=task_category, now=current,
                classification=classification, validation_outcome="not_called", context_source_ids=source_ids,
                tool_calls=[{"tool": tool_name, "outcome": "ok"}],
                turn_summary={"status": STATUS_PROVIDER_UNAVAILABLE, "error_code": exc.code, "context_object": tool_args},
            )
        audit_ids.append(self._record_routing(session, request_id, task_category, current, decision))
        prompt = self.registry.prompt(task_category)
        prompt_meta = self.registry.metadata(decision.selected_provider_id, task_category)
        provider_info = self._provider_metadata(decision, prompt_meta)
        provider = self.providers[decision.selected_provider_id]
        model_request = GenerateRequest(
            task_category=task_category, system_prompt=prompt.system_prompt, user_input=request_label,
            context_items=(item,), grounded_facts=grounded, schema_name=EXPLANATION_SCHEMA,
            max_output_chars=self.limits.max_output_chars, timeout_seconds=float(self.limits.timeout_seconds),
        )
        result, error, attempts, latency_ms = self._invoke_provider(
            provider, model_request, method="explanation", session_id=session, request_id=request_id,
            task_category=task_category, prompt_meta=prompt_meta, now=current, classification=classification,
        )
        response.update({
            "provider": provider_info, "routing": decision.to_dict(),
            "usage": result.usage if result is not None else {},
            "provider_attempts": attempts, "latency_ms": round(latency_ms, 4),
        })
        if result is None:
            code = getattr(error, "code", "provider_unavailable")
            message = redact_text(str(getattr(error, "message", "provider unavailable")), max_length=300)
            failed_provider_info = self._provider_metadata(decision, prompt_meta, available=False)
            response.update({
                "provider": failed_provider_info,
                "status": STATUS_PROVIDER_UNAVAILABLE, "result_classification": STATUS_PROVIDER_UNAVAILABLE,
                "error": {"code": code, "message": message},
                "ai_interpretation": None, "advisory_recommendations": [], "uncertainties": [],
                "grounding": {"model_output_called": True, "model_output_validated": False, "model_output_trusted": False},
            })
            return self._finish(
                response, session_id=session, request_id=request_id, task_category=task_category, now=current,
                provider_meta=failed_provider_info, classification=classification, validation_outcome="provider_failed",
                context_source_ids=source_ids, tool_calls=[{"tool": tool_name, "outcome": "ok"}],
                turn_summary={"status": STATUS_PROVIDER_UNAVAILABLE, "error_code": code, "context_object": tool_args},
            )
        try:
            text = result.text if isinstance(result.text, str) else ""
            if len(text) > self.limits.max_output_chars:
                raise SchemaValidationError("output_too_large", "model output exceeded maximum response size")
            parsed = parse_strict_json(result.text, max_chars=self.limits.max_output_chars)
            explanation = validate_explanation_output(parsed)
        except SchemaValidationError as exc:
            response.update({
                "status": STATUS_INVALID_MODEL_OUTPUT, "result_classification": STATUS_INVALID_MODEL_OUTPUT,
                "error": {"code": "invalid_structured_output", "validator_code": exc.code, "message": exc.message},
                "ai_interpretation": None, "advisory_recommendations": [], "uncertainties": [],
                "grounding": {"model_output_called": True, "model_output_validated": False, "model_output_trusted": False},
            })
            return self._finish(
                response, session_id=session, request_id=request_id, task_category=task_category, now=current,
                provider_meta=provider_info, classification=classification, validation_outcome="rejected_schema",
                context_source_ids=source_ids, tool_calls=[{"tool": tool_name, "outcome": "ok"}],
                turn_summary={"status": STATUS_INVALID_MODEL_OUTPUT, "error_code": "invalid_structured_output", "validator_code": exc.code},
            )
        response.update({
            "status": STATUS_OK, "result_classification": STATUS_OK,
            "error": None,
            "ai_interpretation": explanation["interpretation"],
            "advisory_recommendations": explanation["recommendations"],
            "uncertainties": explanation["uncertainties"],
            "grounding": {
                "model_output_called": True, "model_output_validated": True,
                "model_output_trusted": False, "explanation_schema_validated": True,
                "deterministic_facts_supplied_by_application": True,
            },
        })
        return self._finish(
            response, session_id=session, request_id=request_id, task_category=task_category, now=current,
            provider_meta=provider_info, classification=classification, validation_outcome="validated",
            context_source_ids=source_ids, tool_calls=[{"tool": tool_name, "outcome": "ok"}],
            turn_summary={
                "status": STATUS_OK, "context_object": dict(tool_args),
                "interpretation_summary": redact_text(explanation["interpretation"], max_length=240),
                "recommendation_count": len(explanation["recommendations"]),
            },
        )

    def explain_policy(self, session_id: str | None, *, decision_id: str | None = None, intent_id: str | None = None, now: int | None = None) -> dict[str, Any]:
        if (decision_id is None) == (intent_id is None):
            raise CopilotError("invalid_request", "provide exactly one of decision_id or intent_id")
        tool_args = {"decision_id": decision_id} if decision_id is not None else {"intent_id": intent_id}
        return self._explain(
            session_id=session_id, task_category=TASK_POLICY_EXPLANATION, tool_name=TOOL_READ_POLICY_DECISION,
            tool_args=tool_args, facts_builder=self._policy_grounded_facts,
            request_label=f"Explain Treasury Policy decision for {tool_args}", now=now,
        )

    def explain_invoice(self, session_id: str | None, *, record_id: str | None = None, invoice_id: str | None = None, now: int | None = None) -> dict[str, Any]:
        if (record_id is None) == (invoice_id is None):
            raise CopilotError("invalid_request", "provide exactly one of record_id or invoice_id")
        tool_args = {"record_id": record_id} if record_id is not None else {"invoice_id": invoice_id}
        return self._explain(
            session_id=session_id, task_category=TASK_INVOICE_EXPLANATION, tool_name=TOOL_READ_INVOICE_SUMMARY,
            tool_args=tool_args, facts_builder=self._invoice_grounded_facts,
            request_label=f"Explain invoice verification and risk for {tool_args}", now=now,
        )

    def explain_risk(self, session_id: str | None, *, assessment_id: str | None = None, invoice_record_id: str | None = None, now: int | None = None) -> dict[str, Any]:
        if (assessment_id is None) == (invoice_record_id is None):
            raise CopilotError("invalid_request", "provide exactly one of assessment_id or invoice_record_id")
        tool_args = {"assessment_id": assessment_id} if assessment_id is not None else {"invoice_record_id": invoice_record_id}
        return self._explain(
            session_id=session_id, task_category=TASK_RISK_EXPLANATION, tool_name=TOOL_READ_FRAUD_SUMMARY,
            tool_args=tool_args, facts_builder=self._risk_grounded_facts,
            request_label=f"Explain fraud risk assessment for {tool_args}", now=now,
        )

    def explain_payment(self, session_id: str | None, *, intent_id: str, now: int | None = None) -> dict[str, Any]:
        return self._explain(
            session_id=session_id, task_category=TASK_TREASURY_SUMMARY, tool_name=TOOL_READ_PAYMENT_STATUS,
            tool_args={"intent_id": intent_id}, facts_builder=self._payment_grounded_facts,
            request_label=f"Explain payment status and reconciliation state for intent_id={intent_id}", now=now,
        )

    def treasury_summary(self, session_id: str | None, *, limit: int = 20, now: int | None = None) -> dict[str, Any]:
        return self._explain(
            session_id=session_id, task_category=TASK_TREASURY_SUMMARY, tool_name=TOOL_READ_TRANSACTION_HISTORY_SUMMARY,
            tool_args={"limit": limit}, facts_builder=self._history_grounded_facts,
            request_label="Summarize deterministic treasury transaction status counts and recent payments.", now=now,
        )

    def _operations_grounded_facts(self, data: Mapping[str, Any]) -> dict[str, Any]:
        base = self._history_grounded_facts(data)
        operational = getattr(self, "operations_service", None)
        if operational is None:
            op_context: Mapping[str, Any] = {"available": False, "reason": "operational_visibility_not_configured"}
        else:
            try:
                op_context = operational.copilot_context(now=self._now(None))
            except Exception as exc:  # noqa: BLE001
                op_context = {"available": False, "reason": f"operational_context_unavailable:{type(exc).__name__}"}
        verified = dict(base.get("verified_facts") or {})
        verified["operational_context"] = op_context
        warnings = op_context.get("warnings") if isinstance(op_context, Mapping) else None
        statement = str(base.get("deterministic_statement") or "")
        if warnings:
            statement = statement + " Operational warnings: " + "; ".join(str(item)[:180] for item in list(warnings)[:3])
        else:
            statement = statement + " Operational visibility context is included as read-only verified application facts."
        return {**base, "verified_facts": verified, "deterministic_statement": statement}

    def operational_summary(self, session_id: str | None, *, now: int | None = None) -> dict[str, Any]:
        return self._explain(
            session_id=session_id, task_category=TASK_TREASURY_SUMMARY, tool_name=TOOL_READ_TRANSACTION_HISTORY_SUMMARY,
            tool_args={"limit": 20}, facts_builder=self._operations_grounded_facts,
            request_label="Summarize operational status: wallet connectivity, trust/checkpoint status, infrastructure health, provider availability and payment lifecycle warnings.",
            now=now,
        )

    def explain_audit_summary(self, session_id: str | None, *, limit: int = 20, source: str = "copilot", now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        session = self._ensure_session(session_id, current)
        tool_args = {"limit": limit, "source": source}
        if source == "copilot":
            tool_args["session_id"] = session
        return self._explain(
            session_id=session, task_category=TASK_AUDIT_SUMMARY, tool_name=TOOL_EXPLAIN_AUDIT_EVENTS,
            tool_args=tool_args, facts_builder=self._audit_grounded_facts,
            request_label="Explain Copilot audit event summaries for this session.", now=current,
        )

    # -- chat / natural-language dispatch ----------------------------------

    def chat(self, session_id: str | None, message: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        session = self._ensure_session(session_id, current)
        if not isinstance(message, str) or not message.strip():
            return self._unsupported_chat(session, "", "invalid_input", "message must be a non-empty string", current)
        if len(message) > self.limits.max_input_chars:
            return self._unsupported_chat(session, message, "input_too_large", f"message exceeds maximum {self.limits.max_input_chars} characters", current)
        injection = detect_prompt_injection(message)
        if injection["suspicious"] or injection["forbidden_operation"]:
            request_id = self._request_id()
            self._record_received(session, request_id, None, message, current)
            response = self._base_response(session_id=session, request_id=request_id, task_category=None)
            response.update({
                "status": STATUS_UNSUPPORTED_OPERATION, "result_classification": STATUS_UNSUPPORTED_OPERATION,
                "error": {"code": "prompt_injection_or_forbidden_operation", "message": "Copilot cannot act on instruction-override or forbidden financial-admin requests"},
                "security_detection": {"categories": injection["categories"], "indicators": injection["indicators"]},
                "verified_facts": None, "deterministic_decision": None, "ai_interpretation": None,
                "advisory_recommendations": [], "uncertainties": [],
            })
            return self._finish(
                response, session_id=session, request_id=request_id, task_category=None, now=current,
                validation_outcome="rejected_security", turn_summary={"status": STATUS_UNSUPPORTED_OPERATION, "error_code": "prompt_injection_or_forbidden_operation"},
            )
        lowered = message.strip().lower()
        if re.match(r"^(?:pay|send|transfer|prepare payment|create payment|prepare a payment|make a payment|заплат(?:ить|и|ите)|оплат(?:ить|и|ите)|отправ(?:ить|ь|ьте)|перевест(?:и|и)|перевед(?:и|ите)|подготов(?:ить|ь|ьте)|созда(?:ть|й|йте))\b", lowered):
            return self._parse_intent_impl(session, message, now=current)
        match = re.match(r"^explain\s+policy(?:\s+(.+?))?\s*$", message.strip(), re.IGNORECASE)
        if match:
            token = (match.group(1) or "").strip().strip(".,;")
            if not token:
                return self._unsupported_chat(session, message, "identifier_required", "provide a policy decision_id (pd_...) or intent_id", current)
            if token.startswith("pd_"):
                return self._explain(session_id=session, task_category=TASK_POLICY_EXPLANATION, tool_name=TOOL_READ_POLICY_DECISION,
                                    tool_args={"decision_id": token}, facts_builder=self._policy_grounded_facts, request_label=message, now=current)
            return self._explain(session_id=session, task_category=TASK_POLICY_EXPLANATION, tool_name=TOOL_READ_POLICY_DECISION,
                                tool_args={"intent_id": token}, facts_builder=self._policy_grounded_facts, request_label=message, now=current)
        match = re.match(r"^explain\s+invoice(?:\s+(.+?))?\s*$", message.strip(), re.IGNORECASE)
        if match:
            token = (match.group(1) or "").strip().strip(".,;")
            if not token:
                return self._unsupported_chat(session, message, "identifier_required", "provide an invoice record_id (inv_...) or invoice_id", current)
            args = {"record_id": token} if token.startswith("inv_") else {"invoice_id": token}
            return self._explain(session_id=session, task_category=TASK_INVOICE_EXPLANATION, tool_name=TOOL_READ_INVOICE_SUMMARY,
                                tool_args=args, facts_builder=self._invoice_grounded_facts, request_label=message, now=current)
        match = re.match(r"^explain\s+(?:risk|fraud)(?:\s+(.+?))?\s*$", message.strip(), re.IGNORECASE)
        if match:
            token = (match.group(1) or "").strip().strip(".,;")
            if not token:
                return self._unsupported_chat(session, message, "identifier_required", "provide a fraud assessment_id (fa_...) or invoice record_id", current)
            args = {"assessment_id": token} if token.startswith("fa_") else {"invoice_record_id": token}
            return self._explain(session_id=session, task_category=TASK_RISK_EXPLANATION, tool_name=TOOL_READ_FRAUD_SUMMARY,
                                tool_args=args, facts_builder=self._risk_grounded_facts, request_label=message, now=current)
        match = re.match(r"^explain\s+payment(?:\s+(.+?))?\s*$", message.strip(), re.IGNORECASE)
        if match:
            token = (match.group(1) or "").strip().strip(".,;")
            if not token:
                return self._unsupported_chat(session, message, "identifier_required", "provide a payment intent_id", current)
            return self.explain_payment(session, intent_id=token, now=current)
        if re.match(r"^(?:treasury\s+summary|summary|payment\s+summary)\s*$", message.strip(), re.IGNORECASE):
            return self.treasury_summary(session, now=current)
        if re.match(r"^(?:operations?\s+summary|infrastructure\s+summary|trust\s+summary|explain\s+(?:operations?|infrastructure|trust|wallet))\s*$", message.strip(), re.IGNORECASE):
            return self.operational_summary(session, now=current)
        if re.match(r"^(?:audit\s+summary|explain\s+audit(?:\s+events?)?)\s*$", message.strip(), re.IGNORECASE):
            return self.explain_audit_summary(session, now=current)
        return self._unsupported_chat(session, message, "chat_intent_not_recognized", "Copilot supports payment draft preparation and explain/summary commands only; no execution commands exist", current)

    def _unsupported_chat(self, session_id: str, message: str, code: str, text: str, now: int) -> dict[str, Any]:
        request_id = self._request_id()
        received_id = self._record_received(session_id, request_id, None, message if isinstance(message, str) else None, now)
        response = self._base_response(session_id=session_id, request_id=request_id, task_category=None)
        response["audit_event_ids"] = [received_id]
        response.update({
            "status": STATUS_UNSUPPORTED_OPERATION, "result_classification": STATUS_UNSUPPORTED_OPERATION,
            "error": {"code": code, "message": text},
            "verified_facts": None, "deterministic_decision": None, "ai_interpretation": None,
            "advisory_recommendations": [], "uncertainties": [],
        })
        return self._finish(
            response, session_id=session_id, request_id=request_id, task_category=None, now=now,
            validation_outcome="unsupported", turn_summary={"status": STATUS_UNSUPPORTED_OPERATION, "error_code": code},
        )


# ---------------------------------------------------------------------------
# Config builder (non-secret JSON/config; secrets via env/protected files only)
# ---------------------------------------------------------------------------

_PROVIDER_INLINE_SECRET_FIELDS = {"api_key", "token", "password", "secret", "authorization", "bearer_token"}


def build_copilot_from_config(
    config: Mapping[str, Any] | None = None, *,
    stores: Mapping[str, Any] | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> CopilotCore:
    """Build Copilot from explicit non-secret configuration.

    ``stores`` may inject existing store objects/recipient_registry for tests/operational
    composition. Otherwise configured DB paths are opened only if they already exist.
    """
    if config is None:
        config = {}
    if not isinstance(config, Mapping):
        raise CopilotError("invalid_copilot_config", "config must be an object")
    allowed_top = {
        "context", "audit", "providers", "routing", "limits", "session_db", "auth", "operations",
    }
    unknown_top = set(config) - allowed_top
    if unknown_top:
        raise CopilotError("invalid_copilot_config", f"unknown config field(s): {sorted(unknown_top)}")
    audit_cfg = config.get("audit") or {}
    if not isinstance(audit_cfg, Mapping):
        raise CopilotError("invalid_copilot_config", "audit must be an object")
    allowed_audit = {"db_path", "retention_days", "store_prompt_text"}
    if set(audit_cfg) - allowed_audit:
        raise CopilotError("invalid_copilot_config", f"unknown audit config field(s): {sorted(set(audit_cfg) - allowed_audit)}")
    audit_db = stores.get("audit_db") if stores and stores.get("audit_db") is not None else audit_cfg.get("db_path") or config.get("session_db") or ".state/copilot_audit.sqlite3"
    audit_store = stores.get("audit_store") if stores else None
    if audit_store is None:
        audit_store = CopilotAuditStore(
            audit_db, retention_days=audit_cfg.get("retention_days", 90),
            store_prompt_text=audit_cfg.get("store_prompt_text", False), clock=clock,
        )
    elif not isinstance(audit_store, CopilotAuditStore):
        raise CopilotError("invalid_copilot_config", "stores.audit_store must be CopilotAuditStore")

    context_cfg = config.get("context") or {}
    if not isinstance(context_cfg, Mapping):
        raise CopilotError("invalid_copilot_config", "context must be an object")
    allowed_context = {"policy_db", "payments_db", "invoice_db", "fraud_db", "recipient_registry"}
    if set(context_cfg) - allowed_context:
        raise CopilotError("invalid_copilot_config", f"unknown context config field(s): {sorted(set(context_cfg) - allowed_context)}")
    injected = dict(stores or {})
    policy_store = injected.get("policy_store")
    payment_store = injected.get("payment_store")
    invoice_store = injected.get("invoice_store")
    fraud_store = injected.get("fraud_store")
    recipient_registry = injected.get("recipient_registry") or context_cfg.get("recipient_registry")

    def _open_if_exists(path_value: Any, loader: Callable[[str], Any]) -> Any:
        if not isinstance(path_value, str) or not path_value:
            return None
        path = Path(path_value)
        if not path.exists():
            return None
        return loader(str(path))

    try:
        if policy_store is None:
            policy_store = _open_if_exists(context_cfg.get("policy_db"), lambda p: __import__("cipherus.policy_store", fromlist=["PolicyStore"]).PolicyStore(p))
        if payment_store is None:
            payment_store = _open_if_exists(context_cfg.get("payments_db"), lambda p: __import__("cipherus.payments", fromlist=["PaymentStore"]).PaymentStore(p))
        if invoice_store is None:
            invoice_store = _open_if_exists(context_cfg.get("invoice_db"), lambda p: __import__("cipherus.invoice_store", fromlist=["InvoiceStore"]).InvoiceStore(p))
        if fraud_store is None:
            fraud_store = _open_if_exists(context_cfg.get("fraud_db"), lambda p: __import__("cipherus.fraud_store", fromlist=["FraudStore"]).FraudStore(p))
    except Exception as exc:  # noqa: BLE001
        raise CopilotError("invalid_context_store", f"cannot open configured context store: {type(exc).__name__}") from exc

    limits = CopilotLimits.from_mapping(config.get("limits"))
    context = FinancialContextEngine(
        policy_store=policy_store, payment_store=payment_store, invoice_store=invoice_store,
        fraud_store=fraud_store, audit_store=audit_store, recipient_registry=recipient_registry,
        clock=clock, max_context_chars=limits.max_context_chars,
    )

    providers_cfg = config.get("providers")
    providers: list[ModelProvider] = []
    if providers_cfg is None:
        providers.append(DeterministicMockProvider(provider_id="mock-local", clock=clock))
    else:
        if not isinstance(providers_cfg, list):
            raise CopilotError("invalid_copilot_config", "providers must be a list")
        for index, spec in enumerate(providers_cfg):
            if not isinstance(spec, Mapping):
                raise CopilotError("invalid_copilot_config", f"providers[{index}] must be an object")
            if set(spec) & _PROVIDER_INLINE_SECRET_FIELDS:
                raise CopilotError("invalid_copilot_config", "provider secrets are not allowed inline in config; use api_key_env or api_key_file")
            ptype = spec.get("type")
            if ptype == "mock":
                allowed = {"type", "provider_id", "model_id", "model_version", "available"}
                unknown = set(spec) - allowed
                if unknown:
                    raise CopilotError("invalid_copilot_config", f"unknown mock provider field(s): {sorted(unknown)}")
                providers.append(DeterministicMockProvider(
                    provider_id=spec.get("provider_id", "mock-local"),
                    model_id=spec.get("model_id", "cipherus-copilot-mock"),
                    model_version=spec.get("model_version", "mock-1.0"),
                    clock=clock, available=bool(spec.get("available", True)),
                ))
            elif ptype in ("openai_compatible", "local_openai_compatible"):
                allowed = {
                    "type", "provider_id", "base_url", "base_url_env", "model_id", "model_version",
                    "local", "api_key_env", "api_key_file", "timeout_seconds", "json_mode",
                    "max_response_bytes", "max_request_bytes", "verify",
                }
                unknown = set(spec) - allowed
                if unknown:
                    raise CopilotError("invalid_copilot_config", f"unknown provider field(s): {sorted(unknown)}")
                base_url = spec.get("base_url")
                if spec.get("base_url_env"):
                    env_name = spec["base_url_env"]
                    if not isinstance(env_name, str) or not env_name:
                        raise CopilotError("invalid_copilot_config", "base_url_env must be a non-empty environment variable name")
                    base_url = os.environ.get(env_name, "").strip()
                    if not base_url:
                        raise CopilotError("invalid_copilot_config", "configured provider base_url_env is not set")
                if not isinstance(base_url, str) or not base_url:
                    raise CopilotError("invalid_copilot_config", "openai_compatible provider requires base_url or base_url_env")
                local = bool(spec.get("local", ptype == "local_openai_compatible"))
                try:
                    providers.append(OpenAICompatibleProvider(
                        provider_id=spec.get("provider_id", "openai-compatible"),
                        base_url=base_url, model_id=spec.get("model_id", "gpt-4o-mini"),
                        model_version=spec.get("model_version", "unversioned"), local=local,
                        api_key_env=spec.get("api_key_env", "OPENAI_API_KEY" if not local else None),
                        api_key_file=spec.get("api_key_file"),
                        timeout_seconds=float(spec.get("timeout_seconds", 10.0)), clock=clock,
                        json_mode=bool(spec.get("json_mode", True)),
                        max_response_bytes=int(spec.get("max_response_bytes", 262144)),
                        max_request_bytes=int(spec.get("max_request_bytes", 262144)),
                        verify=spec.get("verify", True),
                    ))
                except (ValueError, TypeError) as exc:
                    raise CopilotError("invalid_copilot_config", str(exc)[:240]) from exc
            else:
                raise CopilotError("invalid_copilot_config", f"unsupported provider type {ptype!r}")

    routing_cfg = config.get("routing") or {}
    if not isinstance(routing_cfg, Mapping):
        raise CopilotError("invalid_copilot_config", "routing must be an object")
    allowed_routing = {"provider_order", "cloud_allowed_tasks", "cloud_allowed_classifications", "task_classifications"}
    if set(routing_cfg) - allowed_routing:
        raise CopilotError("invalid_copilot_config", f"unknown routing config field(s): {sorted(set(routing_cfg) - allowed_routing)}")
    provider_order = routing_cfg.get("provider_order")
    if provider_order is None:
        provider_order = [provider.provider_id for provider in providers]
    if not isinstance(provider_order, list) or any(not isinstance(item, str) for item in provider_order):
        raise CopilotError("invalid_copilot_config", "routing.provider_order must be a list of provider ids")
    try:
        routing = RoutingPolicy(
            provider_order,
            cloud_allowed_tasks=routing_cfg.get("cloud_allowed_tasks", []),
            cloud_allowed_classifications=routing_cfg.get("cloud_allowed_classifications", []),
            task_classifications=routing_cfg.get("task_classifications"),
        )
    except (ValueError, TypeError) as exc:
        raise CopilotError("invalid_copilot_config", str(exc)[:240]) from exc
    try:
        core = CopilotCore(
            providers=providers, routing=routing, context=context, audit_store=audit_store,
            limits=limits, clock=clock, sleep=sleep,
        )
    except ValueError as exc:
        raise CopilotError("invalid_copilot_config", str(exc)[:240]) from exc
    try:
        from .auth import build_auth_from_config
        core.auth_service = build_auth_from_config(config, clock=clock)
    except Exception as exc:  # noqa: BLE001
        raise CopilotError("invalid_copilot_config", f"invalid auth config: {getattr(exc, 'code', type(exc).__name__)}") from exc
    try:
        from .operational_visibility import build_operational_visibility
        core.operations_service = build_operational_visibility(core, config, clock=clock)
    except Exception as exc:  # noqa: BLE001
        raise CopilotError("invalid_copilot_config", f"invalid operations config: {type(exc).__name__}: {str(exc)[:160]}") from exc
    return core
