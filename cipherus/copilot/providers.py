"""Provider-independent model abstraction for CIPHERUS Copilot (M012/M012.1).

No real provider credentials or local inference runtime are configured in this environment.
`DeterministicMockProvider` is a local test/deterministic provider (MOCK_PROVIDER; not real AI inference).
`OpenAICompatibleProvider` is a real HTTP adapter for OpenAI-compatible `/chat/completions`
endpoints (cloud REAL_PROVIDER or locally-hosted LOCAL_PROVIDER) using TLS verification, bounded
request/response sizes and secrets from environment/protected files only; it is tested against a
loopback stub here and real/local inference remains BLOCKED until explicitly configured.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

import requests

from .registry import ModelPromptRegistry
from .schemas import (
    EXPLANATION_SCHEMA,
    INTENT_EXTRACTION_SCHEMA,
    TASK_CATEGORIES,
    TASK_INTENT_PARSING,
)
from .security import redact_text, wrap_untrusted_context


class ProviderError(RuntimeError):
    def __init__(self, code: str, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = bool(retryable)


class ProviderTimeoutError(ProviderError):
    def __init__(self, message: str = "provider request timed out"):
        super().__init__("provider_timeout", message, retryable=True)


class ProviderUnavailableError(ProviderError):
    def __init__(self, code: str = "provider_unavailable", message: str = "provider is unavailable"):
        super().__init__(code, message, retryable=True)


class ProviderAuthError(ProviderError):
    def __init__(self, message: str = "provider authentication failed"):
        super().__init__("provider_auth_failed", message, retryable=False)


class ProviderInvalidResponseError(ProviderError):
    def __init__(self, code: str = "provider_invalid_response", message: str = "provider returned an invalid response"):
        super().__init__(code, message, retryable=False)


class ProviderOutputTooLargeError(ProviderError):
    def __init__(self, message: str = "provider response exceeds maximum output size"):
        super().__init__("provider_output_too_large", message, retryable=False)


class ProviderUnsupportedTaskError(ProviderError):
    def __init__(self, message: str = "provider does not support this task category"):
        super().__init__("provider_unsupported_task", message, retryable=False)


class ProviderRequestTooLargeError(ProviderError):
    def __init__(self, message: str = "provider request exceeds maximum request size"):
        super().__init__("provider_request_too_large", message, retryable=False)


# Canonical provider distinction required by M012.1.
PROVIDER_CLASS_REAL = "REAL_PROVIDER"
PROVIDER_CLASS_LOCAL = "LOCAL_PROVIDER"
PROVIDER_CLASS_MOCK = "MOCK_PROVIDER"
PROVIDER_CLASS_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
PROVIDER_CLASSES = (
    PROVIDER_CLASS_REAL, PROVIDER_CLASS_LOCAL, PROVIDER_CLASS_MOCK, PROVIDER_CLASS_UNAVAILABLE,
)

_FAILURE_CATEGORY_BY_CODE = {
    "provider_timeout": "timeout",
    "provider_auth_failed": "authentication",
    "provider_rate_limited": "rate_limit",
    "provider_unavailable": "provider_unavailable",
    "provider_error": "network_or_transport",
    "provider_http_error": "http_error",
    "provider_invalid_json": "invalid_json",
    "provider_invalid_response": "invalid_response",
    "provider_invalid_request": "invalid_request",
    "provider_output_too_large": "output_too_large",
    "provider_request_too_large": "request_too_large",
    "provider_unsupported_task": "unsupported_task",
    "model_grounding_mismatch": "grounding_mismatch",
    "invalid_structured_output": "schema_validation",
    "output_too_large": "output_too_large",
    "prompt_injection_or_forbidden_operation": "security_policy",
    "input_too_large": "input_limit",
    "invalid_input": "invalid_input",
    "provider_routing_unavailable": "routing_unavailable",
}


def failure_category_for_code(code: Any) -> str | None:
    """Normalize an error code into an audit-safe failure category (no raw messages)."""
    if code is None:
        return None
    if not isinstance(code, str) or not code:
        return "other"
    if code in _FAILURE_CATEGORY_BY_CODE:
        return _FAILURE_CATEGORY_BY_CODE[code]
    if code.startswith("provider_http_error:"):
        return "http_error"
    if code.startswith("provider_"):
        return "provider_error"
    return "other"


def provider_class_from_capabilities(caps: "ProviderCapabilities", *, available: bool = True) -> str:
    """Classify a provider for status/audit; unavailable takes precedence over transport class."""
    if not available:
        return PROVIDER_CLASS_UNAVAILABLE
    if caps.provider_type == "mock" or not caps.real_inference:
        return PROVIDER_CLASS_MOCK
    return PROVIDER_CLASS_LOCAL if caps.local else PROVIDER_CLASS_REAL


def provider_class_for(provider: "ModelProvider", health: "ProviderHealth | None" = None) -> str:
    caps = provider.capabilities()
    state = provider.health() if health is None else health
    return provider_class_from_capabilities(caps, available=bool(state.available))


@dataclass(frozen=True)
class GenerateRequest:
    task_category: str
    system_prompt: str
    user_input: str
    context_items: tuple[dict[str, Any], ...] = ()
    grounded_facts: Mapping[str, Any] = field(default_factory=dict)
    schema_name: str = INTENT_EXTRACTION_SCHEMA
    max_output_chars: int = 16000
    timeout_seconds: float = 10.0
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderResult:
    text: str
    usage: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    provider_request_id: str | None = None
    finish_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "usage": dict(self.usage),
            "latency_ms": round(float(self.latency_ms), 4),
            "provider_request_id": self.provider_request_id,
            "finish_reason": self.finish_reason,
        }


@dataclass(frozen=True)
class ProviderCapabilities:
    provider_id: str
    provider_type: str
    local: bool
    uses_network: bool
    deterministic: bool
    real_inference: bool
    models: tuple[str, ...]
    supported_task_categories: tuple[str, ...]
    notes: tuple[str, ...] = ()
    max_request_bytes: int = 0
    max_response_bytes: int = 0
    timeout_seconds: float = 0.0
    tls_verification: bool | None = None

    def supports_task(self, task_category: str) -> bool:
        return task_category in self.supported_task_categories

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "provider_type": self.provider_type,
            "local": self.local,
            "uses_network": self.uses_network,
            "deterministic": self.deterministic,
            "real_inference": self.real_inference,
            "models": list(self.models),
            "supported_task_categories": list(self.supported_task_categories),
            "notes": list(self.notes),
            "resource_limits": {
                "max_request_bytes": self.max_request_bytes or None,
                "max_response_bytes": self.max_response_bytes or None,
                "timeout_seconds": self.timeout_seconds or None,
                "tls_verification": self.tls_verification,
            },
            "secrets_included": False,
        }


@dataclass(frozen=True)
class ProviderHealth:
    provider_id: str
    available: bool
    detail: str | None = None
    checked_at: int = 0
    local: bool = True
    uses_network: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "available": self.available,
            "detail": redact_text(self.detail, max_length=200) if self.detail else None,
            "checked_at": self.checked_at,
            "local": self.local,
            "uses_network": self.uses_network,
        }


class ModelProvider:
    """Provider interface. Implementations never receive or return payment authority."""

    def __init__(self, *, provider_id: str, model_id: str, model_version: str, clock: Callable[[], float] = time.time):
        if not isinstance(provider_id, str) or not provider_id or len(provider_id) > 64:
            raise ValueError("provider_id must be a non-empty string up to 64 characters")
        if not isinstance(model_id, str) or not model_id or len(model_id) > 128:
            raise ValueError("model_id must be a non-empty string up to 128 characters")
        if not isinstance(model_version, str) or not model_version or len(model_version) > 64:
            raise ValueError("model_version must be a non-empty string up to 64 characters")
        self.provider_id = provider_id
        self.model_id = model_id
        self.model_version = model_version
        self._clock = clock

    def capabilities(self) -> ProviderCapabilities:  # pragma: no cover - interface
        raise NotImplementedError

    def health(self) -> ProviderHealth:  # pragma: no cover - interface
        raise NotImplementedError

    def generate_structured(self, request: GenerateRequest) -> ProviderResult:  # pragma: no cover - interface
        raise NotImplementedError

    def generate_explanation(self, request: GenerateRequest) -> ProviderResult:  # pragma: no cover - interface
        raise NotImplementedError

    def register(self, registry: ModelPromptRegistry, *, public_config: Mapping[str, Any] | None = None) -> Any:
        caps = self.capabilities()
        return registry.register_model(
            provider_id=self.provider_id,
            provider_type=caps.provider_type,
            model_id=self.model_id,
            model_version=self.model_version,
            local=caps.local,
            deterministic=caps.deterministic,
            uses_network=caps.uses_network,
            real_inference=caps.real_inference,
            supported_task_categories=caps.supported_task_categories,
            config_payload=public_config,
            notes=caps.notes,
        )


class DeterministicMockProvider(ModelProvider):
    """Deterministic local mock for tests/baselines. Explicitly NOT real AI inference."""

    def __init__(
        self,
        *,
        provider_id: str = "mock-local",
        model_id: str = "cipherus-copilot-mock",
        model_version: str = "mock-1.0",
        clock: Callable[[], float] = time.time,
        available: bool = True,
    ):
        super().__init__(provider_id=provider_id, model_id=model_id, model_version=model_version, clock=clock)
        self.available = bool(available)
        self.fail_next = 0
        self.failure_mode = "timeout"  # timeout | unavailable | auth
        self.override_response: str | None = None
        self.raw_mode = "valid"  # valid | invalid_json | oversized | bad_schema
        self._request_counter = 0

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider_id=self.provider_id, provider_type="mock", local=True, uses_network=False,
            deterministic=True, real_inference=False, models=(self.model_id,),
            supported_task_categories=TASK_CATEGORIES,
            notes=("Deterministic local mock for tests/baselines; NOT real AI inference.",),
        )

    def health(self) -> ProviderHealth:
        return ProviderHealth(
            provider_id=self.provider_id, available=self.available,
            detail=None if self.available else "mock_provider_marked_unavailable",
            checked_at=int(self._clock()), local=True, uses_network=False,
        )

    def _injected_failure(self) -> None:
        if not self.available:
            raise ProviderUnavailableError("provider_unavailable", "provider is marked unavailable")
        if self.fail_next > 0:
            self.fail_next -= 1
            if self.failure_mode == "timeout":
                raise ProviderTimeoutError("simulated provider timeout")
            if self.failure_mode == "auth":
                raise ProviderAuthError("simulated provider authentication failure")
            raise ProviderUnavailableError("provider_unavailable", "simulated provider outage")

    def _finish(self, content: Any) -> ProviderResult:
        self._request_counter += 1
        if self.override_response is not None:
            text = self.override_response
        elif self.raw_mode == "invalid_json":
            text = "this is not valid json"
        elif self.raw_mode == "oversized":
            text = "x" * (16000 + 100)
        else:
            text = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        # Deterministic approximate token usage from character lengths (not a tokenizer claim).
        prompt_tokens = 128
        completion_tokens = max(1, len(text) // 4)
        return ProviderResult(
            text=text,
            usage={"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens},
            latency_ms=max(0.0, (time.perf_counter() if False else 0.0) * 1000.0),
            provider_request_id=f"{self.provider_id}-req-{self._request_counter}",
            finish_reason="stop",
        )

    def generate_structured(self, request: GenerateRequest) -> ProviderResult:
        self._injected_failure()
        if request.task_category != TASK_INTENT_PARSING or request.schema_name != INTENT_EXTRACTION_SCHEMA:
            raise ProviderUnsupportedTaskError("mock structured generation supports INTENT_PARSING extraction only")
        from .nl_intent import deterministic_extraction

        if self.raw_mode == "bad_schema":
            return self._finish({"amount": 15, "currency": "TAZ", "unexpected": True})
        return self._finish(deterministic_extraction(request.user_input))

    def generate_explanation(self, request: GenerateRequest) -> ProviderResult:
        self._injected_failure()
        if request.schema_name != EXPLANATION_SCHEMA:
            raise ProviderUnsupportedTaskError("mock explanation requires copilot-explanation-v1 schema")
        facts = request.grounded_facts if isinstance(request.grounded_facts, Mapping) else {}
        statement = str(facts.get("deterministic_statement") or "No deterministic statement was supplied.")
        statement = redact_text(statement, max_length=1200)
        recommendations = facts.get("recommendations") if isinstance(facts.get("recommendations"), list) else []
        recommendations = [redact_text(str(item), max_length=240) for item in recommendations[:6] if str(item).strip()]
        if not recommendations:
            recommendations = ["Review the deterministic result through existing CIPHERUS services before taking action."]
        uncertainties = [redact_text(str(item), max_length=240) for item in (facts.get("uncertainties") or [])[:6] if str(item).strip()]
        uncertainties.append("AI-generated interpretation is advisory and non-authoritative; deterministic CIPHERUS services remain the source of truth.")
        if self.raw_mode == "bad_schema":
            return self._finish({"interpretation": "x", "recommendations": "not-a-list", "uncertainties": [], "extra": "rejected"})
        return self._finish({
            "interpretation": f"Grounded explanation from deterministic CIPHERUS results: {statement}",
            "recommendations": recommendations,
            "uncertainties": uncertainties,
        })


class OpenAICompatibleProvider(ModelProvider):
    """Real HTTP adapter for OpenAI-compatible `/chat/completions` endpoints.

    Supports cloud endpoints (HTTPS required) and locally hosted OpenAI-compatible runtimes
    (loopback HTTP allowed). API key comes from environment or an owner-only file; never
    inline in registry/config output. No endpoint is configured by default in this repository.
    """

    def __init__(
        self,
        *,
        provider_id: str,
        base_url: str,
        model_id: str,
        model_version: str = "unversioned",
        local: bool = False,
        api_key_env: str | None = "OPENAI_API_KEY",
        api_key_file: str | None = None,
        timeout_seconds: float = 10.0,
        clock: Callable[[], float] = time.time,
        session: Any = None,
        verify: bool | str = True,
        json_mode: bool = True,
        max_response_bytes: int = 262144,
        max_request_bytes: int = 262144,
    ):
        super().__init__(provider_id=provider_id, model_id=model_id, model_version=model_version, clock=clock)
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("base_url must be an http(s) URL")
        host = parsed.hostname.lower()
        loopback_host = host in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme == "http" and not (loopback_host and local):
            raise ValueError("provider base_url must use HTTPS unless local=True and loopback")
        if type(timeout_seconds) not in (int, float) or not (0 < float(timeout_seconds) <= 120):
            raise ValueError("timeout_seconds must be in (0, 120]")
        if verify is False:
            raise ValueError("TLS certificate verification cannot be disabled")
        if not isinstance(verify, (bool, str)) or (isinstance(verify, str) and not verify):
            raise ValueError("verify must be True or a CA bundle path")
        if not isinstance(json_mode, bool):
            raise ValueError("json_mode must be boolean")
        if type(max_response_bytes) is not int or not (1024 <= max_response_bytes <= 4 * 1024 * 1024):
            raise ValueError("max_response_bytes must be an integer in 1024..4194304")
        if type(max_request_bytes) is not int or not (1024 <= max_request_bytes <= 4 * 1024 * 1024):
            raise ValueError("max_request_bytes must be an integer in 1024..4194304")
        if api_key_env is not None and (not isinstance(api_key_env, str) or not api_key_env):
            raise ValueError("api_key_env must be a non-empty string or null")
        if api_key_file is not None and (not isinstance(api_key_file, str) or not api_key_file):
            raise ValueError("api_key_file must be a non-empty string or null")
        self.base_url = base_url.rstrip("/")
        self._base_host = host
        self._loopback = loopback_host
        self.local = bool(local)
        self.api_key_env = api_key_env
        self.api_key_file = api_key_file
        self.timeout_seconds = float(timeout_seconds)
        self._session = session or requests.Session()
        self._verify = verify
        self._json_mode = json_mode
        self._max_response_bytes = max_response_bytes
        self._max_request_bytes = max_request_bytes
        self._api_key_required = not self.local
        self._network_checked = False

    def _resolve_api_key(self) -> str:
        if self.api_key_file:
            try:
                return Path(self.api_key_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise ProviderAuthError("cannot read provider API key file") from exc
        if self.api_key_env:
            return os.environ.get(self.api_key_env, "").strip()
        return ""

    def _headers(self) -> dict[str, str]:
        key = self._resolve_api_key()
        if self._api_key_required and not key:
            raise ProviderAuthError("provider API key is not configured")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider_id=self.provider_id, provider_type="openai_compatible", local=self.local,
            uses_network=True, deterministic=False, real_inference=True, models=(self.model_id,),
            supported_task_categories=TASK_CATEGORIES,
            notes=(
                "OpenAI-compatible /chat/completions adapter; endpoint/key from protected config/env/file only.",
                "Local loopback runtime is allowed with local=True; cloud endpoints require HTTPS and API key.",
            ),
            max_request_bytes=self._max_request_bytes,
            max_response_bytes=self._max_response_bytes,
            timeout_seconds=self.timeout_seconds,
            tls_verification=True,
        )

    @staticmethod
    def _bounded_response_body(response: Any, max_bytes: int) -> bytes:
        """Read an HTTP body with a hard decoded-byte bound (never trusts Content-Length alone)."""
        try:
            headers = getattr(response, "headers", None) or {}
            declared = headers.get("Content-Length") if hasattr(headers, "get") else None
            if declared is not None:
                try:
                    if int(declared) > max_bytes:
                        raise ProviderOutputTooLargeError()
                except (TypeError, ValueError):
                    pass
            chunks: list[bytes] = []
            total = 0
            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    if not isinstance(chunk, (bytes, bytearray)):
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ProviderOutputTooLargeError()
                    chunks.append(bytes(chunk))
                return b"".join(chunks)
            content = getattr(response, "content", b"")
            if isinstance(content, (bytes, bytearray)):
                if len(content) > max_bytes:
                    raise ProviderOutputTooLargeError()
                return bytes(content)
            return b""
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass

    def health(self) -> ProviderHealth:
        now = int(self._clock())
        try:
            headers = self._headers()
        except ProviderAuthError as exc:
            return ProviderHealth(self.provider_id, False, exc.code, now, self.local, True)
        response: Any = None
        try:
            response = self._session.get(
                self.base_url + "/models", headers=headers,
                timeout=min(self.timeout_seconds, 5.0), verify=self._verify, stream=True,
            )
            status = int(response.status_code)
            if status in (401, 403):
                return ProviderHealth(self.provider_id, False, "provider_auth_failed", now, self.local, True)
            if 200 <= status < 300:
                try:
                    self._bounded_response_body(response, self._max_response_bytes)
                except ProviderOutputTooLargeError:
                    return ProviderHealth(self.provider_id, False, "provider_output_too_large", now, self.local, True)
                except Exception as exc:  # noqa: BLE001
                    return ProviderHealth(self.provider_id, False, f"provider_unavailable:{type(exc).__name__}", now, self.local, True)
                return ProviderHealth(self.provider_id, True, None, now, self.local, True)
            return ProviderHealth(self.provider_id, False, f"provider_http_error:{status}", now, self.local, True)
        except ProviderOutputTooLargeError:
            return ProviderHealth(self.provider_id, False, "provider_output_too_large", now, self.local, True)
        except requests.Timeout:
            return ProviderHealth(self.provider_id, False, "provider_timeout", now, self.local, True)
        except requests.RequestException as exc:
            return ProviderHealth(self.provider_id, False, f"provider_unavailable:{type(exc).__name__}", now, self.local, True)
        except Exception as exc:  # noqa: BLE001
            return ProviderHealth(self.provider_id, False, f"provider_error:{type(exc).__name__}", now, self.local, True)
        finally:
            if response is not None:
                close = getattr(response, "close", None)
                if callable(close):
                    try:
                        close()
                    except Exception:  # noqa: BLE001
                        pass

    def _build_messages(self, request: GenerateRequest) -> list[dict[str, str]]:
        parts = [f"USER REQUEST:\n{request.user_input}"]
        if request.context_items:
            parts.append(wrap_untrusted_context("RETRIEVED_CONTEXT", list(request.context_items)))
        if request.grounded_facts:
            parts.append(wrap_untrusted_context("GROUNDED_FACTS", dict(request.grounded_facts)))
        parts.append(f"OUTPUT_SCHEMA_NAME: {request.schema_name}")
        return [
            {"role": "system", "content": request.system_prompt},
            {"role": "user", "content": "\n\n".join(parts)},
        ]

    def _chat(self, request: GenerateRequest) -> ProviderResult:
        if request.task_category not in TASK_CATEGORIES:
            raise ProviderUnsupportedTaskError("unknown task category")
        headers = self._headers()  # may raise ProviderAuthError
        payload: dict[str, Any] = {
            "model": self.model_id,
            "messages": self._build_messages(request),
            "temperature": 0,
        }
        if self._json_mode:
            payload["response_format"] = {"type": "json_object"}
        try:
            serialized_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ProviderInvalidResponseError("provider_invalid_request", "provider request could not be serialized") from exc
        if len(serialized_payload.encode("utf-8")) > self._max_request_bytes:
            raise ProviderRequestTooLargeError()
        started = time.perf_counter()
        response: Any = None
        try:
            response = self._session.post(
                self.base_url + "/chat/completions", json=payload, headers=headers,
                timeout=min(float(request.timeout_seconds), self.timeout_seconds), verify=self._verify,
                stream=True,
            )
        except requests.Timeout as exc:
            raise ProviderTimeoutError("provider request timed out") from exc
        except requests.RequestException as exc:
            raise ProviderUnavailableError("provider_unavailable", f"provider unreachable: {type(exc).__name__}") from exc
        except Exception as exc:  # noqa: BLE001
            raise ProviderUnavailableError("provider_error", f"provider transport error: {type(exc).__name__}") from exc
        try:
            status = int(response.status_code)
            if status in (401, 403):
                raise ProviderAuthError(f"provider rejected credentials (HTTP {status})")
            if status == 429:
                raise ProviderUnavailableError("provider_rate_limited", "provider rate limited the request (HTTP 429)")
            if status >= 500 or status == 408:
                raise ProviderUnavailableError("provider_unavailable", f"provider returned transient HTTP {status}")
            if not (200 <= status < 300):
                raise ProviderInvalidResponseError("provider_http_error", f"provider returned HTTP {status}")
            raw_body = self._bounded_response_body(response, self._max_response_bytes)
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass
        latency_ms = (time.perf_counter() - started) * 1000.0
        try:
            payload_obj = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProviderInvalidResponseError("provider_invalid_json", "provider returned non-JSON HTTP body") from exc
        if not isinstance(payload_obj, Mapping):
            raise ProviderInvalidResponseError("provider_invalid_response", "provider response is not an object")
        choices = payload_obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], Mapping):
            raise ProviderInvalidResponseError("provider_invalid_response", "provider response is missing choices")
        message = choices[0].get("message")
        if not isinstance(message, Mapping):
            raise ProviderInvalidResponseError("provider_invalid_response", "provider response choice is missing message")
        text = message.get("content")
        if not isinstance(text, str) or not text:
            raise ProviderInvalidResponseError("provider_invalid_response", "provider response content is missing or not text")
        if len(text) > request.max_output_chars:
            raise ProviderOutputTooLargeError()
        usage_in = payload_obj.get("usage")
        usage: dict[str, Any] = {}
        if isinstance(usage_in, Mapping):
            for name in ("prompt_tokens", "completion_tokens", "total_tokens"):
                value = usage_in.get(name)
                if type(value) is int and value >= 0:
                    usage[name] = value
        finish_reason = choices[0].get("finish_reason")
        request_id = payload_obj.get("id") if isinstance(payload_obj.get("id"), str) else None
        return ProviderResult(
            text=text, usage=usage, latency_ms=latency_ms, provider_request_id=request_id,
            finish_reason=finish_reason if isinstance(finish_reason, str) else None,
        )

    def generate_structured(self, request: GenerateRequest) -> ProviderResult:
        return self._chat(request)

    def generate_explanation(self, request: GenerateRequest) -> ProviderResult:
        return self._chat(request)

    def __repr__(self) -> str:
        return f"OpenAICompatibleProvider(provider_id={self.provider_id!r}, model_id={self.model_id!r}, local={self.local})"
