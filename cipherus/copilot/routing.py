"""Deterministic, observable provider routing for Copilot (M012)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .providers import (
    ModelProvider, ProviderHealth, provider_class_from_capabilities,
)
from .schemas import (
    CLASS_CONFIDENTIAL,
    CLASS_INTERNAL,
    CLASS_PUBLIC,
    CLASS_SECRET,
    DATA_CLASSIFICATIONS,
    TASK_AUDIT_SUMMARY,
    TASK_CATEGORIES,
    TASK_INTENT_PARSING,
    TASK_INVOICE_EXPLANATION,
    TASK_POLICY_EXPLANATION,
    TASK_RISK_EXPLANATION,
    TASK_TREASURY_SUMMARY,
    max_classification,
    validate_classification,
)

DEFAULT_TASK_CLASSIFICATIONS: dict[str, str] = {
    TASK_INTENT_PARSING: CLASS_INTERNAL,
    TASK_INVOICE_EXPLANATION: CLASS_CONFIDENTIAL,
    TASK_RISK_EXPLANATION: CLASS_CONFIDENTIAL,
    TASK_POLICY_EXPLANATION: CLASS_CONFIDENTIAL,
    TASK_TREASURY_SUMMARY: CLASS_CONFIDENTIAL,
    TASK_AUDIT_SUMMARY: CLASS_INTERNAL,
}


class RoutingUnavailableError(RuntimeError):
    def __init__(self, message: str, *, candidates: Iterable[dict[str, Any]] = ()):
        super().__init__(message)
        self.code = "provider_routing_unavailable"
        self.message = message
        self.candidates = [dict(item) for item in candidates]


@dataclass(frozen=True)
class RoutingPolicy:
    provider_order: tuple[str, ...]
    cloud_allowed_tasks: tuple[str, ...] = ()
    cloud_allowed_classifications: tuple[str, ...] = ()
    task_classifications: tuple[tuple[str, str], ...] = ()

    def __init__(
        self,
        provider_order: Iterable[str],
        *,
        cloud_allowed_tasks: Iterable[str] = (),
        cloud_allowed_classifications: Iterable[str] = (),
        task_classifications: Mapping[str, str] | None = None,
    ):
        order = tuple(provider_order)
        if any(not isinstance(name, str) or not name for name in order):
            raise ValueError("provider_order must contain non-empty provider ids")
        if len(set(order)) != len(order):
            raise ValueError("provider_order contains duplicates")
        allowed_tasks = tuple(cloud_allowed_tasks)
        if any(task not in TASK_CATEGORIES for task in allowed_tasks):
            raise ValueError("cloud_allowed_tasks contains unknown task category")
        allowed_classes = tuple(cloud_allowed_classifications)
        for name in allowed_classes:
            if name not in DATA_CLASSIFICATIONS:
                raise ValueError("cloud_allowed_classifications contains unknown classification")
            if name == CLASS_SECRET:
                raise ValueError("SECRET classification can never be sent to any model provider, including cloud")
        classifications = dict(DEFAULT_TASK_CLASSIFICATIONS)
        if task_classifications:
            for task, classification in task_classifications.items():
                if task not in TASK_CATEGORIES:
                    raise ValueError(f"task_classifications contains unknown task category {task!r}")
                validate_classification(classification)
                classifications[task] = classification
        object.__setattr__(self, "provider_order", order)
        object.__setattr__(self, "cloud_allowed_tasks", tuple(dict.fromkeys(allowed_tasks)))
        object.__setattr__(self, "cloud_allowed_classifications", tuple(dict.fromkeys(allowed_classes)))
        object.__setattr__(self, "task_classifications", tuple(sorted(classifications.items())))

    def classification_for(self, task_category: str) -> str:
        if task_category not in TASK_CATEGORIES:
            raise ValueError(f"unknown task category {task_category!r}")
        return dict(self.task_classifications)[task_category]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "provider_order": list(self.provider_order),
            "cloud_allowed_tasks": list(self.cloud_allowed_tasks),
            "cloud_allowed_classifications": list(self.cloud_allowed_classifications),
            "task_classifications": dict(self.task_classifications),
        }

    @property
    def policy_hash(self) -> str:
        encoded = json.dumps(self.to_public_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(b"cipherus-copilot-routing-v1\n" + encoded).hexdigest()


@dataclass(frozen=True)
class RoutingDecision:
    task_category: str
    classification: str
    selected_provider_id: str
    provider_type: str
    provider_class: str
    local: bool
    deterministic: bool
    reason: str
    policy_hash: str
    candidates: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_category": self.task_category,
            "classification": self.classification,
            "selected_provider_id": self.selected_provider_id,
            "provider_type": self.provider_type,
            "provider_class": self.provider_class,
            "local": self.local,
            "deterministic": self.deterministic,
            "reason": self.reason,
            "policy_hash": self.policy_hash,
            "candidates": [dict(item) for item in self.candidates],
        }


class ProviderRouter:
    """Selects the first available/permitted provider in deterministic configured order."""

    def __init__(self, providers: Mapping[str, ModelProvider] | Iterable[ModelProvider], policy: RoutingPolicy):
        if not isinstance(policy, RoutingPolicy):
            raise TypeError("policy must be a RoutingPolicy")
        if isinstance(providers, Mapping):
            provider_map = dict(providers)
        else:
            provider_map = {provider.provider_id: provider for provider in providers}
        for provider_id, provider in provider_map.items():
            if not isinstance(provider, ModelProvider) and not hasattr(provider, "capabilities"):
                raise TypeError(f"provider {provider_id!r} is not a model provider")
        unknown = [name for name in policy.provider_order if name not in provider_map]
        if unknown:
            raise ValueError(f"provider_order references unconfigured provider(s): {unknown}")
        self.providers = provider_map
        self.policy = policy

    def _skip(self, candidates: list[dict[str, Any]], provider: ModelProvider, reason: str, *, detail: str | None = None) -> None:
        caps = provider.capabilities()
        configured_class = provider_class_from_capabilities(caps, available=True)
        entry: dict[str, Any] = {
            "provider_id": provider.provider_id,
            "provider_type": caps.provider_type,
            "provider_class": configured_class,
            "configured_provider_class": configured_class,
            "local": caps.local,
            "selected": False,
            "reason": reason,
        }
        if detail:
            entry["detail"] = detail[:160]
        candidates.append(entry)

    def route(
        self,
        task_category: str,
        classification: str,
        *,
        context_classifications: Iterable[str] = (),
    ) -> RoutingDecision:
        if task_category not in TASK_CATEGORIES:
            raise ValueError(f"unknown task category {task_category!r}")
        validate_classification(classification)
        effective = max_classification(classification, *context_classifications) if tuple(context_classifications) else classification
        candidates: list[dict[str, Any]] = []
        for provider_id in self.policy.provider_order:
            provider = self.providers[provider_id]
            caps = provider.capabilities()
            configured_class = provider_class_from_capabilities(caps, available=True)
            # SECRET data is never sent to any model provider, local/cloud/mock alike,
            # regardless of allowlists or provider ordering.
            if effective == CLASS_SECRET:
                self._skip(candidates, provider, "secret_classification_never_sent")
                continue
            if not caps.supports_task(task_category):
                self._skip(candidates, provider, "unsupported_task_category")
                continue
            if not caps.local:
                if task_category not in self.policy.cloud_allowed_tasks:
                    self._skip(candidates, provider, "cloud_not_permitted_for_task")
                    continue
                if effective not in self.policy.cloud_allowed_classifications:
                    self._skip(candidates, provider, "cloud_not_permitted_for_classification")
                    continue
            health: ProviderHealth = provider.health()
            if not health.available:
                self._skip(candidates, provider, "provider_unavailable", detail=health.detail)
                continue
            decision = RoutingDecision(
                task_category=task_category,
                classification=effective,
                selected_provider_id=provider_id,
                provider_type=caps.provider_type,
                provider_class=configured_class,
                local=caps.local,
                deterministic=caps.deterministic,
                reason="first_available_permitted_provider",
                policy_hash=self.policy.policy_hash,
                candidates=tuple(candidates + [{
                    "provider_id": provider.provider_id,
                    "provider_type": caps.provider_type,
                    "provider_class": configured_class,
                    "configured_provider_class": configured_class,
                    "local": caps.local,
                    "selected": True,
                    "reason": "selected",
                }]),
            )
            return decision
        reasons = sorted({item["reason"] for item in candidates}) if candidates else ["no_providers_configured"]
        raise RoutingUnavailableError(
            "no permitted and available model provider for task/classification: " + ", ".join(reasons),
            candidates=candidates,
        )

    def health_snapshot(self, *, now: int | None = None) -> list[dict[str, Any]]:
        """Expose health/class for every configured provider, including those not in provider_order."""
        result: list[dict[str, Any]] = []
        ordered_ids = [pid for pid in self.policy.provider_order if pid in self.providers]
        remaining_ids = [pid for pid in self.providers if pid not in ordered_ids]
        for provider_id in ordered_ids + remaining_ids:
            provider = self.providers[provider_id]
            health = provider.health()
            if now is not None:
                health = ProviderHealth(
                    provider_id=health.provider_id, available=health.available, detail=health.detail,
                    checked_at=now, local=health.local, uses_network=health.uses_network,
                )
            caps = provider.capabilities()
            configured_class = provider_class_from_capabilities(caps, available=True)
            runtime_class = provider_class_from_capabilities(caps, available=bool(health.available))
            result.append({
                "provider_id": provider_id,
                "provider_class": runtime_class,
                "configured_provider_class": configured_class,
                "in_routing_order": provider_id in ordered_ids,
                "capabilities": caps.to_dict(),
                "health": health.to_dict(),
            })
        return result
