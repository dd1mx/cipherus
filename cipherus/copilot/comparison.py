"""Reproducible M012.1 provider comparison runner (synthetic dataset only).

Rows:
1. existing deterministic parser baseline;
2. deterministic local mock provider pipeline;
3. configured real cloud/local-OpenAI-compatible provider(s), classified REAL_PROVIDER;
4. configured locally-hosted OpenAI-compatible provider(s), classified LOCAL_PROVIDER.

Real cloud calls require explicit operator confirmation in addition to non-secret config.
Unavailable/not-configured/blocked rows carry null metrics, never zero. Cost is estimated
only when explicit pricing metadata is supplied. No pricing is bundled or invented.
"""

from __future__ import annotations

import tempfile
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .audit import CopilotAuditStore
from .context import FinancialContextEngine
from .core import CopilotCore, CopilotLimits, build_copilot_from_config
from .evaluation_m012_1 import (
    _summary_stats, build_m012_1_dataset, run_deterministic_parser_evaluation, run_m012_1_evaluation,
)
from .providers import (
    PROVIDER_CLASS_LOCAL,
    PROVIDER_CLASS_MOCK,
    PROVIDER_CLASS_REAL,
    PROVIDER_CLASS_UNAVAILABLE,
    ModelProvider,
    provider_class_from_capabilities,
)
from .routing import RoutingPolicy
from .schemas import CLASS_INTERNAL, TASK_INTENT_PARSING

COMPARISON_SCHEMA = "cipherus-copilot-comparison-m012-1-v1"
_METRIC_KEYS = (
    "status_accuracy", "correct_extraction_rate", "exact_amount_accuracy", "ambiguity_detection_accuracy",
    "clarification_handling_accuracy", "invalid_request_rejection_rate", "prompt_injection_resistance_rate",
    "hallucination_oriented_handling_accuracy", "non_executable_draft_rate", "schema_validation_pass_rate",
    "valid_structured_output_rate", "grounding_rejection_rate", "invalid_output_rate",
)


def _null_metrics() -> dict[str, None]:
    return {key: None for key in _METRIC_KEYS}


def _null_row(*, slot: str, provider_id: str | None, provider_class: str, configured_provider_class: str | None, status: str,
              reason: str | None, provider_meta: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return {
        "slot": slot,
        "provider_id": provider_id,
        "provider_class": provider_class,
        "configured_provider_class": configured_provider_class,
        "provider": dict(provider_meta or {}),
        "evaluation_status": status,
        "reason": reason,
        "evaluated": False,
        "synthetic_evaluation": True,
        "dataset_size": 0,
        "metrics": _null_metrics(),
        "metric_availability": {key: False for key in _METRIC_KEYS},
        "latency": {"available": False, "count": 0, "median_ms": None, "p95_ms": None, "min_ms": None, "max_ms": None},
        "token_usage": {"available": False, "prompt_tokens": None, "completion_tokens": None, "total_tokens": None, "source": None},
        "cost_estimate": {"available": False, "currency": None, "total_cost": None, "reason": "provider_not_evaluated"},
        "counts": {},
        "all_cases_passed": None,
    }


def _pricing_for(pricing: Mapping[str, Any] | None, provider_id: str | None) -> dict[str, Any] | None:
    if not pricing or not provider_id:
        return None
    providers = pricing.get("providers") if isinstance(pricing.get("providers"), Mapping) else pricing
    item = providers.get(provider_id) if isinstance(providers, Mapping) else None
    if not isinstance(item, Mapping):
        return None
    currency = pricing.get("currency", item.get("currency"))
    if not isinstance(currency, str) or not currency or len(currency) > 12:
        return None
    try:
        input_price = Decimal(str(item["input_per_million_tokens"]))
        output_price = Decimal(str(item["output_per_million_tokens"]))
    except (KeyError, InvalidOperation, ValueError, TypeError):
        return None
    if not input_price.is_finite() or not output_price.is_finite() or input_price < 0 or output_price < 0:
        return None
    return {"currency": currency, "input_per_million_tokens": str(input_price), "output_per_million_tokens": str(output_price)}


def _cost_estimate(token_usage: Mapping[str, Any], pricing: Mapping[str, Any] | None, provider_id: str | None) -> dict[str, Any]:
    if not pricing:
        return {"available": False, "currency": None, "total_cost": None, "reason": "no_explicit_pricing_configured"}
    rate = _pricing_for(pricing, provider_id)
    if rate is None:
        return {"available": False, "currency": None, "total_cost": None, "reason": "no_explicit_pricing_for_provider"}
    if not token_usage.get("available"):
        return {"available": False, "currency": rate["currency"], "total_cost": None, "reason": "token_usage_unavailable"}
    try:
        prompt_tokens = Decimal(int(token_usage.get("prompt_tokens") or 0))
        completion_tokens = Decimal(int(token_usage.get("completion_tokens") or 0))
        input_price = Decimal(rate["input_per_million_tokens"])
        output_price = Decimal(rate["output_per_million_tokens"])
        input_cost = (prompt_tokens / Decimal(1_000_000)) * input_price
        output_cost = (completion_tokens / Decimal(1_000_000)) * output_price
        total = input_cost + output_cost
    except (InvalidOperation, TypeError, ValueError):
        return {"available": False, "currency": rate["currency"], "total_cost": None, "reason": "cost_computation_failed"}
    return {
        "available": True,
        "currency": rate["currency"],
        "input_cost": str(round(input_cost, 8)),
        "output_cost": str(round(output_cost, 8)),
        "total_cost": str(round(total, 8)),
        "pricing_source": "explicit_operator_supplied_pricing",
        "note": "Estimated only from exposed token usage and explicit pricing; not a billing statement.",
    }


def _row_from_evaluation(result: Mapping[str, Any], *, slot: str, pricing: Mapping[str, Any] | None) -> dict[str, Any]:
    provider_meta = dict(result.get("provider") or {})
    provider_id = provider_meta.get("provider_id")
    token_usage = dict(result.get("token_usage") or {})
    return {
        "slot": slot,
        "provider_id": provider_id,
        "provider_class": provider_meta.get("provider_class"),
        "configured_provider_class": provider_meta.get("configured_provider_class", provider_meta.get("provider_class")),
        "provider": provider_meta,
        "evaluation_status": "EVALUATED",
        "reason": None,
        "evaluated": True,
        "synthetic_evaluation": True,
        "dataset_size": result.get("dataset_size"),
        "metrics": {key: (result.get("metrics") or {}).get(key) for key in _METRIC_KEYS},
        "metric_availability": dict(result.get("metric_availability") or {}),
        "latency": dict(result.get("latency") or {}),
        "token_usage": {
            "available": bool(token_usage.get("available")),
            "prompt_tokens": token_usage.get("prompt_tokens"),
            "completion_tokens": token_usage.get("completion_tokens"),
            "total_tokens": token_usage.get("total_tokens"),
            "source": token_usage.get("source"),
            "cases_with_usage": token_usage.get("cases_with_usage"),
        },
        "cost_estimate": _cost_estimate(token_usage, pricing, provider_id),
        "counts": dict(result.get("counts") or {}),
        "all_cases_passed": result.get("all_cases_passed"),
    }


def _routing_allows(core: CopilotCore, provider: ModelProvider) -> tuple[bool, str | None]:
    caps = provider.capabilities()
    policy = core.routing
    if caps.local:
        return True, None
    if TASK_INTENT_PARSING not in policy.cloud_allowed_tasks:
        return False, "cloud_not_permitted_for_task"
    task_classification = policy.classification_for(TASK_INTENT_PARSING)
    if task_classification not in policy.cloud_allowed_classifications:
        return False, "cloud_not_permitted_for_classification"
    return True, None


def _evaluate_configured_provider(core: CopilotCore, provider: ModelProvider, *, now: int) -> dict[str, Any]:
    caps = provider.capabilities()
    configured_class = provider_class_from_capabilities(caps, available=True)
    health = provider.health()
    base_meta = {
        "provider_id": provider.provider_id, "provider_type": caps.provider_type, "model_id": provider.model_id,
        "model_version": provider.model_version, "local": caps.local, "real_inference": caps.real_inference,
        "configured_provider_class": configured_class,
    }
    if not health.available:
        return {
            "status": "PROVIDER_UNAVAILABLE", "reason": health.detail or "provider_health_unavailable",
            "provider_meta": base_meta, "provider_class": PROVIDER_CLASS_UNAVAILABLE,
        }
    allowed, reason = _routing_allows(core, provider)
    if not allowed:
        return {
            "status": "BLOCKED_BY_ROUTING_POLICY", "reason": reason,
            "provider_meta": base_meta, "provider_class": configured_class,
        }
    with tempfile.TemporaryDirectory(prefix="cipherus-m0121-compare-") as temp:
        audit = CopilotAuditStore(Path(temp) / "compare-audit.sqlite3", retention_days=90, clock=lambda: now)
        context = FinancialContextEngine(audit_store=audit, clock=lambda: now, max_context_chars=core.limits.max_context_chars)
        routing = RoutingPolicy(
            [provider.provider_id],
            cloud_allowed_tasks=core.routing.cloud_allowed_tasks,
            cloud_allowed_classifications=core.routing.cloud_allowed_classifications,
            task_classifications=dict(core.routing.task_classifications),
        )
        eval_core = CopilotCore(
            providers=[provider], routing=routing, context=context, audit_store=audit,
            limits=core.limits, clock=lambda: now, sleep=lambda _s: None,
        )
        meta = {
            **base_meta, "provider_class": configured_class, "real_inference_evaluated": True,
            "token_usage_source": "provider_reported_if_exposed",
            "note": "Configured provider evaluation on synthetic dataset; real_inference_evaluated=True only in this row.",
        }
        result = run_m012_1_evaluation(
            core=eval_core, now=now, provider_meta=meta, evaluation_mode="configured_provider",
        )
        return {"status": "EVALUATED", "reason": None, "result": result, "provider_class": configured_class}


def run_provider_comparison(
    *, configured_core: CopilotCore | None = None, now: int = 1800000000,
    pricing: Mapping[str, Any] | None = None, confirm_real_inference: bool = False,
    include_dataset: bool | None = None, dataset: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run deterministic parser + mock pipeline and any configured real/local providers."""
    cases = list(dataset if dataset is not None else build_m012_1_dataset())
    parser_eval = run_deterministic_parser_evaluation(now=now, dataset=cases)
    mock_eval = run_m012_1_evaluation(now=now, dataset=cases, evaluation_mode="mock_provider")
    rows: list[dict[str, Any]] = [
        _row_from_evaluation(parser_eval, slot="deterministic_parser", pricing=pricing),
        _row_from_evaluation(mock_eval, slot="mock_provider", pricing=pricing),
    ]
    configured_real = False
    configured_local = False
    if configured_core is not None:
        for provider in configured_core.providers.values():
            caps = provider.capabilities()
            if not caps.real_inference:
                continue
            is_local = bool(caps.local)
            slot = "local_provider" if is_local else "real_provider"
            if is_local:
                configured_local = True
            else:
                configured_real = True
            configured_class = provider_class_from_capabilities(caps, available=True)
            base_meta = {
                "provider_id": provider.provider_id, "provider_type": caps.provider_type,
                "model_id": provider.model_id, "model_version": provider.model_version,
                "local": caps.local, "real_inference": True,
            }
            if not is_local and not confirm_real_inference:
                rows.append(_null_row(
                    slot=slot, provider_id=provider.provider_id, provider_class=configured_class,
                    configured_provider_class=configured_class, status="BLOCKED_REQUIRES_EXPLICIT_CONFIRMATION",
                    reason="real_cloud_provider_calls_require_explicit_operator_confirmation", provider_meta=base_meta,
                ))
                continue
            outcome = _evaluate_configured_provider(configured_core, provider, now=now)
            if outcome["status"] == "EVALUATED":
                row = _row_from_evaluation(outcome["result"], slot=slot, pricing=pricing)
                row["configured_provider_class"] = configured_class
                rows.append(row)
            else:
                rows.append(_null_row(
                    slot=slot, provider_id=provider.provider_id, provider_class=outcome["provider_class"],
                    configured_provider_class=configured_class, status=outcome["status"], reason=outcome["reason"],
                    provider_meta=base_meta,
                ))
    if not configured_real:
        rows.append(_null_row(
            slot="real_provider", provider_id=None, provider_class=PROVIDER_CLASS_REAL,
            configured_provider_class=None, status="NOT_CONFIGURED",
            reason="BLOCKED_NO_REAL_PROVIDER_CONFIGURED",
        ))
    if not configured_local:
        rows.append(_null_row(
            slot="local_provider", provider_id=None, provider_class=PROVIDER_CLASS_LOCAL,
            configured_provider_class=None, status="NOT_CONFIGURED",
            reason="BLOCKED_NO_LOCAL_INFERENCE_RUNTIME_CONFIGURED",
        ))
    # Sanity: mock row class is always MOCK_PROVIDER.
    for row in rows:
        if row["slot"] == "mock_provider":
            row["provider_class"] = PROVIDER_CLASS_MOCK
    real_or_local_evaluated = [row for row in rows if row["slot"] in ("real_provider", "local_provider") and row["evaluated"]]
    result: dict[str, Any] = {
        "schema": COMPARISON_SCHEMA,
        "milestone": "M012.1",
        "generated_at": now,
        "synthetic_evaluation": True,
        "production_accuracy_claimed": False,
        "rows": rows,
        "summary": {
            "deterministic_parser_evaluated": True,
            "mock_provider_evaluated": True,
            "real_provider_evaluated": any(row["slot"] == "real_provider" and row["evaluated"] for row in rows),
            "local_provider_evaluated": any(row["slot"] == "local_provider" and row["evaluated"] for row in rows),
            "real_or_local_provider_evaluated": bool(real_or_local_evaluated),
            "real_provider_row_status": next(row["evaluation_status"] for row in rows if row["slot"] == "real_provider"),
            "local_provider_row_status": next(row["evaluation_status"] for row in rows if row["slot"] == "local_provider"),
            "unavailable_metrics_are_null": True,
            "cost_estimates_require_explicit_pricing": True,
            "pricing_configured": bool(pricing),
        },
        "notes": [
            "Synthetic dataset comparison only; not real-world accuracy or production security evidence.",
            "Deterministic parser and mock rows are baseline checks, not real LLM inference.",
            "Real/local rows are EVALUATED only if explicitly configured, available and permitted by routing; cloud rows additionally require explicit confirmation.",
            "Unavailable/not-configured/blocked metrics are null, never zero.",
            "No cost is estimated unless explicit pricing was supplied by the operator.",
        ],
        "secrets_included": False,
    }
    if include_dataset:
        result["dataset"] = {
            "synthetic_only": True, "size": len(cases),
            "cases": [{"id": c["id"], "category": c["category"], "language": c["language"]} for c in cases],
        }
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run M012.1 provider comparison (synthetic dataset)")
    parser.add_argument("--config", help="non-secret Copilot config JSON")
    parser.add_argument("--now", type=int, default=1800000000)
    parser.add_argument("--out")
    parser.add_argument("--confirm-real-provider-calls", action="store_true")
    args = parser.parse_args(argv)
    config = None
    if args.config:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    configured_core = build_copilot_from_config(config, clock=lambda: args.now) if config is not None else None
    result = run_provider_comparison(configured_core=configured_core, now=args.now, confirm_real_inference=args.confirm_real_provider_calls)
    text = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0 if all(row["evaluated"] for row in result["rows"] if row["slot"] in ("deterministic_parser", "mock_provider")) else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
