"""Schemas, classifications and strict structured-output validation for Copilot (M012)."""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence

COPILOT_RESPONSE_SCHEMA = "copilot-response-v1"
INTENT_EXTRACTION_SCHEMA = "copilot-intent-extraction-v1"
EXPLANATION_SCHEMA = "copilot-explanation-v1"
AUDIT_EVENT_SCHEMA = "copilot-audit-event-v1"

TASK_INTENT_PARSING = "INTENT_PARSING"
TASK_INVOICE_EXPLANATION = "INVOICE_EXPLANATION"
TASK_RISK_EXPLANATION = "RISK_EXPLANATION"
TASK_POLICY_EXPLANATION = "POLICY_EXPLANATION"
TASK_TREASURY_SUMMARY = "TREASURY_SUMMARY"
TASK_AUDIT_SUMMARY = "AUDIT_SUMMARY"
TASK_CATEGORIES = (
    TASK_INTENT_PARSING, TASK_INVOICE_EXPLANATION, TASK_RISK_EXPLANATION,
    TASK_POLICY_EXPLANATION, TASK_TREASURY_SUMMARY, TASK_AUDIT_SUMMARY,
)

# Data classifications (ordered from least to most sensitive).
CLASS_PUBLIC = "PUBLIC"
CLASS_INTERNAL = "INTERNAL"
CLASS_CONFIDENTIAL = "CONFIDENTIAL"
CLASS_RESTRICTED = "RESTRICTED"
# SECRET is never sent to any model provider (local, cloud or mock).
CLASS_SECRET = "SECRET"
DATA_CLASSIFICATIONS = (CLASS_PUBLIC, CLASS_INTERNAL, CLASS_CONFIDENTIAL, CLASS_RESTRICTED, CLASS_SECRET)
_CLASS_RANK = {name: index for index, name in enumerate(DATA_CLASSIFICATIONS)}

STATUS_READY = "DRAFT_READY"
STATUS_NEEDS_CLARIFICATION = "NEEDS_CLARIFICATION"
STATUS_INVALID_REQUEST = "INVALID_REQUEST"
STATUS_UNSUPPORTED_OPERATION = "UNSUPPORTED_OPERATION"
STATUS_PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
STATUS_INVALID_MODEL_OUTPUT = "INVALID_MODEL_OUTPUT"
STATUS_OK = "OK"
STATUS_CONTEXT_NOT_FOUND = "CONTEXT_NOT_FOUND"

INTENT_RESPONSE_STATUSES = (
    STATUS_READY, STATUS_NEEDS_CLARIFICATION, STATUS_INVALID_REQUEST,
    STATUS_UNSUPPORTED_OPERATION, STATUS_PROVIDER_UNAVAILABLE, STATUS_INVALID_MODEL_OUTPUT,
)
EXPLANATION_RESPONSE_STATUSES = (
    STATUS_OK, STATUS_CONTEXT_NOT_FOUND, STATUS_UNSUPPORTED_OPERATION,
    STATUS_PROVIDER_UNAVAILABLE, STATUS_INVALID_MODEL_OUTPUT,
)

DRAFT_SCHEMA = "cipherus-copilot-payment-intent-draft-v1"
MAX_INPUT_CHARS = 4000
MAX_OUTPUT_CHARS = 16000
MAX_CONTEXT_CHARS = 12000


class SchemaValidationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def validate_classification(value: Any) -> str:
    if value not in _CLASS_RANK:
        raise ValueError(f"unknown data classification {value!r}; expected one of {DATA_CLASSIFICATIONS}")
    return str(value)


def max_classification(*values: str) -> str:
    best = CLASS_PUBLIC
    for value in values:
        validate_classification(value)
        if _CLASS_RANK[value] > _CLASS_RANK[best]:
            best = value
    return best


def _is_str_or_none(name: str, value: Any, *, max_length: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SchemaValidationError("invalid_type", f"{name} must be a string or null")
    if len(value) > max_length:
        raise SchemaValidationError("field_too_long", f"{name} exceeds maximum length {max_length}")
    if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in value):
        raise SchemaValidationError("invalid_control_character", f"{name} contains control characters")
    return value


def _validate_string_list(name: str, value: Any, *, max_items: int, max_item_length: int, allow_empty_items: bool = False) -> list[str]:
    if not isinstance(value, list):
        raise SchemaValidationError("invalid_type", f"{name} must be a list of strings")
    if len(value) > max_items:
        raise SchemaValidationError("too_many_items", f"{name} exceeds maximum item count {max_items}")
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise SchemaValidationError("invalid_type", f"{name}[{index}] must be a string")
        if len(item) > max_item_length:
            raise SchemaValidationError("field_too_long", f"{name}[{index}] exceeds maximum length {max_item_length}")
        if not allow_empty_items and not item.strip():
            raise SchemaValidationError("empty_item", f"{name}[{index}] must not be empty")
        if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in item):
            raise SchemaValidationError("invalid_control_character", f"{name}[{index}] contains control characters")
        result.append(item)
    return result


def _require_object(data: Any, schema_name: str) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise SchemaValidationError("invalid_schema", f"{schema_name} output must be a JSON object")
    return dict(data)


def _check_keys(data: Mapping[str, Any], expected: Sequence[str], schema_name: str) -> None:
    expected_set = set(expected)
    actual = set(data)
    missing = sorted(expected_set - actual)
    extra = sorted(actual - expected_set)
    if missing or extra:
        parts = []
        if missing:
            parts.append(f"missing={missing}")
        if extra:
            parts.append(f"unexpected={extra}")
        raise SchemaValidationError("invalid_schema", f"{schema_name} keys mismatch: {', '.join(parts)}")


def validate_intent_extraction(data: Any) -> dict[str, Any]:
    """Strict schema for model-produced natural-language extraction (untrusted input)."""
    obj = _require_object(data, INTENT_EXTRACTION_SCHEMA)
    fields = (
        "amount", "currency", "network", "recipient_name", "recipient_address",
        "invoice_id", "memo", "description", "ambiguities",
    )
    _check_keys(obj, fields, INTENT_EXTRACTION_SCHEMA)
    result: dict[str, Any] = {}
    limits = {
        "amount": 64, "currency": 16, "network": 64, "recipient_name": 128,
        "recipient_address": 256, "invoice_id": 128, "memo": 256, "description": 512,
    }
    for name, limit in limits.items():
        result[name] = _is_str_or_none(name, obj[name], max_length=limit)
    result["ambiguities"] = _validate_string_list("ambiguities", obj["ambiguities"], max_items=20, max_item_length=80)
    return result


def validate_explanation_output(data: Any) -> dict[str, Any]:
    """Strict schema for provider explanatory interpretation (still non-authoritative)."""
    obj = _require_object(data, EXPLANATION_SCHEMA)
    _check_keys(obj, ("interpretation", "recommendations", "uncertainties"), EXPLANATION_SCHEMA)
    interpretation = obj["interpretation"]
    if not isinstance(interpretation, str) or not interpretation.strip():
        raise SchemaValidationError("invalid_type", "interpretation must be a non-empty string")
    if len(interpretation) > 4000:
        raise SchemaValidationError("field_too_long", "interpretation exceeds maximum length 4000")
    if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in interpretation):
        raise SchemaValidationError("invalid_control_character", "interpretation contains control characters")
    return {
        "interpretation": interpretation,
        "recommendations": _validate_string_list("recommendations", obj["recommendations"], max_items=10, max_item_length=300),
        "uncertainties": _validate_string_list("uncertainties", obj["uncertainties"], max_items=10, max_item_length=300),
    }


def parse_strict_json(text: Any, *, max_chars: int) -> Any:
    """Parse JSON rejecting non-finite numbers/duplicate keys is handled by callers where needed."""
    if not isinstance(text, str):
        raise SchemaValidationError("invalid_type", "model output must be a string")
    if len(text) > max_chars:
        raise SchemaValidationError("output_too_large", f"model output exceeds maximum size {max_chars} characters")

    def _reject_constant(value: str) -> Any:
        raise SchemaValidationError("invalid_json", f"non-finite JSON number is not allowed: {value}")

    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise SchemaValidationError("duplicate_json_key", f"duplicate JSON key is not allowed: {key!r}")
            result[key] = value
        return result

    try:
        return json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_reject_duplicates)
    except SchemaValidationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise SchemaValidationError("invalid_json", f"model output is not valid JSON: {type(exc).__name__}") from exc


def validate_model_output(schema_name: str, data: Any) -> dict[str, Any]:
    if schema_name == INTENT_EXTRACTION_SCHEMA:
        return validate_intent_extraction(data)
    if schema_name == EXPLANATION_SCHEMA:
        return validate_explanation_output(data)
    raise SchemaValidationError("unknown_schema", f"unknown Copilot output schema {schema_name!r}")
