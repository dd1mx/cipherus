"""Versioned, deterministic feature extraction for the AI Fraud Intelligence Layer.

All features are derived from structured invoice data and an explicitly supplied
authorized-payment history. No wallet secrets, private keys, seed phrases, RPC
credentials or shielded transaction relationships are ever used.

Money handling: the exact integer minor-unit amounts remain the source of truth
for payments and deterministic policy. For *model analysis only* they are mapped
to documented floating-point representations (logarithms/ratios); these values
are never used to construct or modify a payment amount.

Schema version: ``fraud-features-v1``. Every feature below has a stable name,
definition, source, numerical range and missing-value behaviour. Missing data is
represented as ``None`` and handled explicitly by the model backend (never
silently replaced by zero).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from difflib import SequenceMatcher
from typing import Any, Iterable, Mapping

FEATURE_SCHEMA_VERSION = "fraud-features-v1"

# Missing-value policy constants.
MISSING_ALLOWED = "ALLOWED_AS_NONE"
MISSING_ZERO = "ZERO_WHEN_ABSENT"  # caller may provide explicit 0; extraction never guesses


class FeatureValidationError(ValueError):
    """Structured feature validation failure with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    description: str
    source: str
    kind: str  # log | ratio | flag | count | days | similarity
    min_value: float
    max_value: float
    missing_policy: str = MISSING_ALLOWED

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "source": self.source,
            "kind": self.kind,
            "min_value": self.min_value,
            "max_value": self.max_value,
            "missing_policy": self.missing_policy,
        }


def _spec(name: str, description: str, source: str, kind: str, lo: float, hi: float) -> FeatureSpec:
    return FeatureSpec(name, description, source, kind, lo, hi)


# Order is part of the schema (artifact columns follow this order).
FEATURES: tuple[FeatureSpec, ...] = (
    _spec("amount_log_minor", "ln(1 + invoice amount in integer minor units)", "invoice.amount_minor", "log", 0.0, 40.0),
    _spec("log_amount_ratio_to_median", "ln((amount+1)/(issuer historical median+1)); >=2 same-currency prior invoices required", "invoice.amount_minor + history.amount_minor", "ratio", -12.0, 12.0),
    _spec("amount_excess_over_max_ratio", "max(0, ln((amount+1)/(issuer historical max+1)))", "invoice.amount_minor + history.amount_minor", "ratio", 0.0, 12.0),
    _spec("amount_below_min_ratio", "max(0, ln((issuer historical min+1)/(amount+1)))", "invoice.amount_minor + history.amount_minor", "ratio", 0.0, 12.0),
    _spec("amount_robust_deviation", "(amount - median) / (1.4826 * MAD or fallback scale); >=3 same-currency prior invoices required", "invoice.amount_minor + history.amount_minor", "ratio", -25.0, 25.0),
    _spec("tax_to_subtotal_ratio", "tax_amount_minor / subtotal_minor when both are valid and subtotal > 0", "invoice.tax_amount_minor + invoice.subtotal_minor", "ratio", 0.0, 5.0),
    _spec("line_item_count", "Number of valid/parsed line items on the invoice", "invoice.line_items", "count", 0.0, 200.0),
    _spec("invoice_age_days", "(evaluation date - issue_date) in days (UTC); negative if future-dated", "invoice.issue_date + now", "days", -3650.0, 3650.0),
    _spec("days_until_due", "(due_date - evaluation date) in days (UTC); negative when past due", "invoice.due_date + now", "days", -3650.0, 3650.0),
    _spec("invoice_id_length", "Length of the normalized invoice identifier", "invoice.invoice_id", "count", 0.0, 128.0),
    _spec("invoice_id_digit_ratio", "Fraction of digits in the invoice identifier", "invoice.invoice_id", "ratio", 0.0, 1.0),
    _spec("invoice_id_similarity_to_last", "Maximum SequenceMatcher ratio between this invoice ID and prior issuer invoice IDs", "invoice.invoice_id + history.invoice_id", "similarity", 0.0, 1.0),
    _spec("invoice_id_pattern_change", "1 if the digit-masked ID pattern differs from the latest prior invoice ID, else 0", "invoice.invoice_id + history.invoice_id", "flag", 0.0, 1.0),
    _spec("duplicate_similarity_max", "Highest duplicate similarity score / 100 from deterministic duplicate detection (0 when none)", "duplicates.matches", "similarity", 0.0, 1.0),
    _spec("duplicate_outcome_level", "NO_DUPLICATE=0, POSSIBLE_DUPLICATE=1, LIKELY_DUPLICATE=2, EXACT_DUPLICATE=3", "duplicates.outcome", "count", 0.0, 3.0),
    _spec("missing_required_field_count", "Count of required invoice fields that are not VALID", "invoice required fields", "count", 0.0, 20.0),
    _spec("verification_error_count", "Count of deterministic verification findings with severity ERROR or CRITICAL", "verification.findings", "count", 0.0, 50.0),
    _spec("parse_issue_count", "Count of parser issues recorded on the normalized invoice", "invoice.parse_issues", "count", 0.0, 50.0),
    _spec("conflicting_instructions_flag", "1 if conflicting payment instructions were detected, else 0", "invoice parse issues / verification", "flag", 0.0, 1.0),
    _spec("recipient_known_to_issuer", "1 if the payment destination appears in the issuer's authorized history, 0 if not; missing without history", "invoice.payment_destination + history.recipient", "flag", 0.0, 1.0),
    _spec("recipient_new_for_issuer", "1 if history exists and the payment destination is new for this issuer, else 0; missing without history", "invoice.payment_destination + history.recipient", "flag", 0.0, 1.0),
    _spec("issuer_known", "1 if any prior invoice for this issuer is in the authorized history, else 0", "history.issuer", "flag", 0.0, 1.0),
    _spec("issuer_trusted", "1 if the issuer is in the explicit trusted context, 0 if explicitly untrusted, missing if not supplied", "explicit trusted_issuer context", "flag", 0.0, 1.0),
    _spec("issuer_prior_invoice_count", "ln(1 + number of prior invoices in the issuer history)", "history", "log", 0.0, 10.0),
    _spec("issuer_prior_currency_mismatch", "1 if the invoice currency differs from the latest prior invoice currency; missing without history", "invoice.currency + history.currency", "flag", 0.0, 1.0),
    _spec("issuer_prior_verification_failure_rate", "Fraction of prior issuer invoices that failed deterministic verification", "history.verification_passed", "ratio", 0.0, 1.0),
    _spec("issuer_prior_duplicate_rate", "Fraction of prior issuer invoices flagged as duplicates", "history.duplicate_flagged", "ratio", 0.0, 1.0),
    _spec("recipient_change_frequency", "Distinct authorized recipients in history divided by history size", "history.recipient", "ratio", 0.0, 1.0),
    _spec("days_since_previous_invoice", "(current issue_date - latest prior issue_date) in days", "invoice.issue_date + history.issue_date", "days", -3650.0, 3650.0),
    _spec("invoices_last_30_days", "Prior invoices in the 30 days before the current issue date plus the current invoice", "invoice.issue_date + history.issue_date", "count", 0.0, 100.0),
    _spec("invoice_frequency_spike", "max(0, invoices_last_30_days - expected count from the historical rate); >=2 prior invoices required", "invoice.issue_date + history.issue_date", "count", 0.0, 100.0),
    _spec("cross_new_recipient_amount_excess", "recipient_new_for_issuer * amount_excess_over_max_ratio", "cross-feature", "ratio", 0.0, 12.0),
    _spec("cross_recipient_change_duplicate_similarity", "recipient_new_for_issuer * duplicate_similarity_max", "cross-feature", "similarity", 0.0, 1.0),
    _spec("cross_id_change_amount_excess", "(1 - invoice_id_similarity_to_last) * amount_excess_over_max_ratio", "cross-feature", "ratio", 0.0, 12.0),
    _spec("cross_frequency_spike_amount_deviation", "ln(1 + invoice_frequency_spike) * max(0, amount_robust_deviation)", "cross-feature", "ratio", 0.0, 25.0),
)

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURES)
FEATURE_INDEX: dict[str, int] = {name: index for index, name in enumerate(FEATURE_NAMES)}
FEATURE_SPECS: dict[str, FeatureSpec] = {spec.name: spec for spec in FEATURES}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def feature_schema_hash() -> str:
    payload = {
        "schema_version": FEATURE_SCHEMA_VERSION,
        "features": [spec.to_dict() for spec in FEATURES],
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


FEATURE_SCHEMA_HASH = feature_schema_hash()


def describe_features() -> list[dict[str, Any]]:
    return [spec.to_dict() for spec in FEATURES]


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

_DUPLICATE_LEVELS = {"NO_DUPLICATE": 0, "POSSIBLE_DUPLICATE": 1, "LIKELY_DUPLICATE": 2, "EXACT_DUPLICATE": 3}
_DIGIT_RE = re.compile(r"\d")
_NUMS_RE = re.compile(r"\d+")


@dataclass(frozen=True)
class HistoricalInvoice:
    """One prior, already-authorized invoice/payment record for the issuer baseline.

    Only structured fields are stored. No transaction secrets or raw documents.
    """

    invoice_id: str | None
    amount_minor: int
    currency: str
    issue_date: str
    recipient: str | None
    verification_passed: bool = True
    duplicate_flagged: bool = False
    line_item_count: int = 1
    tax_ratio: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "invoice_id": self.invoice_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "issue_date": self.issue_date,
            "recipient": self.recipient,
            "verification_passed": self.verification_passed,
            "duplicate_flagged": self.duplicate_flagged,
            "line_item_count": self.line_item_count,
            "tax_ratio": self.tax_ratio,
        }

    @staticmethod
    def from_dict(data: Mapping[str, Any]) -> "HistoricalInvoice":
        if not isinstance(data, Mapping):
            raise FeatureValidationError("invalid_history", "history entries must be objects")
        amount = data.get("amount_minor")
        if type(amount) is not int or amount <= 0:
            raise FeatureValidationError("invalid_history", "history amount_minor must be a positive integer")
        invoice_id = data.get("invoice_id")
        currency = data.get("currency")
        issue_date = data.get("issue_date")
        recipient = data.get("recipient")
        if not isinstance(currency, str) or not currency:
            raise FeatureValidationError("invalid_history", "history currency must be a non-empty string")
        if not isinstance(issue_date, str):
            raise FeatureValidationError("invalid_history", "history issue_date must be a string")
        if invoice_id is not None and not isinstance(invoice_id, str):
            raise FeatureValidationError("invalid_history", "history invoice_id must be a string or None")
        if recipient is not None and not isinstance(recipient, str):
            raise FeatureValidationError("invalid_history", "history recipient must be a string or None")
        tax_ratio = data.get("tax_ratio")
        if tax_ratio is not None and (isinstance(tax_ratio, bool) or not isinstance(tax_ratio, (int, float))):
            raise FeatureValidationError("invalid_history", "history tax_ratio must be numeric or None")
        return HistoricalInvoice(
            invoice_id=invoice_id,
            amount_minor=amount,
            currency=currency,
            issue_date=issue_date,
            recipient=recipient,
            verification_passed=bool(data.get("verification_passed", True)),
            duplicate_flagged=bool(data.get("duplicate_flagged", False)),
            line_item_count=int(data.get("line_item_count", 1)),
            tax_ratio=float(tax_ratio) if tax_ratio is not None else None,
        )


@dataclass(frozen=True)
class FraudFeatureContext:
    """Structured, privacy-safe input for fraud feature extraction."""

    invoice_id: str | None = None
    issuer_name: str | None = None
    amount_minor: int | None = None
    currency: str | None = None
    issue_date: str | None = None
    due_date: str | None = None
    description: str | None = None
    recipient: str | None = None
    subtotal_minor: int | None = None
    tax_minor: int | None = None
    line_item_count: int | None = None
    verification_passed: bool | None = None
    verification_error_count: int = 0
    missing_required_field_count: int = 0
    parse_issue_count: int = 0
    conflicting_instructions: bool = False
    duplicate_outcome: str = "NO_DUPLICATE"
    max_duplicate_similarity: float = 0.0
    history: tuple[HistoricalInvoice, ...] = ()
    trusted_issuer: bool | None = None
    now: int | None = None

    def __post_init__(self) -> None:
        if isinstance(self.history, (str, bytes)):
            raise FeatureValidationError("invalid_history", "history must be a sequence of HistoricalInvoice")
        items = tuple(self.history)
        if any(not isinstance(item, HistoricalInvoice) for item in items):
            raise FeatureValidationError("invalid_history", "history must contain HistoricalInvoice objects")
        object.__setattr__(self, "history", items)
        if self.amount_minor is not None and (type(self.amount_minor) is not int or self.amount_minor < 0):
            raise FeatureValidationError("invalid_input", "amount_minor must be a non-negative integer or None")
        if self.duplicate_outcome not in _DUPLICATE_LEVELS:
            raise FeatureValidationError("invalid_input", "unknown duplicate_outcome")
        if self.trusted_issuer is not None and not isinstance(self.trusted_issuer, bool):
            raise FeatureValidationError("invalid_input", "trusted_issuer must be boolean or None")
        if self.now is not None and (type(self.now) is not int or self.now < 0):
            raise FeatureValidationError("invalid_input", "now must be a non-negative integer or None")

    def to_dict(self) -> dict[str, Any]:
        return {
            "invoice_id": self.invoice_id,
            "issuer_name": self.issuer_name,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "issue_date": self.issue_date,
            "due_date": self.due_date,
            "description": self.description,
            "recipient": self.recipient,
            "subtotal_minor": self.subtotal_minor,
            "tax_minor": self.tax_minor,
            "line_item_count": self.line_item_count,
            "verification_passed": self.verification_passed,
            "verification_error_count": self.verification_error_count,
            "missing_required_field_count": self.missing_required_field_count,
            "parse_issue_count": self.parse_issue_count,
            "conflicting_instructions": self.conflicting_instructions,
            "duplicate_outcome": self.duplicate_outcome,
            "max_duplicate_similarity": self.max_duplicate_similarity,
            "history": [item.to_dict() for item in self.history],
            "trusted_issuer": self.trusted_issuer,
            "now": self.now,
        }

    @staticmethod
    def from_dict(data: Mapping[str, Any]) -> "FraudFeatureContext":
        if not isinstance(data, Mapping):
            raise FeatureValidationError("invalid_input", "feature context must be an object")
        known = {
            "invoice_id", "issuer_name", "amount_minor", "currency", "issue_date", "due_date",
            "description", "recipient", "subtotal_minor", "tax_minor", "line_item_count",
            "verification_passed", "verification_error_count", "missing_required_field_count",
            "parse_issue_count", "conflicting_instructions", "duplicate_outcome",
            "max_duplicate_similarity", "history", "trusted_issuer", "now",
        }
        unknown = set(data) - known
        if unknown:
            raise FeatureValidationError("invalid_input", f"unknown context field(s): {', '.join(sorted(unknown))}")
        history_raw = data.get("history", ())
        if isinstance(history_raw, (str, bytes, Mapping)):
            raise FeatureValidationError("invalid_history", "history must be a list")
        history = tuple(HistoricalInvoice.from_dict(item) for item in history_raw)
        return FraudFeatureContext(
            invoice_id=data.get("invoice_id"),
            issuer_name=data.get("issuer_name"),
            amount_minor=data.get("amount_minor"),
            currency=data.get("currency"),
            issue_date=data.get("issue_date"),
            due_date=data.get("due_date"),
            description=data.get("description"),
            recipient=data.get("recipient"),
            subtotal_minor=data.get("subtotal_minor"),
            tax_minor=data.get("tax_minor"),
            line_item_count=data.get("line_item_count"),
            verification_passed=data.get("verification_passed"),
            verification_error_count=int(data.get("verification_error_count", 0) or 0),
            missing_required_field_count=int(data.get("missing_required_field_count", 0) or 0),
            parse_issue_count=int(data.get("parse_issue_count", 0) or 0),
            conflicting_instructions=bool(data.get("conflicting_instructions", False)),
            duplicate_outcome=str(data.get("duplicate_outcome", "NO_DUPLICATE")),
            max_duplicate_similarity=float(data.get("max_duplicate_similarity", 0.0) or 0.0),
            history=history,
            trusted_issuer=data.get("trusted_issuer"),
            now=data.get("now"),
        )


# ---------------------------------------------------------------------------
# Feature vector with strict validation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FeatureVector:
    """Validated, schema-versioned feature values (None = missing)."""

    schema_version: str
    values: tuple[float | None, ...]

    @property
    def schema_hash(self) -> str:
        if self.schema_version != FEATURE_SCHEMA_VERSION:
            raise FeatureValidationError("schema_version_mismatch", f"unsupported feature schema {self.schema_version!r}")
        return FEATURE_SCHEMA_HASH

    def as_dict(self) -> dict[str, float | None]:
        return {name: self.values[index] for index, name in enumerate(FEATURE_NAMES)}

    def missing_features(self) -> tuple[str, ...]:
        return tuple(name for name, value in self.as_dict().items() if value is None)

    def coverage(self) -> float:
        return (len(FEATURE_NAMES) - len(self.missing_features())) / len(FEATURE_NAMES)


def build_feature_vector(
    values: Mapping[str, Any],
    *,
    schema_version: str = FEATURE_SCHEMA_VERSION,
) -> FeatureVector:
    """Validate and order a raw feature mapping. Missing keys become None."""
    if schema_version != FEATURE_SCHEMA_VERSION:
        raise FeatureValidationError(
            "schema_version_mismatch",
            f"feature schema {schema_version!r} is not supported (expected {FEATURE_SCHEMA_VERSION!r})",
        )
    if not isinstance(values, Mapping):
        raise FeatureValidationError("invalid_feature_type", "feature values must be a mapping")
    unknown = sorted(set(values) - set(FEATURE_INDEX))
    if unknown:
        raise FeatureValidationError("unknown_feature", f"unknown feature(s): {', '.join(unknown)}")
    ordered: list[float | None] = []
    for spec in FEATURES:
        raw = values.get(spec.name)
        if raw is None:
            ordered.append(None)
            continue
        if isinstance(raw, bool):
            if spec.kind != "flag":
                raise FeatureValidationError("invalid_feature_type", f"{spec.name} must be numeric, not boolean")
            numeric = 1.0 if raw else 0.0
        elif isinstance(raw, int):
            numeric = float(raw)
        elif isinstance(raw, float):
            numeric = raw
        else:
            raise FeatureValidationError("invalid_feature_type", f"{spec.name} must be numeric or None")
        if not math.isfinite(numeric):
            raise FeatureValidationError("non_finite_feature", f"{spec.name} must be finite")
        if numeric < spec.min_value or numeric > spec.max_value:
            raise FeatureValidationError(
                "feature_out_of_range",
                f"{spec.name}={numeric} is outside the documented range [{spec.min_value}, {spec.max_value}]",
            )
        if spec.kind == "flag" and numeric not in (0.0, 1.0):
            raise FeatureValidationError("invalid_feature_value", f"{spec.name} must be 0 or 1")
        ordered.append(numeric)
    return FeatureVector(schema_version=schema_version, values=tuple(ordered))


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _today_utc(now: int | None) -> date:
    current = int(datetime.now(tz=timezone.utc).timestamp()) if now is None else now
    return datetime.fromtimestamp(current, tz=timezone.utc).date()


def _id_digit_masked(value: str) -> str:
    return _NUMS_RE.sub("#", value.strip().upper())


def _ratio_id(left: str, right: str) -> float:
    return float(SequenceMatcher(None, left.strip().upper(), right.strip().upper()).ratio())


def _median(values: list[int]) -> float:
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2 == 1:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _clipped(value: float | None, spec: FeatureSpec) -> float | None:
    if value is None or not math.isfinite(value):
        return None
    return max(spec.min_value, min(spec.max_value, float(value)))


def extract_features(context: FraudFeatureContext, *, schema_version: str = FEATURE_SCHEMA_VERSION) -> FeatureVector:
    """Extract the ``fraud-features-v1`` vector from a structured context.

    The function is pure and deterministic: identical context and clock value
    always produce an identical vector.
    """
    if not isinstance(context, FraudFeatureContext):
        raise FeatureValidationError("invalid_input", "context must be a FraudFeatureContext")
    if schema_version != FEATURE_SCHEMA_VERSION:
        raise FeatureValidationError(
            "schema_version_mismatch",
            f"feature schema {schema_version!r} is not supported (expected {FEATURE_SCHEMA_VERSION!r})",
        )
    today = _today_utc(context.now)
    raw: dict[str, float | None] = {}

    amount = context.amount_minor if type(context.amount_minor) is int and context.amount_minor > 0 else None
    raw["amount_log_minor"] = math.log1p(amount) if amount is not None else None

    # History sliced to the issuer's currency for amount statistics; all prior
    # records are expected to be authorized history (caller responsibility).
    history = context.history
    has_history = len(history) > 0
    same_currency = [item for item in history if item.currency == context.currency] if context.currency else []
    same_currency_amounts = [item.amount_minor for item in same_currency]

    median_amount: float | None = _median(same_currency_amounts) if len(same_currency_amounts) >= 2 else None
    if amount is not None and median_amount is not None:
        raw["log_amount_ratio_to_median"] = math.log((amount + 1.0) / (median_amount + 1.0))
    else:
        raw["log_amount_ratio_to_median"] = None

    if amount is not None and same_currency_amounts:
        max_amount = float(max(same_currency_amounts))
        min_amount = float(min(same_currency_amounts))
        raw["amount_excess_over_max_ratio"] = max(0.0, math.log((amount + 1.0) / (max_amount + 1.0)))
        raw["amount_below_min_ratio"] = max(0.0, math.log((min_amount + 1.0) / (amount + 1.0)))
    else:
        raw["amount_excess_over_max_ratio"] = None
        raw["amount_below_min_ratio"] = None

    if amount is not None and len(same_currency_amounts) >= 3 and median_amount is not None:
        deviations = sorted(abs(value - median_amount) for value in same_currency_amounts)
        n = len(deviations)
        mid = n // 2
        mad = float(deviations[mid]) if n % 2 == 1 else (deviations[mid - 1] + deviations[mid]) / 2.0
        scale = 1.4826 * mad if mad > 0 else max(0.25 * median_amount, 1.0)
        raw["amount_robust_deviation"] = (amount - median_amount) / scale
    else:
        raw["amount_robust_deviation"] = None

    subtotal = context.subtotal_minor if type(context.subtotal_minor) is int and context.subtotal_minor > 0 else None
    tax = context.tax_minor if type(context.tax_minor) is int and context.tax_minor >= 0 else None
    raw["tax_to_subtotal_ratio"] = (tax / subtotal) if (subtotal is not None and tax is not None) else None

    raw["line_item_count"] = float(max(0, int(context.line_item_count))) if context.line_item_count is not None else None

    issue = _parse_date(context.issue_date)
    due = _parse_date(context.due_date)
    raw["invoice_age_days"] = float((today - issue).days) if issue is not None else None
    raw["days_until_due"] = float((due - today).days) if due is not None else None

    invoice_id = context.invoice_id.strip() if isinstance(context.invoice_id, str) and context.invoice_id.strip() else None
    if invoice_id is not None:
        raw["invoice_id_length"] = float(len(invoice_id))
        raw["invoice_id_digit_ratio"] = sum(1 for ch in invoice_id if _DIGIT_RE.match(ch)) / len(invoice_id)
    else:
        raw["invoice_id_length"] = None
        raw["invoice_id_digit_ratio"] = None

    prior_ids = [item.invoice_id for item in history if isinstance(item.invoice_id, str) and item.invoice_id.strip()]
    if invoice_id is not None and prior_ids:
        raw["invoice_id_similarity_to_last"] = max(_ratio_id(invoice_id, prior) for prior in prior_ids)
        dated = [(item.issue_date, item.invoice_id) for item in history if isinstance(item.invoice_id, str) and item.invoice_id.strip()]
        dated.sort(key=lambda pair: pair[0])
        latest_id = dated[-1][1] if dated else prior_ids[-1]
        raw["invoice_id_pattern_change"] = 0.0 if _id_digit_masked(invoice_id) == _id_digit_masked(latest_id) else 1.0
    else:
        raw["invoice_id_similarity_to_last"] = None
        raw["invoice_id_pattern_change"] = None

    raw["duplicate_similarity_max"] = max(0.0, min(1.0, float(context.max_duplicate_similarity)))
    raw["duplicate_outcome_level"] = float(_DUPLICATE_LEVELS[context.duplicate_outcome])
    raw["missing_required_field_count"] = float(max(0, context.missing_required_field_count))
    raw["verification_error_count"] = float(max(0, context.verification_error_count))
    raw["parse_issue_count"] = float(max(0, context.parse_issue_count))
    raw["conflicting_instructions_flag"] = 1.0 if context.conflicting_instructions else 0.0

    recipients = {item.recipient for item in history if item.recipient}
    if has_history and context.recipient is not None:
        known = context.recipient in recipients
        raw["recipient_known_to_issuer"] = 1.0 if known else 0.0
        raw["recipient_new_for_issuer"] = 0.0 if known else 1.0
    else:
        raw["recipient_known_to_issuer"] = None
        raw["recipient_new_for_issuer"] = None

    raw["issuer_known"] = 1.0 if has_history else 0.0
    raw["issuer_trusted"] = None if context.trusted_issuer is None else (1.0 if context.trusted_issuer else 0.0)
    raw["issuer_prior_invoice_count"] = math.log1p(len(history))

    if has_history:
        latest = max(history, key=lambda item: item.issue_date)
        raw["issuer_prior_currency_mismatch"] = None if context.currency is None else (0.0 if latest.currency == context.currency else 1.0)
        raw["issuer_prior_verification_failure_rate"] = sum(1 for item in history if not item.verification_passed) / len(history)
        raw["issuer_prior_duplicate_rate"] = sum(1 for item in history if item.duplicate_flagged) / len(history)
        raw["recipient_change_frequency"] = len(recipients) / len(history) if recipients else 0.0
    else:
        raw["issuer_prior_currency_mismatch"] = None
        raw["issuer_prior_verification_failure_rate"] = None
        raw["issuer_prior_duplicate_rate"] = None
        raw["recipient_change_frequency"] = None

    prior_dates = [(_parse_date(item.issue_date), item.issue_date) for item in history]
    valid_prior_dates = sorted(parsed for parsed, _ in prior_dates if parsed is not None)
    if issue is not None and valid_prior_dates:
        latest_prior = valid_prior_dates[-1]
        raw["days_since_previous_invoice"] = float((issue - latest_prior).days)
        window_count = sum(1 for parsed in valid_prior_dates if 0 <= (issue - parsed).days <= 30) + 1
        raw["invoices_last_30_days"] = float(window_count)
        if len(valid_prior_dates) >= 2:
            span_days = max(30, (latest_prior - valid_prior_dates[0]).days)
            expected = len(valid_prior_dates) / span_days * 30.0
            raw["invoice_frequency_spike"] = max(0.0, window_count - expected)
        else:
            raw["invoice_frequency_spike"] = None
    else:
        raw["days_since_previous_invoice"] = None
        raw["invoices_last_30_days"] = None
        raw["invoice_frequency_spike"] = None

    def _known(name: str) -> float | None:
        return raw.get(name)

    recipient_new = _known("recipient_new_for_issuer")
    excess = _known("amount_excess_over_max_ratio")
    raw["cross_new_recipient_amount_excess"] = (
        recipient_new * excess if recipient_new is not None and excess is not None else None
    )
    dup_sim = _known("duplicate_similarity_max")
    raw["cross_recipient_change_duplicate_similarity"] = (
        recipient_new * dup_sim if recipient_new is not None and dup_sim is not None else None
    )
    id_sim = _known("invoice_id_similarity_to_last")
    raw["cross_id_change_amount_excess"] = (
        (1.0 - id_sim) * excess if id_sim is not None and excess is not None else None
    )
    spike = _known("invoice_frequency_spike")
    deviation = _known("amount_robust_deviation")
    raw["cross_frequency_spike_amount_deviation"] = (
        math.log1p(max(0.0, spike)) * max(0.0, deviation) if spike is not None and deviation is not None else None
    )

    clipped: dict[str, float | None] = {}
    for spec in FEATURES:
        clipped[spec.name] = _clipped(raw.get(spec.name), spec)
    return build_feature_vector(clipped, schema_version=schema_version)


# ---------------------------------------------------------------------------
# Adapters from Milestone 004 objects and stored records
# ---------------------------------------------------------------------------


def history_from_invoice_records(
    records: Iterable[Mapping[str, Any]],
    *,
    exclude_record_id: str | None = None,
    before_date: str | None = None,
    now: int | None = None,
    limit: int = 200,
) -> tuple[HistoricalInvoice, ...]:
    """Build authorized-payment baseline history from stored invoice records.

    Only valid normalized fields are used. Records with missing amount/currency
    are skipped. Results are deterministic (ordered by issue_date, record_id).
    """
    today = _today_utc(now).isoformat()
    entries: list[tuple[str, str, HistoricalInvoice]] = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        record_id = str(record.get("record_id", ""))
        if exclude_record_id is not None and record_id == exclude_record_id:
            continue
        normalized = record.get("normalized") or {}
        if not isinstance(normalized, Mapping):
            continue

        def _valid(name: str) -> Any:
            field = normalized.get(name)
            if isinstance(field, Mapping) and field.get("validation_status") == "VALID":
                return field.get("value")
            return None

        amount = _valid("amount_minor")
        currency = _valid("currency")
        issue_date = _valid("issue_date")
        if type(amount) is not int or amount <= 0 or not isinstance(currency, str) or not isinstance(issue_date, str):
            continue
        if before_date is not None and issue_date >= before_date:
            continue
        if issue_date > today:
            continue
        verification = record.get("verification") or {}
        duplicates = record.get("duplicates") or {}
        required_valid = sum(
            1
            for name in (
                "invoice_id", "issuer_name", "amount_minor", "currency", "issue_date",
                "due_date", "payment_destination", "description",
            )
            if _valid(name) is not None
        )
        line_items = normalized.get("line_items") or []
        item = HistoricalInvoice(
            invoice_id=_valid("invoice_id") if isinstance(_valid("invoice_id"), str) else None,
            amount_minor=amount,
            currency=currency,
            issue_date=issue_date,
            recipient=_valid("payment_destination") if isinstance(_valid("payment_destination"), str) else None,
            verification_passed=bool(verification.get("valid")) and required_valid == 8,
            duplicate_flagged=duplicates.get("outcome") in ("EXACT_DUPLICATE", "LIKELY_DUPLICATE", "POSSIBLE_DUPLICATE"),
            line_item_count=len(line_items) if isinstance(line_items, list) else 0,
        )
        entries.append((item.issue_date, record_id, item))
    entries.sort(key=lambda triple: (triple[0], triple[1]))
    return tuple(item for _, _, item in entries[-limit:])


def feature_context_from_invoice(
    invoice: Any,
    *,
    verification: Any = None,
    duplicates: Any = None,
    history: Iterable[HistoricalInvoice] = (),
    trusted_issuer: bool | None = None,
    now: int | None = None,
) -> FraudFeatureContext:
    """Adapt a Milestone 004 ``NormalizedInvoice`` plus evidence into a feature context."""
    from .invoice_parser import REQUIRED_FIELDS

    required_valid = 0
    for name in REQUIRED_FIELDS:
        try:
            field = invoice.field(name)
        except Exception:
            continue
        if field.validation_status == "VALID":
            required_valid += 1

    verification_error_count = 0
    conflicting = False
    if verification is not None:
        verification_error_count = sum(1 for finding in verification.findings if finding.severity in ("ERROR", "CRITICAL"))
        conflicting = conflicting or "CONFLICTING_PAYMENT_INSTRUCTIONS" in verification.codes()
    parse_issues = tuple(getattr(invoice, "parse_issues", ()) or ())
    for issue in parse_issues:
        if getattr(issue, "code", None) == "CONFLICTING_PAYMENT_INSTRUCTIONS":
            conflicting = True

    duplicate_outcome = "NO_DUPLICATE"
    max_similarity = 0.0
    if duplicates is not None:
        duplicate_outcome = duplicates.outcome
        if duplicates.matches:
            max_similarity = max(match.similarity_score for match in duplicates.matches) / 100.0

    line_items = tuple(getattr(invoice, "line_items", ()) or ())
    destination = invoice.payment_destination_value
    trusted = trusted_issuer
    if trusted is None:
        trusted = None  # explicit context only; never inferred from document text

    return FraudFeatureContext(
        invoice_id=invoice.invoice_id_value,
        issuer_name=invoice.issuer_name_value,
        amount_minor=invoice.amount_minor_value,
        currency=invoice.currency_value,
        issue_date=invoice.issue_date_value,
        due_date=invoice.due_date_value,
        description=invoice.description_value,
        recipient=destination,
        subtotal_minor=invoice.valid_value("subtotal_minor"),
        tax_minor=invoice.valid_value("tax_amount_minor"),
        line_item_count=len(line_items),
        verification_passed=bool(verification.valid) if verification is not None else None,
        verification_error_count=verification_error_count,
        missing_required_field_count=len(REQUIRED_FIELDS) - required_valid,
        parse_issue_count=len(parse_issues),
        conflicting_instructions=conflicting,
        duplicate_outcome=duplicate_outcome,
        max_duplicate_similarity=max_similarity,
        history=tuple(history),
        trusted_issuer=trusted,
        now=now,
    )
