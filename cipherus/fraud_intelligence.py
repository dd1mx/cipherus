"""AI Fraud Intelligence inference, explainability and risk fusion.

The layer is advisory/restrictive only: it never signs approvals, never
broadcasts payments and never authorizes a payment by itself. It fails safe:
missing, corrupted, incompatible or under-informed models produce
``INDETERMINATE`` / ``MODEL_UNAVAILABLE`` assessments that recommend review and
never ``ALLOW``.

Fusion with the deterministic Milestone 004 risk is separate and explicit:

* deterministic findings, AI findings and the combined assessment are reported
  separately;
* the combined level is the maximum of the deterministic and AI levels (an
  indeterminate/unavailable AI assessment floors the AI side to MEDIUM-review);
* the combined score is ``max(deterministic, ai)`` plus a small deterministic
  corroboration bonus (+5) when both independent assessments are elevated, and
  is floored at 20 for an indeterminate/unavailable AI result. The combined
  level is never reduced by the AI result and never relies on adding two
  unrelated scores;
* deterministic critical findings always keep the recommendation ``BLOCK``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping

from .fraud_features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SPECS,
    FeatureSpec,
    FeatureValidationError,
    FraudFeatureContext,
    extract_features,
    feature_context_from_invoice,
)
from .fraud_model import FraudModel, FraudModelError
from .fraud_store import FRAUD_PROCESSING_VERSION, FraudStore
from .fraud_training import load_model_with_metadata
from .invoice_duplicates import DuplicateResult
from .invoice_matching import InvoiceMatchResult
from .invoice_parser import NormalizedInvoice
from .invoice_risk import RiskAssessment, RiskContext, assess_invoice as assess_invoice_deterministic
from .invoice_verification import InvoiceVerificationResult
from .policies import FraudPolicyContext, InvoicePolicyContext

AI_PROCESSING_VERSION = FRAUD_PROCESSING_VERSION

STATUS_ASSESSED = "ASSESSED"
STATUS_INDETERMINATE = "INDETERMINATE"
STATUS_MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
STATUS_INVALID_FEATURES = "INVALID_FEATURES"
STATUS_INCOMPATIBLE_SCHEMA = "INCOMPATIBLE_SCHEMA"

PREDICTION_NORMAL = "NORMAL"
PREDICTION_SUSPICIOUS = "SUSPICIOUS"
PREDICTION_INDETERMINATE = "INDETERMINATE"
PREDICTION_UNAVAILABLE = "UNAVAILABLE"

RISK_LOW = "LOW"
RISK_MEDIUM = "MEDIUM"
RISK_HIGH = "HIGH"
RISK_CRITICAL = "CRITICAL"
RISK_UNKNOWN = "UNKNOWN"

ACTION_ALLOW = "ALLOW"
ACTION_REVIEW = "REQUIRE_REVIEW"
ACTION_APPROVAL = "REQUIRE_APPROVAL"
ACTION_BLOCK = "BLOCK"

_ACTION_RANK = {ACTION_ALLOW: 0, ACTION_REVIEW: 1, ACTION_APPROVAL: 2, ACTION_BLOCK: 3}
_LEVEL_RANK = {RISK_LOW: 0, RISK_MEDIUM: 1, RISK_HIGH: 2, RISK_CRITICAL: 3}

FUSION_METHOD = "deterministic-max-with-corroboration-v1"
CORROBORATION_BONUS = 5
INDETERMINATE_SCORE_FLOOR = 20

# AI reason codes (distinct from deterministic Milestone 004 codes).
UNEXPECTED_RECIPIENT_CHANGE = "UNEXPECTED_RECIPIENT_CHANGE"
AMOUNT_DEVIATION = "AMOUNT_DEVIATION"
UNUSUAL_INVOICE_FREQUENCY = "UNUSUAL_INVOICE_FREQUENCY"
UNUSUAL_INVOICE_ID_STRUCTURE = "UNUSUAL_INVOICE_ID_STRUCTURE"
SIMILAR_INVOICE_WITH_DIFFERENCES = "SIMILAR_INVOICE_WITH_DIFFERENCES"
SUSPICIOUS_ATTRIBUTE_COMBINATION = "SUSPICIOUS_ATTRIBUTE_COMBINATION"
ISSUER_HISTORY_RISK = "ISSUER_HISTORY_RISK"
UNTRUSTED_ISSUER_CONTEXT = "UNTRUSTED_ISSUER_CONTEXT"
NEW_ISSUER_HIGH_VALUE = "NEW_ISSUER_HIGH_VALUE"
DOCUMENT_EVIDENCE_ANOMALY = "DOCUMENT_EVIDENCE_ANOMALY"
RECIPIENT_AND_AMOUNT_ANOMALY = "RECIPIENT_AND_AMOUNT_ANOMALY"
AMOUNT_AND_ID_ANOMALY = "AMOUNT_AND_ID_ANOMALY"
FREQUENCY_AND_AMOUNT_ANOMALY = "FREQUENCY_AND_AMOUNT_ANOMALY"
INSUFFICIENT_FEATURE_COVERAGE = "INSUFFICIENT_FEATURE_COVERAGE"
NON_FINITE_MODEL_OUTPUT = "NON_FINITE_MODEL_OUTPUT"
MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
INVALID_FEATURES = "INVALID_FEATURES"
INCOMPATIBLE_SCHEMA = "INCOMPATIBLE_SCHEMA"

# Fusion reason codes.
DETERMINISTIC_BLOCK_PRESERVED = "DETERMINISTIC_BLOCK_PRESERVED"
AI_INDETERMINATE_FAIL_SAFE = "AI_INDETERMINATE_FAIL_SAFE"
AI_RESTRICTION_ESCALATED = "AI_RESTRICTION_ESCALATED"
DETERMINISTIC_AND_AI_CORROBORATION = "DETERMINISTIC_AND_AI_CORROBORATION"

REASON_TEXT: dict[str, str] = {
    UNEXPECTED_RECIPIENT_CHANGE: "the payment destination is new for this issuer's authorized history",
    AMOUNT_DEVIATION: "the invoice amount deviates from the issuer's historical amount range",
    UNUSUAL_INVOICE_FREQUENCY: "invoice activity in the recent period is elevated relative to the issuer baseline",
    UNUSUAL_INVOICE_ID_STRUCTURE: "the invoice identifier pattern differs from the issuer's prior invoices",
    SIMILAR_INVOICE_WITH_DIFFERENCES: "the invoice is similar to a prior invoice but payment details differ",
    SUSPICIOUS_ATTRIBUTE_COMBINATION: "several individually plausible attributes form an unusual combination",
    ISSUER_HISTORY_RISK: "the issuer's prior history contains verification failures, duplicate flags or recipient churn",
    UNTRUSTED_ISSUER_CONTEXT: "the issuer is not in the explicitly trusted context",
    NEW_ISSUER_HIGH_VALUE: "a high-value invoice comes from an issuer with no authorized payment history",
    DOCUMENT_EVIDENCE_ANOMALY: "deterministic document evidence contains errors or conflicting fields",
    RECIPIENT_AND_AMOUNT_ANOMALY: "a new payment destination is combined with an amount above the historical range",
    AMOUNT_AND_ID_ANOMALY: "an unusual invoice identifier is combined with an elevated amount",
    FREQUENCY_AND_AMOUNT_ANOMALY: "a frequency spike is combined with a positive amount deviation",
    INSUFFICIENT_FEATURE_COVERAGE: "too few features are available for a reliable model assessment",
    NON_FINITE_MODEL_OUTPUT: "the model produced a non-finite output",
    MODEL_UNAVAILABLE: "no valid fraud model artifact is available",
    INVALID_FEATURES: "the supplied feature values are invalid",
    INCOMPATIBLE_SCHEMA: "the feature schema is incompatible with the loaded model",
}

EXPECTED_REFERENCE: dict[str, str] = {
    "amount_log_minor": "typical log amount for the issuer's currency",
    "log_amount_ratio_to_median": "~0 (amount close to issuer median)",
    "amount_excess_over_max_ratio": "0 (within issuer historical maximum)",
    "amount_below_min_ratio": "0 (not below issuer historical minimum)",
    "amount_robust_deviation": "within +/- 3 robust deviations",
    "tax_to_subtotal_ratio": "issuer's typical tax/subtotal ratio",
    "line_item_count": "issuer's typical line-item count",
    "invoice_age_days": "recent invoice age consistent with its issue date",
    "days_until_due": "positive time until due date",
    "invoice_id_similarity_to_last": "high similarity to the issuer's ID pattern",
    "invoice_id_pattern_change": "0 (same identifier pattern as prior invoices)",
    "duplicate_similarity_max": "0 (no similar prior invoice)",
    "duplicate_outcome_level": "0 (NO_DUPLICATE)",
    "missing_required_field_count": "0",
    "verification_error_count": "0",
    "parse_issue_count": "0",
    "conflicting_instructions_flag": "0",
    "recipient_known_to_issuer": "1 (known authorized recipient)",
    "recipient_new_for_issuer": "0 (known authorized recipient)",
    "issuer_known": "1 (issuer has authorized history)",
    "issuer_trusted": "1 (explicitly trusted issuer)",
    "issuer_prior_verification_failure_rate": "0",
    "issuer_prior_duplicate_rate": "0",
    "recipient_change_frequency": "low recipient churn",
    "invoices_last_30_days": "consistent with the issuer's normal invoice rate",
    "invoice_frequency_spike": "0 (no spike over expected rate)",
    "cross_new_recipient_amount_excess": "0",
    "cross_recipient_change_duplicate_similarity": "0",
    "cross_id_change_amount_excess": "0",
    "cross_frequency_spike_amount_deviation": "0",
}

LIMITATIONS: tuple[str, ...] = (
    "Trained and evaluated on synthetic data only; synthetic metrics do not establish real-world fraud-detection capability.",
    "The risk score is an uncalibrated anomaly score, not a probability of fraud.",
    "Feature contributions are model attributions and do not prove causation.",
    "Missing features are imputed with training medians; low feature coverage returns INDETERMINATE.",
    "The AI layer never authorizes, signs or broadcasts payments; the Treasury Policy Engine keeps final authority.",
)


def _action_for_risk_level(level: str) -> str:
    if level == RISK_CRITICAL:
        return ACTION_BLOCK
    if level == RISK_HIGH:
        return ACTION_APPROVAL
    if level == RISK_MEDIUM:
        return ACTION_REVIEW
    return ACTION_ALLOW


def _max_action(*actions: str) -> str:
    return max(actions, key=lambda action: _ACTION_RANK[action])


def _format_observed(value: float | None, imputed: bool, median: float | None = None) -> str:
    if value is None:
        return f"missing (imputed median {median:.4g})" if median is not None else "missing"
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.4f}"


@dataclass(frozen=True)
class FeatureContribution:
    feature: str
    description: str
    observed: float | None
    observed_display: str
    expected: str | None
    imputed: bool
    contribution: float  # additive model units (log-odds); not causation
    direction: str  # INCREASES_RISK | DECREASES_RISK | NEUTRAL

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature": self.feature,
            "description": self.description,
            "observed": self.observed,
            "observed_display": self.observed_display,
            "expected": self.expected,
            "imputed": self.imputed,
            "contribution": round(self.contribution, 6),
            "direction": self.direction,
        }


@dataclass(frozen=True)
class FraudPrediction:
    status: str
    prediction: str
    risk_score: int | None
    risk_level: str
    recommended_action: str
    reasons: tuple[str, ...]
    explanation: str
    contributions: tuple[FeatureContribution, ...]
    features: dict[str, float | None]
    imputed_features: tuple[str, ...]
    missing_features: tuple[str, ...]
    feature_coverage: float
    confidence: str
    confidence_basis: str
    model_version: str
    feature_schema_version: str
    model_artifact_hash: str | None
    backend: str | None
    dataset_version: str | None
    dataset_hash: str | None
    assessed_at: int
    score_is_probability: bool = False
    limitations: tuple[str, ...] = LIMITATIONS
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "prediction": self.prediction,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "recommended_action": self.recommended_action,
            "reasons": list(self.reasons),
            "explanation": self.explanation,
            "contributions": [item.to_dict() for item in self.contributions],
            "features": {name: self.features.get(name) for name in FEATURE_NAMES},
            "imputed_features": list(self.imputed_features),
            "missing_features": list(self.missing_features),
            "feature_coverage": round(self.feature_coverage, 6),
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "model_version": self.model_version,
            "feature_schema_version": self.feature_schema_version,
            "model_artifact_hash": self.model_artifact_hash,
            "backend": self.backend,
            "dataset_version": self.dataset_version,
            "dataset_hash": self.dataset_hash,
            "assessed_at": self.assessed_at,
            "score_is_probability": False,
            "limitations": list(self.limitations),
            "error_code": self.error_code,
        }


@dataclass(frozen=True)
class CombinedAssessment:
    """Separate deterministic risk, AI risk and their deterministic fusion."""

    deterministic: RiskAssessment
    ai: FraudPrediction
    combined_risk_score: int
    combined_risk_level: str
    recommended_action: str
    reason_codes: tuple[str, ...]
    explanation: str
    fusion_method: str
    corroboration_bonus: int
    invoice_policy_context: InvoicePolicyContext
    fraud_policy_context: FraudPolicyContext
    limitations: tuple[str, ...] = LIMITATIONS

    @property
    def policy_contexts(self) -> dict[str, Any]:
        return {
            "invoice": {
                "risk_level": self.invoice_policy_context.risk_level,
                "risk_score": self.invoice_policy_context.risk_score,
                "verification_passed": self.invoice_policy_context.verification_passed,
                "reason_codes": list(self.invoice_policy_context.reason_codes),
                "duplicate_outcome": self.invoice_policy_context.duplicate_outcome,
                "match_outcome": self.invoice_policy_context.match_outcome,
            },
            "fraud": {
                "status": self.fraud_policy_context.status,
                "ai_risk_level": self.fraud_policy_context.ai_risk_level,
                "ai_risk_score": self.fraud_policy_context.ai_risk_score,
                "combined_risk_level": self.fraud_policy_context.combined_risk_level,
                "recommended_action": self.fraud_policy_context.recommended_action,
                "reason_codes": list(self.fraud_policy_context.reason_codes),
            },
        }

    def to_dict(self, *, include_ai_details: bool = True) -> dict[str, Any]:
        ai_dict = self.ai.to_dict()
        if not include_ai_details:
            ai_dict = {
                key: ai_dict[key]
                for key in (
                    "status", "prediction", "risk_score", "risk_level", "recommended_action",
                    "reasons", "explanation", "model_version", "feature_schema_version",
                    "model_artifact_hash", "assessed_at", "score_is_probability", "error_code",
                )
            }
        return {
            "deterministic_risk": self.deterministic.to_dict(),
            "ai_risk": ai_dict,
            "combined_risk": {
                "risk_score": self.combined_risk_score,
                "risk_level": self.combined_risk_level,
                "corroboration_bonus": self.corroboration_bonus,
                "method": self.fusion_method,
                "score_is_probability": False,
            },
            "reason_codes": list(self.reason_codes),
            "recommended_action": self.recommended_action,
            "explanation": self.explanation,
            "fusion_method": self.fusion_method,
            "policy_contexts": self.policy_contexts,
            "limitations": list(self.limitations),
        }


def derive_reason_codes(features: Mapping[str, float | None]) -> tuple[str, ...]:
    """Derive deterministic observed-indicator reason codes from feature values."""

    def value(name: str) -> float | None:
        raw = features.get(name)
        return None if raw is None else float(raw)

    reasons: set[str] = set()
    recipient_new = value("recipient_new_for_issuer")
    excess = value("amount_excess_over_max_ratio")
    below = value("amount_below_min_ratio")
    robust = value("amount_robust_deviation")
    id_sim = value("invoice_id_similarity_to_last")
    id_change = value("invoice_id_pattern_change")
    dup_sim = value("duplicate_similarity_max")
    dup_level = value("duplicate_outcome_level")
    spike = value("invoice_frequency_spike")
    count_30 = value("invoices_last_30_days")
    cross_recipient_amount = value("cross_new_recipient_amount_excess")
    cross_dup = value("cross_recipient_change_duplicate_similarity")
    cross_id_amount = value("cross_id_change_amount_excess")
    cross_freq_amount = value("cross_frequency_spike_amount_deviation")

    if recipient_new is not None and recipient_new >= 1.0:
        reasons.add(UNEXPECTED_RECIPIENT_CHANGE)
    if (excess is not None and excess >= 0.30) or (robust is not None and abs(robust) >= 3.0) or (below is not None and below >= 0.70):
        reasons.add(AMOUNT_DEVIATION)
    if (spike is not None and spike >= 2.0) or (count_30 is not None and count_30 >= 6.0):
        reasons.add(UNUSUAL_INVOICE_FREQUENCY)
    if (id_change is not None and id_change >= 1.0) or (id_sim is not None and id_sim < 0.55):
        reasons.add(UNUSUAL_INVOICE_ID_STRUCTURE)
    if (dup_sim is not None and dup_sim >= 0.70) and (
        (recipient_new is not None and recipient_new >= 1.0) or (dup_level is not None and dup_level >= 1.0)
    ):
        reasons.add(SIMILAR_INVOICE_WITH_DIFFERENCES)
    if cross_recipient_amount is not None and cross_recipient_amount >= 0.20:
        reasons.add(RECIPIENT_AND_AMOUNT_ANOMALY)
    if cross_id_amount is not None and cross_id_amount >= 0.35:
        reasons.add(AMOUNT_AND_ID_ANOMALY)
    if cross_freq_amount is not None and cross_freq_amount >= 2.0:
        reasons.add(FREQUENCY_AND_AMOUNT_ANOMALY)
    if cross_dup is not None and cross_dup >= 0.50:
        reasons.add(SIMILAR_INVOICE_WITH_DIFFERENCES)
    if reasons & {RECIPIENT_AND_AMOUNT_ANOMALY, AMOUNT_AND_ID_ANOMALY, FREQUENCY_AND_AMOUNT_ANOMALY}:
        reasons.add(SUSPICIOUS_ATTRIBUTE_COMBINATION)
    failure_rate = value("issuer_prior_verification_failure_rate")
    duplicate_rate = value("issuer_prior_duplicate_rate")
    churn = value("recipient_change_frequency")
    if (failure_rate is not None and failure_rate >= 0.25) or (duplicate_rate is not None and duplicate_rate >= 0.25) or (churn is not None and churn >= 0.75):
        reasons.add(ISSUER_HISTORY_RISK)
    trusted = value("issuer_trusted")
    if trusted is not None and trusted == 0.0:
        reasons.add(UNTRUSTED_ISSUER_CONTEXT)
    issuer_known = value("issuer_known")
    amount_log = value("amount_log_minor")
    if issuer_known is not None and issuer_known == 0.0 and amount_log is not None and amount_log >= 11.5:
        reasons.add(NEW_ISSUER_HIGH_VALUE)
    verification_errors = value("verification_error_count")
    missing_fields = value("missing_required_field_count")
    parse_issues = value("parse_issue_count")
    conflicting = value("conflicting_instructions_flag")
    if (
        (verification_errors is not None and verification_errors >= 1.0)
        or (missing_fields is not None and missing_fields >= 1.0)
        or (conflicting is not None and conflicting >= 1.0)
        or (parse_issues is not None and parse_issues >= 2.0)
    ):
        reasons.add(DOCUMENT_EVIDENCE_ANOMALY)
    return tuple(sorted(reasons))


class FraudIntelligence:
    """Loads a verified model artifact and produces fail-safe fraud predictions."""

    def __init__(
        self,
        *,
        model: FraudModel | None = None,
        model_dir: str | Path | None = None,
        model_version: str | None = None,
        clock: Any = None,
    ):
        self._clock = clock or time.time
        self.model: FraudModel | None = None
        self.model_metadata: dict[str, Any] = {}
        self._load_error: FraudModelError | None = None
        if model is not None:
            if not isinstance(model, FraudModel):
                raise TypeError("model must be a FraudModel or None")
            self.model = model
            self.model_metadata = {
                "model_version": model.model_version,
                "backend": model.backend,
                "artifact_sha256": model.artifact_hash,
                "feature_schema_version": model.feature_schema_version,
                "feature_schema_hash": model.feature_schema_hash,
                "dataset_version": model.dataset_version,
                "dataset_hash": model.dataset_hash,
            }
        elif model_dir is not None:
            try:
                loaded, metadata = load_model_with_metadata(model_dir, model_version=model_version)
            except FraudModelError as exc:
                self._load_error = exc
            else:
                self.model = loaded
                self.model_metadata = metadata
        else:
            self._load_error = FraudModelError("model_not_found", "no fraud model or model directory configured")

    @property
    def model_available(self) -> bool:
        return self.model is not None

    @property
    def load_error(self) -> FraudModelError | None:
        return self._load_error

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise ValueError("now must be a non-negative integer Unix timestamp")
        return current

    # -- failure-safe predictions -----------------------------------------

    def _failure_prediction(
        self,
        *,
        status: str,
        error_code: str,
        reason: str,
        explanation: str,
        now: int,
        features: Mapping[str, float | None] | None = None,
        coverage: float = 0.0,
    ) -> FraudPrediction:
        reasons = (error_code,)
        return FraudPrediction(
            status=status,
            prediction=PREDICTION_INDETERMINATE if status != STATUS_MODEL_UNAVAILABLE else PREDICTION_UNAVAILABLE,
            risk_score=None,
            risk_level=RISK_UNKNOWN,
            recommended_action=ACTION_REVIEW,
            reasons=reasons,
            explanation=explanation,
            contributions=(),
            features=dict(features or {name: None for name in FEATURE_NAMES}),
            imputed_features=(),
            missing_features=tuple(name for name in FEATURE_NAMES if not features or features.get(name) is None),
            feature_coverage=coverage,
            confidence="LOW",
            confidence_basis=f"fail-safe path: {reason}",
            model_version=self.model.model_version if self.model is not None else "unavailable",
            feature_schema_version=self.model.feature_schema_version if self.model is not None else FEATURE_SCHEMA_VERSION,
            model_artifact_hash=self.model.artifact_hash if self.model is not None else None,
            backend=self.model.backend if self.model is not None else None,
            dataset_version=self.model.dataset_version if self.model is not None else None,
            dataset_hash=self.model.dataset_hash if self.model is not None else None,
            assessed_at=now,
            error_code=error_code,
        )

    # -- inference ---------------------------------------------------------

    def assess_features(self, context: FraudFeatureContext, *, now: int | None = None) -> FraudPrediction:
        """Run feature extraction + model inference on a structured context."""
        current = self._now(now)
        if not isinstance(context, FraudFeatureContext):
            raise TypeError("context must be a FraudFeatureContext")
        if context.now is None:
            context = replace(context, now=current)
        try:
            vector = extract_features(context)
        except FeatureValidationError as exc:
            status = STATUS_INCOMPATIBLE_SCHEMA if exc.code == "schema_version_mismatch" else STATUS_INVALID_FEATURES
            code = INCOMPATIBLE_SCHEMA if exc.code == "schema_version_mismatch" else INVALID_FEATURES
            return self._failure_prediction(
                status=status, error_code=code, reason=exc.message,
                explanation=f"AI assessment is not possible: {exc.message}. Fail-safe review is required; deterministic findings remain in force.",
                now=current,
            )
        raw_features = vector.as_dict()
        coverage = vector.coverage()
        if self.model is None:
            error = self._load_error or FraudModelError("model_not_found", "no fraud model configured")
            code = MODEL_UNAVAILABLE
            return self._failure_prediction(
                status=STATUS_MODEL_UNAVAILABLE, error_code=code, reason=f"{error.code}: {error.message}",
                explanation=(
                    "AI assessment is unavailable because no valid fraud model artifact could be loaded "
                    f"({error.code}). Fail-safe review is required; a missing model never becomes ALLOW."
                ),
                now=current, features=raw_features, coverage=coverage,
            )
        model = self.model
        try:
            model_score = model.score(vector)
        except FraudModelError as exc:
            if exc.code in ("feature_schema_mismatch", "feature_schema_hash_mismatch"):
                status, code = STATUS_INCOMPATIBLE_SCHEMA, INCOMPATIBLE_SCHEMA
            else:
                status, code = STATUS_INVALID_FEATURES, INVALID_FEATURES
            return self._failure_prediction(
                status=status, error_code=code, reason=f"{exc.code}: {exc.message}",
                explanation=f"AI assessment could not be completed ({exc.code}); fail-safe review is required.",
                now=current, features=raw_features, coverage=coverage,
            )
        reasons = derive_reason_codes(raw_features)
        common = dict(
            features=raw_features,
            imputed_features=model_score.imputed_features,
            missing_features=model_score.missing_features,
            feature_coverage=model_score.coverage,
            model_version=model.model_version,
            feature_schema_version=model.feature_schema_version,
            model_artifact_hash=model.artifact_hash,
            backend=model.backend,
            dataset_version=model.dataset_version,
            dataset_hash=model.dataset_hash,
            assessed_at=current,
        )
        if model_score.status != "OK" or model_score.risk_score is None or model_score.score is None:
            indeterminate_code = (
                INSUFFICIENT_FEATURE_COVERAGE
                if model_score.indeterminate_reason == "INSUFFICIENT_FEATURE_COVERAGE"
                else NON_FINITE_MODEL_OUTPUT
            )
            coverage_pct = int(round(model_score.coverage * 100))
            return FraudPrediction(
                status=STATUS_INDETERMINATE,
                prediction=PREDICTION_INDETERMINATE,
                risk_score=None,
                risk_level=RISK_UNKNOWN,
                recommended_action=ACTION_REVIEW,
                reasons=(indeterminate_code,),
                explanation=(
                    f"AI assessment is INDETERMINATE ({indeterminate_code}): feature coverage is {coverage_pct}% "
                    f"(minimum {int(round(model.thresholds['min_coverage'] * 100))}%). The model cannot make a reliable "
                    "assessment; fail-safe review is required and deterministic findings remain in force."
                ),
                contributions=(),
                confidence="LOW",
                confidence_basis=model_score.confidence_basis,
                **common,
            )

        # Assemble explainability contributions: top features by |contribution|.
        imputed_set = set(model_score.imputed_features)
        contributions: list[FeatureContribution] = []
        for name in FEATURE_NAMES:
            spec: FeatureSpec = FEATURE_SPECS[name]
            raw_value = raw_features.get(name)
            contrib = model_score.contributions.get(name, 0.0)
            if contrib > 1e-9:
                direction = "INCREASES_RISK"
            elif contrib < -1e-9:
                direction = "DECREASES_RISK"
            else:
                direction = "NEUTRAL"
            contributions.append(
                FeatureContribution(
                    feature=name,
                    description=spec.description,
                    observed=raw_value,
                    observed_display=_format_observed(raw_value, name in imputed_set, model.medians[FEATURE_NAMES.index(name)]),
                    expected=EXPECTED_REFERENCE.get(name),
                    imputed=name in imputed_set,
                    contribution=float(contrib),
                    direction=direction,
                )
            )
        contributions.sort(key=lambda item: (-abs(item.contribution), item.feature))
        top_contributions = tuple(contributions[:8])
        positive = [item for item in contributions if item.direction == "INCREASES_RISK"][:4]
        risk_level = model_score.risk_level
        action = _action_for_risk_level(risk_level)
        # Explanation text.
        sentences: list[str] = []
        if risk_level == RISK_LOW:
            sentences.append(
                f"The model assessed the invoice as low anomaly (score {model_score.risk_score}/100, LOW); no strong anomaly pattern was detected."
            )
        else:
            sentences.append(
                f"The model assessed the invoice as {risk_level} anomaly (score {model_score.risk_score}/100, predicted {model_score.predicted_label})."
            )
        if positive:
            top_text = "; ".join(
                f"{item.feature}={item.observed_display} ({'+' if item.contribution >= 0 else ''}{item.contribution:.3f} model units)"
                for item in positive[:3]
            )
            sentences.append(f"Largest risk-increasing model contributions: {top_text}.")
        if reasons:
            sentences.append("Observed indicators: " + "; ".join(REASON_TEXT.get(code, code) for code in reasons) + ".")
        else:
            sentences.append("No elevated observed indicators were found in the structured features.")
        if model_score.missing_features:
            sentences.append(
                f"{len(model_score.missing_features)} feature(s) were missing and imputed with training medians."
            )
        sentences.append("Feature attributions explain the model output, not causation; the score is not a probability of fraud.")
        return FraudPrediction(
            status=STATUS_ASSESSED,
            prediction=model_score.predicted_label,
            risk_score=model_score.risk_score,
            risk_level=risk_level,
            recommended_action=action,
            reasons=reasons,
            explanation=" ".join(sentences),
            contributions=top_contributions,
            confidence=model_score.confidence,
            confidence_basis=model_score.confidence_basis,
            **common,
        )

    def assess_invoice(
        self,
        invoice: NormalizedInvoice,
        *,
        verification: InvoiceVerificationResult,
        duplicates: DuplicateResult,
        match: InvoiceMatchResult | None = None,
        history: Any = (),
        trusted_issuer: bool | None = None,
        deterministic_risk: RiskAssessment | None = None,
        risk_context: RiskContext | None = None,
        now: int | None = None,
    ) -> CombinedAssessment:
        """Assess a Milestone 004 invoice and fuse with deterministic risk."""
        if not isinstance(invoice, NormalizedInvoice):
            raise TypeError("invoice must be a NormalizedInvoice")
        if not isinstance(verification, InvoiceVerificationResult):
            raise TypeError("verification must be an InvoiceVerificationResult")
        if not isinstance(duplicates, DuplicateResult):
            raise TypeError("duplicates must be a DuplicateResult")
        current = self._now(now)
        deterministic = deterministic_risk
        if deterministic is None:
            deterministic = assess_invoice_deterministic(
                invoice, verification, duplicates, match, context=risk_context, now=current
            )
        if not isinstance(deterministic, RiskAssessment):
            raise TypeError("deterministic_risk must be a RiskAssessment or None")
        feature_context = feature_context_from_invoice(
            invoice,
            verification=verification,
            duplicates=duplicates,
            history=history,
            trusted_issuer=trusted_issuer,
            now=current,
        )
        ai = self.assess_features(feature_context, now=current)
        return fuse_assessment(deterministic, ai)


def fuse_assessment(deterministic: RiskAssessment, ai: FraudPrediction) -> CombinedAssessment:
    """Deterministically fuse deterministic Milestone 004 risk with AI risk.

    Rules (``deterministic-max-with-corroboration-v1``):

    1. Deterministic level and AI level are kept separate in the output.
    2. The combined level is ``max(deterministic_level, effective_ai_level)``;
       an INDETERMINATE/MODEL_UNAVAILABLE AI result has an effective level of
       MEDIUM (review), never LOW/ALLOW. The AI can never lower the combined
       level.
    3. Deterministic critical blocks (failed verification, exact duplicate,
       mismatch, CRITICAL risk or deterministic BLOCK) always keep the combined
       recommendation ``BLOCK`` regardless of the AI result.
    4. Combined score = ``max(deterministic_score, effective_ai_score)`` plus a
       fixed +5 corroboration bonus when both assessments are independently
       elevated (>= MEDIUM), capped at 100; an indeterminate AI result floors
       the effective AI score at 20. The level is not reduced if the arithmetic
       score would map lower.
    5. The recommended action is the strongest of: deterministic-recommended
       policy action, action implied by combined level, and AI fail-safe
       review. AI can only add restrictions.
    """
    if not isinstance(deterministic, RiskAssessment):
        raise TypeError("deterministic must be a RiskAssessment")
    if not isinstance(ai, FraudPrediction):
        raise TypeError("ai must be a FraudPrediction")

    det_level = deterministic.risk_level
    if det_level not in _LEVEL_RANK:
        det_level = RISK_HIGH
    det_action = {
        "PROCEED_UNDER_TREASURY_POLICY": ACTION_ALLOW,
        "REQUIRE_REVIEW": ACTION_REVIEW,
        "REQUIRE_ADDITIONAL_APPROVAL": ACTION_APPROVAL,
        "BLOCK": ACTION_BLOCK,
    }.get(deterministic.recommended_action, ACTION_BLOCK)
    det_blocked = (
        det_action == ACTION_BLOCK
        or det_level == RISK_CRITICAL
        or deterministic.verification_status != "PASSED"
        or deterministic.duplicate_status == "EXACT_DUPLICATE"
        or deterministic.match_status == "MISMATCH"
    )

    ai_assessed = ai.status == STATUS_ASSESSED and ai.risk_level in _LEVEL_RANK
    if ai_assessed:
        effective_ai_level = ai.risk_level
        effective_ai_score = int(ai.risk_score if ai.risk_score is not None else 0)
        ai_action = ai.recommended_action if ai.recommended_action in _ACTION_RANK else _action_for_risk_level(ai.risk_level)
        ai_elevated = _LEVEL_RANK[effective_ai_level] >= 1
    else:
        effective_ai_level = RISK_MEDIUM
        effective_ai_score = INDETERMINATE_SCORE_FLOOR
        ai_action = ACTION_REVIEW
        ai_elevated = False

    combined_level = max((det_level, effective_ai_level), key=lambda level: _LEVEL_RANK[level])
    det_elevated = _LEVEL_RANK[det_level] >= 1
    bonus = CORROBORATION_BONUS if (ai_assessed and det_elevated and ai_elevated) else 0
    combined_score = min(100, max(int(deterministic.risk_score), effective_ai_score) + bonus)

    level_action = _action_for_risk_level(combined_level)
    if det_blocked:
        final_action = ACTION_BLOCK
        # A deterministic block must not be reported as a lower combined level.
        if _LEVEL_RANK[combined_level] < _LEVEL_RANK[det_level]:
            combined_level = det_level
    else:
        final_action = _max_action(det_action, ai_action, level_action)
        if not ai_assessed and _ACTION_RANK[final_action] < _ACTION_RANK[ACTION_REVIEW]:
            final_action = ACTION_REVIEW
        # Fail-safe: a non-assessed AI result can never be combined with ALLOW.
        if not ai_assessed and final_action == ACTION_ALLOW:
            final_action = ACTION_REVIEW
            combined_level = RISK_MEDIUM

    reasons: set[str] = set(deterministic.reason_codes) | set(ai.reasons)
    if det_blocked:
        reasons.add(DETERMINISTIC_BLOCK_PRESERVED)
    if not ai_assessed:
        reasons.add(AI_INDETERMINATE_FAIL_SAFE)
    if bonus:
        reasons.add(DETERMINISTIC_AND_AI_CORROBORATION)
    if _ACTION_RANK[final_action] > _ACTION_RANK[det_action]:
        reasons.add(AI_RESTRICTION_ESCALATED)
    reason_codes = tuple(sorted(reasons))

    # Policy context (validated by dataclass) — non-assessed never ALLOW.
    recommended = final_action
    if not ai_assessed and recommended == ACTION_ALLOW:  # pragma: no cover - defensive
        recommended = ACTION_REVIEW
    fraud_context = FraudPolicyContext(
        status=ai.status,
        ai_risk_level=ai.risk_level,
        ai_risk_score=ai.risk_score,
        combined_risk_level=combined_level,
        recommended_action=recommended,
        reason_codes=reason_codes,
    )
    invoice_context = deterministic.to_policy_context()

    det_summary = (
        f"Deterministic risk {det_level} ({deterministic.risk_score}/100, recommended {deterministic.recommended_action})"
        + (f" with findings {', '.join(deterministic.reason_codes)}" if deterministic.reason_codes else "")
        + "."
    )
    ai_summary = (
        f"AI risk {ai.risk_level} ({ai.risk_score if ai.risk_score is not None else 'n/a'}/100, "
        f"status {ai.status}, recommended {ai.recommended_action})."
    )
    combined_summary = (
        f"Fused assessment: {combined_level} risk (score {combined_score}/100), recommended action {recommended}."
    )
    if det_blocked:
        combined_summary += " Deterministic block/critical findings are preserved regardless of the AI result."
    if not ai_assessed:
        combined_summary += " AI assessment is indeterminate/unavailable, so fail-safe review is required and never ALLOW."
    explanation = " ".join((det_summary, ai_summary, combined_summary, ai.explanation))

    return CombinedAssessment(
        deterministic=deterministic,
        ai=ai,
        combined_risk_score=combined_score,
        combined_risk_level=combined_level,
        recommended_action=recommended,
        reason_codes=reason_codes,
        explanation=explanation,
        fusion_method=FUSION_METHOD,
        corroboration_bonus=bonus,
        invoice_policy_context=invoice_context,
        fraud_policy_context=fraud_context,
    )


# ---------------------------------------------------------------------------
# Persistence helper
# ---------------------------------------------------------------------------


def persist_assessment(
    store: FraudStore,
    assessment: CombinedAssessment,
    *,
    invoice_record_id: str | None = None,
    intent_id: str | None = None,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Append a CombinedAssessment to a :class:`FraudStore` without raw content."""
    if not isinstance(store, FraudStore):
        raise TypeError("store must be a FraudStore")
    if not isinstance(assessment, CombinedAssessment):
        raise TypeError("assessment must be a CombinedAssessment")
    ai = assessment.ai
    ai_dict = ai.to_dict()
    return store.insert_assessment(
        feature_schema_version=ai.feature_schema_version,
        model_version=ai.model_version,
        model_artifact_hash=ai.model_artifact_hash or "unavailable",
        dataset_version=ai.dataset_version,
        dataset_hash=ai.dataset_hash,
        status=ai.status,
        prediction=ai.prediction,
        risk_score=ai.risk_score,
        risk_level=ai.risk_level,
        recommended_action=assessment.recommended_action,
        combined_risk_level=assessment.combined_risk_level,
        combined_risk_score=assessment.combined_risk_score,
        reason_codes=assessment.reason_codes,
        explanation=assessment.explanation,
        contributions={item.feature: round(item.contribution, 6) for item in ai.contributions},
        features=ai.features,
        feature_coverage=ai.feature_coverage,
        confidence=ai.confidence,
        deterministic=assessment.deterministic.to_dict(),
        ai={
            key: ai_dict[key]
            for key in (
                "status", "prediction", "risk_score", "risk_level", "recommended_action", "reasons",
                "explanation", "contributions", "confidence", "confidence_basis", "feature_coverage",
                "model_version", "feature_schema_version", "model_artifact_hash", "backend",
                "assessed_at", "score_is_probability", "error_code",
            )
        },
        combined={
            "risk_score": assessment.combined_risk_score,
            "risk_level": assessment.combined_risk_level,
            "method": assessment.fusion_method,
            "corroboration_bonus": assessment.corroboration_bonus,
            "score_is_probability": False,
        },
        policy_contexts=assessment.policy_contexts,
        invoice_record_id=invoice_record_id,
        intent_id=intent_id,
        processing_version=AI_PROCESSING_VERSION,
        created_at=created_at,
    )
