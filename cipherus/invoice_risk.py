"""Deterministic, explainable invoice risk assessment.

The score is a fixed rule sum in 0..100, not a probability of fraud. Identical
inputs produce identical scores, reason codes and explanations. An invoice is
never declared legitimate by this module: a LOW score only means the
configured deterministic checks found no elevated indicator.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .invoice_duplicates import (
    EXACT_DUPLICATE,
    LIKELY_DUPLICATE,
    POSSIBLE_DUPLICATE,
    DuplicateResult,
)

# Reason codes reused unchanged from verification/matching:
#   AMOUNT_MISMATCH RECIPIENT_MISMATCH NETWORK_MISMATCH CURRENCY_MISMATCH
#   INVOICE_ID_MISMATCH EXPIRED_INVOICE INVALID_SIGNATURE MISSING_REQUIRED_FIELD
#   FINANCIAL_INCONSISTENCY plus the remaining verification finding codes.
from .invoice_matching import (
    AMOUNT_MISMATCH,
    CHECK_MISMATCH,
    CHECK_MISSING,
    CHECK_REVIEW,
    CURRENCY_CONVERSION_REQUIRED,
    CURRENCY_MISMATCH,
    EXPIRED_INVOICE,
    INCOMPLETE,
    INCOMPLETE_INVOICE,
    INVOICE_ID_MISMATCH,
    MISMATCH,
    MISSING_AMOUNT,
    MISSING_DUE_DATE,
    MISSING_INVOICE_ID,
    MISSING_NETWORK,
    MISSING_PURPOSE,
    MISSING_RECIPIENT,
    NETWORK_MISMATCH,
    PURPOSE_MISMATCH,
    RECIPIENT_MISMATCH,
    REQUIRES_REVIEW,
    InvoiceMatchResult,
)
from .invoice_parser import (
    NormalizedInvoice,
    issuer_key,
    normalize_text_for_fingerprint,
)
from .invoice_verification import (
    AMBIGUOUS_DATE,
    AMOUNT_OUT_OF_RANGE,
    CONFLICTING_PAYMENT_INSTRUCTIONS,
    CURRENCY_INCONSISTENCY,
    DOCUMENT_HASH_MISMATCH,
    DUE_BEFORE_ISSUE,
    EXPIRED_INVOICE,
    FINANCIAL_INCONSISTENCY,
    INVALID_AMOUNT,
    INVALID_DATE,
    INVALID_FIELD,
    INVALID_INVOICE_ID,
    INVALID_LINE_ITEM,
    INVALID_PAYMENT_ADDRESS,
    INVALID_SIGNATURE,
    LINE_ITEM_TOTAL_MISMATCH,
    MISSING_REQUIRED_FIELD,
    SIGNATURE_NOT_VERIFIABLE,
    UNSIGNED_DOCUMENT,
    UNSUPPORTED_CURRENCY,
    UNSUPPORTED_NETWORK,
    InvoiceVerificationResult,
)

# Parser-originated codes that may be passed through verification findings.
AMBIGUOUS_INVOICE_ID = "AMBIGUOUS_INVOICE_ID"
AMBIGUOUS_PAYMENT_DESTINATION = "AMBIGUOUS_PAYMENT_DESTINATION"
OCR_NOT_SUPPORTED = "OCR_NOT_SUPPORTED"
INVALID_CURRENCY = "INVALID_CURRENCY"
INVALID_EMAIL = "INVALID_EMAIL"
INVALID_LINE_ITEMS = "INVALID_LINE_ITEMS"
INVALID_METADATA = "INVALID_METADATA"
AMBIGUOUS_AMOUNT = "AMBIGUOUS_AMOUNT"
NO_EXTRACTABLE_TEXT = "NO_EXTRACTABLE_TEXT"
from .policies import InvoicePolicyContext

RISK_LOW = "LOW"
RISK_MEDIUM = "MEDIUM"
RISK_HIGH = "HIGH"
RISK_CRITICAL = "CRITICAL"

ACTION_PROCEED = "PROCEED_UNDER_TREASURY_POLICY"
ACTION_ADDITIONAL_APPROVAL = "REQUIRE_ADDITIONAL_APPROVAL"
ACTION_REVIEW = "REQUIRE_REVIEW"
ACTION_BLOCK = "BLOCK"

# Risk reason codes (stable, human-explainable; deliberately independent from
# the policy-level INVOICE_* codes).
UNKNOWN_ISSUER = "UNKNOWN_ISSUER"
AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
RECIPIENT_MISMATCH = "RECIPIENT_MISMATCH"
NETWORK_MISMATCH = "NETWORK_MISMATCH"
CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
INVOICE_ID_MISMATCH = "INVOICE_ID_MISMATCH"
INTENT_MISMATCH = "INTENT_MISMATCH"
PURPOSE_MISMATCH = "PURPOSE_MISMATCH"
UNUSUAL_AMOUNT = "UNUSUAL_AMOUNT"
UNEXPECTED_RECIPIENT = "UNEXPECTED_RECIPIENT"
CONFLICTING_PAYMENT_INSTRUCTIONS = "CONFLICTING_PAYMENT_INSTRUCTIONS"
INVALID_SIGNATURE = "INVALID_SIGNATURE"
UNSIGNED_DOCUMENT = "UNSIGNED_DOCUMENT"
SIGNATURE_NOT_VERIFIABLE = "SIGNATURE_NOT_VERIFIABLE"
DOCUMENT_HASH_MISMATCH = "DOCUMENT_HASH_MISMATCH"
MISSING_REQUIRED_FIELD = "MISSING_REQUIRED_FIELD"
FINANCIAL_INCONSISTENCY = "FINANCIAL_INCONSISTENCY"
EXPIRED_INVOICE = "EXPIRED_INVOICE"
INVALID_PAYMENT_ADDRESS = "INVALID_PAYMENT_ADDRESS"
INVALID_AMOUNT = "INVALID_AMOUNT"
UNSUPPORTED_CURRENCY = "UNSUPPORTED_CURRENCY"
VERIFICATION_FAILED = "VERIFICATION_FAILED"
INCOMPLETE_INVOICE = "INCOMPLETE_INVOICE"
INVALID_INVOICE_ID = "INVALID_INVOICE_ID"

_CRITICAL_REASONS = frozenset({EXACT_DUPLICATE, INVALID_SIGNATURE, DOCUMENT_HASH_MISMATCH})

_REASON_POINTS: dict[str, int] = {
    EXACT_DUPLICATE: 100,
    DOCUMENT_HASH_MISMATCH: 100,
    INVALID_SIGNATURE: 90,
    LIKELY_DUPLICATE: 55,
    POSSIBLE_DUPLICATE: 20,
    RECIPIENT_MISMATCH: 55,
    AMOUNT_MISMATCH: 55,
    NETWORK_MISMATCH: 50,
    CURRENCY_MISMATCH: 50,
    INVOICE_ID_MISMATCH: 50,
    INTENT_MISMATCH: 50,
    CONFLICTING_PAYMENT_INSTRUCTIONS: 70,
    EXPIRED_INVOICE: 40,
    INVALID_PAYMENT_ADDRESS: 45,
    INVALID_AMOUNT: 45,
    AMOUNT_OUT_OF_RANGE: 35,
    FINANCIAL_INCONSISTENCY: 35,
    LINE_ITEM_TOTAL_MISMATCH: 30,
    INVALID_LINE_ITEM: 25,
    INVALID_LINE_ITEMS: 25,
    DUE_BEFORE_ISSUE: 30,
    INVALID_DATE: 25,
    AMBIGUOUS_DATE: 25,
    UNSUPPORTED_CURRENCY: 25,
    UNSUPPORTED_NETWORK: 30,
    CURRENCY_INCONSISTENCY: 35,
    INVALID_CURRENCY: 25,
    "AMBIGUOUS_AMOUNT": 40,
    AMBIGUOUS_INVOICE_ID: 25,
    AMBIGUOUS_PAYMENT_DESTINATION: 45,
    INVALID_INVOICE_ID: 20,
    INVALID_FIELD: 12,
    MISSING_REQUIRED_FIELD: 12,
    OCR_NOT_SUPPORTED: 25,
    "NO_EXTRACTABLE_TEXT": 20,
    UNKNOWN_ISSUER: 10,
    UNUSUAL_AMOUNT: 20,
    UNEXPECTED_RECIPIENT: 35,
    UNSIGNED_DOCUMENT: 5,
    SIGNATURE_NOT_VERIFIABLE: 5,
    PURPOSE_MISMATCH: 15,
    CURRENCY_CONVERSION_REQUIRED: 15,
    MISSING_INVOICE_ID: 15,
    MISSING_AMOUNT: 15,
    MISSING_RECIPIENT: 15,
    MISSING_NETWORK: 15,
    "MISSING_CURRENCY": 15,
    MISSING_DUE_DATE: 10,
    MISSING_PURPOSE: 10,
    INCOMPLETE_INVOICE: 15,
    VERIFICATION_FAILED: 0,
    "INVALID_TAX_AMOUNT": 25,
    "INVALID_SUBTOTAL_MINOR": 25,
    "INVALID_SUBTOTAL": 25,
    "INVALID_TAX_AMOUNT_MINOR": 25,
    INVALID_METADATA: 5,
    INVALID_EMAIL: 5,
}

_REASON_DESCRIPTIONS: dict[str, str] = {
    UNKNOWN_ISSUER: "issuer is not in the explicit trusted issuer list; issuer name alone is never trusted",
    AMOUNT_MISMATCH: "invoice amount does not match the Payment Intent",
    RECIPIENT_MISMATCH: "invoice payment destination does not match the Payment Intent recipient",
    NETWORK_MISMATCH: "invoice network does not match the Payment Intent network",
    CURRENCY_MISMATCH: "invoice currency does not match the Payment Intent asset",
    INVOICE_ID_MISMATCH: "invoice ID does not match the Payment Intent invoice_id",
    INTENT_MISMATCH: "invoice does not match the Payment Intent",
    PURPOSE_MISMATCH: "invoice description/purpose differs from the Payment Intent purpose",
    UNUSUAL_AMOUNT: "amount exceeds the configured unusual-amount threshold",
    UNEXPECTED_RECIPIENT: "payment destination is not in the configured expected-recipient set",
    CONFLICTING_PAYMENT_INSTRUCTIONS: "document contains conflicting payment instructions",
    INVALID_SIGNATURE: "issuer signature is invalid or signed by a different key",
    UNSIGNED_DOCUMENT: "document is unsigned; no issuer signature evidence",
    SIGNATURE_NOT_VERIFIABLE: "document format has no verifiable signature container",
    DOCUMENT_HASH_MISMATCH: "document SHA-256 does not match the expected hash",
    MISSING_REQUIRED_FIELD: "one or more required invoice fields are missing",
    FINANCIAL_INCONSISTENCY: "subtotal, tax, line items and total are not financially consistent",
    EXPIRED_INVOICE: "invoice due date has passed",
    INVALID_PAYMENT_ADDRESS: "payment destination is not a valid address for the selected network",
    INVALID_AMOUNT: "amount is invalid or ambiguous",
    UNSUPPORTED_CURRENCY: "currency is not supported",
    VERIFICATION_FAILED: "deterministic invoice verification failed",
    INCOMPLETE_INVOICE: "invoice is missing fields required for Payment Intent matching",
    EXACT_DUPLICATE: "invoice exactly duplicates a previously processed document/invoice",
    LIKELY_DUPLICATE: "invoice is likely a duplicate of a previously processed invoice",
    POSSIBLE_DUPLICATE: "invoice is possibly a duplicate and needs review",
    INVALID_INVOICE_ID: "invoice ID is missing or malformed",
    CURRENCY_CONVERSION_REQUIRED: "invoice currency differs from ZEC; explicit conversion is required",
}


@dataclass(frozen=True)
class RiskContext:
    """Explicit, administrator-supplied context for invoice risk assessment."""

    trusted_issuer_names: tuple[str, ...] = ()
    trusted_issuer_keys: tuple[str, ...] = ()
    expected_recipient_addresses: tuple[str, ...] = ()
    unusual_amount_threshold_minor: int | None = None

    def __post_init__(self) -> None:
        for name in ("trusted_issuer_names", "trusted_issuer_keys", "expected_recipient_addresses"):
            value = getattr(self, name)
            if isinstance(value, (str, bytes)):
                raise ValueError(f"{name} must be a sequence of strings")
            try:
                items = tuple(value)
            except TypeError as exc:
                raise ValueError(f"{name} must be a sequence of strings") from exc
            if any(not isinstance(item, str) or not item.strip() for item in items):
                raise ValueError(f"{name} must contain non-empty strings")
            object.__setattr__(self, name, items)
        if self.unusual_amount_threshold_minor is not None and (
            type(self.unusual_amount_threshold_minor) is not int or self.unusual_amount_threshold_minor < 1
        ):
            raise ValueError("unusual_amount_threshold_minor must be None or a positive integer")

    @property
    def trusted_name_keys(self) -> frozenset[str]:
        return frozenset(normalize_text_for_fingerprint(name) for name in self.trusted_issuer_names)

    @property
    def trusted_keys(self) -> frozenset[str]:
        return frozenset(self.trusted_issuer_keys)

    @property
    def expected_recipients(self) -> frozenset[str]:
        return frozenset(self.expected_recipient_addresses)


@dataclass(frozen=True)
class RiskIndicator:
    code: str
    points: int
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "points": self.points, "explanation": self.explanation}


@dataclass(frozen=True)
class RiskAssessment:
    risk_score: int
    risk_level: str
    reason_codes: tuple[str, ...]
    explanations: tuple[str, ...]
    indicators: tuple[RiskIndicator, ...]
    verification_status: str
    duplicate_status: str
    match_status: str
    recommended_action: str
    score_is_probability: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reason_codes": list(self.reason_codes),
            "explanations": list(self.explanations),
            "indicators": [indicator.to_dict() for indicator in self.indicators],
            "verification_status": self.verification_status,
            "duplicate_status": self.duplicate_status,
            "match_status": self.match_status,
            "recommended_action": self.recommended_action,
            "score_is_probability": False,
        }

    def to_policy_context(self) -> InvoicePolicyContext:
        return InvoicePolicyContext(
            risk_level=self.risk_level,
            risk_score=self.risk_score,
            verification_passed=self.verification_status == "PASSED",
            reason_codes=self.reason_codes,
            duplicate_outcome=self.duplicate_status,
            match_outcome=self.match_status,
        )


def _points_for(code: str) -> int:
    return _REASON_POINTS.get(code, 10)


def assess_invoice(
    invoice: NormalizedInvoice,
    verification: InvoiceVerificationResult,
    duplicates: DuplicateResult,
    match: InvoiceMatchResult | None = None,
    *,
    context: RiskContext | None = None,
    now: int | None = None,
) -> RiskAssessment:
    """Compute a deterministic risk score, level, reasons and recommended action."""
    if not isinstance(invoice, NormalizedInvoice):
        raise TypeError("invoice must be a NormalizedInvoice")
    if not isinstance(verification, InvoiceVerificationResult):
        raise TypeError("verification must be an InvoiceVerificationResult")
    if not isinstance(duplicates, DuplicateResult):
        raise TypeError("duplicates must be a DuplicateResult")
    if match is not None and not isinstance(match, InvoiceMatchResult):
        raise TypeError("match must be an InvoiceMatchResult or None")
    risk_context = context or RiskContext()

    points: dict[str, int] = {}
    descriptions: dict[str, list[str]] = {}

    def add(code: str, pts: int | None = None, explanation: str | None = None) -> None:
        value = _points_for(code) if pts is None else pts
        if code == MISSING_REQUIRED_FIELD:
            points[code] = points.get(code, 0) + value
        else:
            points[code] = max(points.get(code, 0), value)
        text = explanation or _REASON_DESCRIPTIONS.get(code, f"risk indicator {code}")
        bucket = descriptions.setdefault(code, [])
        if text not in bucket:
            bucket.append(text)

    # 1. Verification findings.
    for finding in verification.findings:
        if finding.severity == "INFO":
            continue
        if finding.code == "UNSIGNED_DOCUMENT":
            add(UNSIGNED_DOCUMENT, explanation=finding.message)
        elif finding.code == "SIGNATURE_NOT_VERIFIABLE":
            add(SIGNATURE_NOT_VERIFIABLE, explanation=finding.message)
        elif finding.code == "TRANSPARENT_PAYMENT_ADDRESS":
            add(UNEXPECTED_RECIPIENT, explanation="payment destination has only a transparent receiver")
        elif finding.code == "ISSUER_KEY_NOT_TRUSTED":
            add(UNKNOWN_ISSUER, explanation="issuer signing key is not in the trusted issuer key set")
        elif finding.severity in ("ERROR", "CRITICAL"):
            add(finding.code, explanation=finding.message)
    if not verification.valid:
        add(VERIFICATION_FAILED, 0, "deterministic invoice verification failed; see verification findings")

    # 2. Issuer trust: explicit context only (name and/or signing key).
    signature = invoice.signature
    issuer_trusted = False
    name_key = issuer_key(invoice.issuer_name_value)
    if name_key is not None and name_key in risk_context.trusted_name_keys:
        issuer_trusted = True
    if signature.status == "VALID" and signature.public_key is not None and signature.public_key in risk_context.trusted_keys:
        issuer_trusted = True
    if not issuer_trusted:
        add(UNKNOWN_ISSUER)

    # 3. Duplicate detection outcome.
    if duplicates.outcome == EXACT_DUPLICATE:
        add(EXACT_DUPLICATE, explanation=duplicates.summary)
    elif duplicates.outcome == LIKELY_DUPLICATE:
        add(LIKELY_DUPLICATE, explanation=duplicates.summary)
    elif duplicates.outcome == POSSIBLE_DUPLICATE:
        add(POSSIBLE_DUPLICATE, explanation=duplicates.summary)

    # 4. Payment Intent matching.
    if match is not None:
        for check in match.checks:
            if check.code is None or check.status == "MATCH":
                continue
            if check.status == CHECK_MISMATCH:
                add(check.code, explanation=check.explanation)
            elif check.status in (CHECK_MISSING, CHECK_REVIEW):
                add(check.code, explanation=check.explanation)
        if match.outcome == MISMATCH:
            if not any(code in points for code in (RECIPIENT_MISMATCH, AMOUNT_MISMATCH, NETWORK_MISMATCH, CURRENCY_MISMATCH, INVOICE_ID_MISMATCH, EXPIRED_INVOICE)):
                add(INTENT_MISMATCH, explanation=match.explanation)
        elif match.outcome == INCOMPLETE:
            add(INCOMPLETE_INVOICE, explanation=match.explanation)
        elif match.outcome == REQUIRES_REVIEW:
            # A review-level purpose/currency-conversion reason is already present; make it explicit.
            if not any(code in points for code in (PURPOSE_MISMATCH, CURRENCY_CONVERSION_REQUIRED)):
                add(INTENT_MISMATCH, explanation=match.explanation)

    # 5. Contextual deterministic indicators.
    amount = invoice.amount_minor_value
    if (
        risk_context.unusual_amount_threshold_minor is not None
        and amount is not None
        and invoice.currency_value == "ZEC"
        and amount > risk_context.unusual_amount_threshold_minor
    ):
        add(
            UNUSUAL_AMOUNT,
            explanation=f"amount {amount} exceeds unusual-amount threshold {risk_context.unusual_amount_threshold_minor}",
        )
    destination = invoice.payment_destination_value
    if (
        destination is not None
        and risk_context.expected_recipients
        and destination not in risk_context.expected_recipients
    ):
        add(UNEXPECTED_RECIPIENT, explanation="payment destination is not in the configured expected-recipient set")

    # 6. Score and level: deterministic sum capped at 100, not a probability.
    score = min(100, sum(points.values()))
    if not verification.valid and not (_CRITICAL_REASONS & set(points)):
        score = max(score, 50)
    if _CRITICAL_REASONS & set(points) or score >= 80:
        level = RISK_CRITICAL
    elif score >= 50:
        level = RISK_HIGH
    elif score >= 20:
        level = RISK_MEDIUM
    else:
        level = RISK_LOW

    # 7. Recommended action. Explicit blocking facts always win.
    exact_duplicate = duplicates.outcome == EXACT_DUPLICATE
    if (
        level == RISK_CRITICAL
        or exact_duplicate
        or not verification.valid
        or (match is not None and match.outcome == MISMATCH)
    ):
        action = ACTION_BLOCK
    elif duplicates.outcome == LIKELY_DUPLICATE or (match is not None and match.outcome in (INCOMPLETE, REQUIRES_REVIEW)):
        action = ACTION_REVIEW
    elif level in (RISK_HIGH, RISK_MEDIUM) or duplicates.outcome == POSSIBLE_DUPLICATE:
        action = ACTION_ADDITIONAL_APPROVAL
    else:
        action = ACTION_PROCEED

    reason_codes = tuple(sorted(points))
    explanations = tuple(
        f"{code}: " + "; ".join(descriptions.get(code, [_REASON_DESCRIPTIONS.get(code, code)])) for code in reason_codes
    )
    indicators = tuple(
        RiskIndicator(code=code, points=points[code], explanation="; ".join(descriptions.get(code, [])))
        for code in reason_codes
    )
    return RiskAssessment(
        risk_score=score,
        risk_level=level,
        reason_codes=reason_codes,
        explanations=explanations,
        indicators=indicators,
        verification_status=verification.status,
        duplicate_status=duplicates.outcome,
        match_status=match.outcome if match is not None else "NOT_CHECKED",
        recommended_action=action,
    )
