"""Matching a normalized invoice against an existing Payment Intent.

The matcher never mutates the Payment Intent and never substitutes the invoice
address for the intent recipient. A hard mismatch means a new, explicitly
created and validated Payment Intent is required.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

from .invoice_parser import (
    NormalizedInvoice,
    invoice_id_key,
    normalize_text_for_fingerprint,
)

MATCH = "MATCH"
MISMATCH = "MISMATCH"
INCOMPLETE = "INCOMPLETE"
REQUIRES_REVIEW = "REQUIRES_REVIEW"

CHECK_MATCH = "MATCH"
CHECK_MISMATCH = "MISMATCH"
CHECK_MISSING = "MISSING"
CHECK_REVIEW = "REVIEW"

# Match reason codes.
INVOICE_ID_MISMATCH = "INVOICE_ID_MISMATCH"
AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
RECIPIENT_MISMATCH = "RECIPIENT_MISMATCH"
NETWORK_MISMATCH = "NETWORK_MISMATCH"
CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
EXPIRED_INVOICE = "EXPIRED_INVOICE"
PURPOSE_MISMATCH = "PURPOSE_MISMATCH"
INCOMPLETE_INVOICE = "INCOMPLETE_INVOICE"
CURRENCY_CONVERSION_REQUIRED = "CURRENCY_CONVERSION_REQUIRED"
MISSING_INVOICE_ID = "MISSING_INVOICE_ID"
MISSING_AMOUNT = "MISSING_AMOUNT"
MISSING_RECIPIENT = "MISSING_RECIPIENT"
MISSING_NETWORK = "MISSING_NETWORK"
MISSING_DUE_DATE = "MISSING_DUE_DATE"
MISSING_PURPOSE = "MISSING_PURPOSE"


@dataclass(frozen=True)
class MatchCheck:
    field: str
    invoice_value: Any
    intent_value: Any
    status: str  # MATCH | MISMATCH | MISSING | REVIEW
    code: str | None
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "invoice_value": self.invoice_value,
            "intent_value": self.intent_value,
            "status": self.status,
            "code": self.code,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class InvoiceMatchResult:
    outcome: str  # MATCH | MISMATCH | INCOMPLETE | REQUIRES_REVIEW
    checks: tuple[MatchCheck, ...]
    reason_codes: tuple[str, ...]
    explanation: str

    @property
    def is_match(self) -> bool:
        return self.outcome == MATCH

    @property
    def is_mismatch(self) -> bool:
        return self.outcome == MISMATCH

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "checks": [check.to_dict() for check in self.checks],
            "reason_codes": list(self.reason_codes),
            "explanation": self.explanation,
        }


def _today_utc(now: int) -> date:
    return datetime.fromtimestamp(now, tz=timezone.utc).date()


def match_invoice_to_intent(
    invoice: NormalizedInvoice,
    intent: dict[str, Any],
    *,
    now: int | None = None,
) -> InvoiceMatchResult:
    """Compare normalized invoice fields with a signed Payment Intent."""
    if not isinstance(invoice, NormalizedInvoice):
        raise TypeError("invoice must be a NormalizedInvoice")
    if not isinstance(intent, dict):
        raise TypeError("intent must be a dict")
    current = int(datetime.now(tz=timezone.utc).timestamp()) if now is None else now
    if type(current) is not int or current < 0:
        raise ValueError("now must be a non-negative integer Unix timestamp")

    checks: list[MatchCheck] = []

    # Invoice ID
    invoice_id = invoice.invoice_id_value
    intent_invoice_id = intent.get("invoice_id") if isinstance(intent.get("invoice_id"), str) else None
    if invoice_id is None:
        checks.append(MatchCheck("invoice_id", None, intent_invoice_id, CHECK_MISSING, MISSING_INVOICE_ID, "invoice_id is missing or invalid on the invoice"))
    elif intent_invoice_id is None:
        checks.append(MatchCheck("invoice_id", invoice_id, None, CHECK_MISSING, MISSING_INVOICE_ID, "invoice_id is missing on the Payment Intent"))
    elif invoice_id_key(invoice_id) == invoice_id_key(intent_invoice_id):
        checks.append(MatchCheck("invoice_id", invoice_id, intent_invoice_id, CHECK_MATCH, None, "invoice_id matches"))
    else:
        checks.append(MatchCheck("invoice_id", invoice_id, intent_invoice_id, CHECK_MISMATCH, INVOICE_ID_MISMATCH, "invoice_id differs from the Payment Intent"))

    # Currency / asset
    currency = invoice.currency_value
    intent_asset = intent.get("asset") if isinstance(intent.get("asset"), str) else None
    if currency is None:
        checks.append(MatchCheck("currency", None, intent_asset, CHECK_MISSING, CURRENCY_MISMATCH, "invoice currency is missing or invalid"))
    elif intent_asset is None:
        checks.append(MatchCheck("currency", currency, None, CHECK_MISSING, CURRENCY_MISMATCH, "Payment Intent asset is missing"))
    elif currency == intent_asset:
        checks.append(MatchCheck("currency", currency, intent_asset, CHECK_MATCH, None, "invoice currency matches intent asset"))
    else:
        checks.append(MatchCheck("currency", currency, intent_asset, CHECK_MISMATCH, CURRENCY_MISMATCH, f"invoice currency {currency} differs from intent asset {intent_asset}; no implicit conversion is applied"))

    # Amount (only directly comparable when invoiced in the intent asset)
    invoice_amount = invoice.amount_minor_value
    intent_amount = intent.get("amount") if type(intent.get("amount")) is int else None
    if invoice_amount is None:
        checks.append(MatchCheck("amount_minor", None, intent_amount, CHECK_MISSING, MISSING_AMOUNT, "invoice amount is missing or invalid"))
    elif intent_amount is None:
        checks.append(MatchCheck("amount_minor", invoice_amount, None, CHECK_MISSING, MISSING_AMOUNT, "Payment Intent amount is missing"))
    elif currency is not None and currency != "ZEC":
        checks.append(MatchCheck("amount_minor", invoice_amount, intent_amount, CHECK_REVIEW, CURRENCY_CONVERSION_REQUIRED, "invoice currency differs from ZEC; explicit conversion is required and is not performed automatically"))
    elif invoice_amount == intent_amount:
        checks.append(MatchCheck("amount_minor", invoice_amount, intent_amount, CHECK_MATCH, None, "invoice amount matches intent amount"))
    else:
        checks.append(MatchCheck("amount_minor", invoice_amount, intent_amount, CHECK_MISMATCH, AMOUNT_MISMATCH, f"invoice amount {invoice_amount} differs from intent amount {intent_amount}"))

    # Recipient / payment destination (never substituted into the intent)
    destination = invoice.payment_destination_value
    intent_recipient = intent.get("recipient_address") if isinstance(intent.get("recipient_address"), str) else None
    if destination is None:
        checks.append(MatchCheck("payment_destination", None, intent_recipient, CHECK_MISSING, MISSING_RECIPIENT, "invoice payment destination is missing or invalid"))
    elif intent_recipient is None:
        checks.append(MatchCheck("payment_destination", destination, None, CHECK_MISSING, MISSING_RECIPIENT, "Payment Intent recipient is missing"))
    elif destination == intent_recipient:
        checks.append(MatchCheck("payment_destination", destination, intent_recipient, CHECK_MATCH, None, "payment destination matches intent recipient"))
    else:
        checks.append(MatchCheck("payment_destination", destination, intent_recipient, CHECK_MISMATCH, RECIPIENT_MISMATCH, "invoice payment destination differs from the Payment Intent recipient; the intent is never modified automatically"))

    # Network
    intent_network = intent.get("network") if isinstance(intent.get("network"), str) else None
    invoice_network = invoice.network_value
    if invoice_network is None:
        checks.append(MatchCheck("network", None, intent_network, CHECK_MISSING, MISSING_NETWORK, "invoice network is not specified"))
    elif intent_network is None:
        checks.append(MatchCheck("network", invoice_network, None, CHECK_MISSING, MISSING_NETWORK, "Payment Intent network is missing"))
    elif invoice_network == intent_network:
        checks.append(MatchCheck("network", invoice_network, intent_network, CHECK_MATCH, None, "invoice network matches intent network"))
    else:
        checks.append(MatchCheck("network", invoice_network, intent_network, CHECK_MISMATCH, NETWORK_MISMATCH, f"invoice network {invoice_network} differs from intent network {intent_network}"))

    # Due date / expiry
    due_date_text = invoice.due_date_value
    if due_date_text is None:
        checks.append(MatchCheck("due_date", None, None, CHECK_MISSING, MISSING_DUE_DATE, "invoice due date is missing or invalid"))
    else:
        try:
            due_date = date.fromisoformat(due_date_text)
        except ValueError:
            checks.append(MatchCheck("due_date", due_date_text, None, CHECK_MISSING, MISSING_DUE_DATE, "invoice due date is invalid"))
        else:
            if _today_utc(current) > due_date:
                checks.append(MatchCheck("due_date", due_date_text, intent.get("expires_at"), CHECK_MISMATCH, EXPIRED_INVOICE, f"invoice due date {due_date_text} has passed"))
            else:
                checks.append(MatchCheck("due_date", due_date_text, intent.get("expires_at"), CHECK_MATCH, None, "invoice is within its due date"))

    # Purpose / description (review-level if text differs)
    description = invoice.description_value
    intent_purpose = intent.get("purpose") if isinstance(intent.get("purpose"), str) else None
    if description is None:
        checks.append(MatchCheck("purpose", None, intent_purpose, CHECK_MISSING, MISSING_PURPOSE, "invoice description/purpose is missing or invalid"))
    elif intent_purpose is None:
        checks.append(MatchCheck("purpose", description, None, CHECK_MISSING, MISSING_PURPOSE, "Payment Intent purpose is missing"))
    elif normalize_text_for_fingerprint(description) == normalize_text_for_fingerprint(intent_purpose):
        checks.append(MatchCheck("purpose", description, intent_purpose, CHECK_MATCH, None, "invoice description matches intent purpose"))
    else:
        checks.append(MatchCheck("purpose", description, intent_purpose, CHECK_REVIEW, PURPOSE_MISMATCH, "invoice description/purpose differs from the Payment Intent purpose; manual review required"))

    statuses = {check.status for check in checks}
    if CHECK_MISMATCH in statuses:
        outcome = MISMATCH
    elif CHECK_MISSING in statuses:
        outcome = INCOMPLETE
    elif CHECK_REVIEW in statuses:
        outcome = REQUIRES_REVIEW
    else:
        outcome = MATCH
    reason_codes = tuple(sorted({check.code for check in checks if check.code is not None}))
    explanation = f"{outcome}: " + "; ".join(
        f"{check.field}={check.status}" + (f" ({check.code})" if check.code else "") for check in checks
    )
    return InvoiceMatchResult(outcome=outcome, checks=tuple(checks), reason_codes=reason_codes, explanation=explanation)


def match_result_from_dict(data: dict[str, Any]) -> InvoiceMatchResult:
    """Reconstruct an :class:`InvoiceMatchResult` from its ``to_dict()`` form."""
    if not isinstance(data, dict):
        raise ValueError("stored match result must be an object")
    checks: list[MatchCheck] = []
    for item in data.get("checks") or []:
        if not isinstance(item, dict):
            continue
        checks.append(
            MatchCheck(
                field=str(item.get("field", "")),
                invoice_value=item.get("invoice_value"),
                intent_value=item.get("intent_value"),
                status=str(item.get("status", CHECK_REVIEW)),
                code=item.get("code") if isinstance(item.get("code"), str) else None,
                explanation=str(item.get("explanation", "")),
            )
        )
    reason_codes = data.get("reason_codes") or []
    return InvoiceMatchResult(
        outcome=str(data.get("outcome", REQUIRES_REVIEW)),
        checks=tuple(checks),
        reason_codes=tuple(str(code) for code in reason_codes) if isinstance(reason_codes, (list, tuple)) else (),
        explanation=str(data.get("explanation", "")),
    )
