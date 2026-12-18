"""Deterministic verification of normalized invoices.

Verification covers structure, dates, exact monetary consistency, payment
destination syntax for the selected network, currency/network constraints and
available authenticity evidence (JSON Ed25519 signature, known document hash).

Important limits:

* A SHA-256 document hash proves identity relative to a known hash only; it
  does not prove who issued the document.
* A cryptographically valid JSON signature proves possession of the signing
  key, not the issuer's legal identity (use an explicit trusted-key registry).
* Text/PDF/image documents are reported as unsigned / not signature-capable;
  they are never described as cryptographically verified.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any, Iterable

from .address import AddressError, classify_testnet_address
from .invoice_parser import (
    INVOICE_ID_RE,
    REQUIRED_FIELDS,
    STATUS_AMBIGUOUS,
    STATUS_INVALID,
    STATUS_MISSING,
    STATUS_VALID,
    SUPPORTED_CURRENCIES,
    NormalizedInvoice,
)
from .payment_intent import MAX_AMOUNT_ZATOSHIS, SUPPORTED_NETWORK

SUPPORTED_INVOICE_NETWORKS = frozenset({SUPPORTED_NETWORK})
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

# Verification finding codes (stable reason identifiers).
MISSING_REQUIRED_FIELD = "MISSING_REQUIRED_FIELD"
INVALID_FIELD = "INVALID_FIELD"
INVALID_INVOICE_ID = "INVALID_INVOICE_ID"
INVALID_AMOUNT = "INVALID_AMOUNT"
AMOUNT_OUT_OF_RANGE = "AMOUNT_OUT_OF_RANGE"
UNSUPPORTED_CURRENCY = "UNSUPPORTED_CURRENCY"
CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
CURRENCY_INCONSISTENCY = "CURRENCY_INCONSISTENCY"
INVALID_DATE = "INVALID_DATE"
AMBIGUOUS_DATE = "AMBIGUOUS_DATE"
DUE_BEFORE_ISSUE = "DUE_BEFORE_ISSUE"
EXPIRED_INVOICE = "EXPIRED_INVOICE"
FINANCIAL_INCONSISTENCY = "FINANCIAL_INCONSISTENCY"
LINE_ITEM_TOTAL_MISMATCH = "LINE_ITEM_TOTAL_MISMATCH"
INVALID_LINE_ITEM = "INVALID_LINE_ITEM"
INVALID_PAYMENT_ADDRESS = "INVALID_PAYMENT_ADDRESS"
TRANSPARENT_PAYMENT_ADDRESS = "TRANSPARENT_PAYMENT_ADDRESS"
MISSING_NETWORK = "MISSING_NETWORK"
UNSUPPORTED_NETWORK = "UNSUPPORTED_NETWORK"
NETWORK_MISMATCH = "NETWORK_MISMATCH"
INVALID_SIGNATURE = "INVALID_SIGNATURE"
UNSIGNED_DOCUMENT = "UNSIGNED_DOCUMENT"
SIGNATURE_NOT_VERIFIABLE = "SIGNATURE_NOT_VERIFIABLE"
SIGNATURE_VALID = "SIGNATURE_VALID"
ISSUER_KEY_NOT_TRUSTED = "ISSUER_KEY_NOT_TRUSTED"
DOCUMENT_HASH_MISMATCH = "DOCUMENT_HASH_MISMATCH"
CONFLICTING_PAYMENT_INSTRUCTIONS = "CONFLICTING_PAYMENT_INSTRUCTIONS"

_ERROR_SEVERITIES = frozenset({"ERROR", "CRITICAL"})


@dataclass(frozen=True)
class VerificationFinding:
    code: str
    severity: str  # INFO | WARNING | ERROR | CRITICAL
    field: str | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity, "field": self.field, "message": self.message}


@dataclass(frozen=True)
class InvoiceVerificationResult:
    valid: bool
    status: str  # PASSED | FAILED
    findings: tuple[VerificationFinding, ...]
    signature_status: str  # VALID | INVALID | UNSIGNED | NOT_SUPPORTED
    destination_status: str  # VALID | INVALID | MISSING | UNCHECKED | TRANSPARENT
    document_sha256: str
    checked_at: int
    effective_network: str | None = None
    financial_checks_passed: bool = False

    def codes(self) -> tuple[str, ...]:
        return tuple(sorted({finding.code for finding in self.findings}))

    def has_errors(self) -> bool:
        return any(finding.severity in _ERROR_SEVERITIES for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "findings": [finding.to_dict() for finding in self.findings],
            "reason_codes": list(self.codes()),
            "signature_status": self.signature_status,
            "destination_status": self.destination_status,
            "document_sha256": self.document_sha256,
            "checked_at": self.checked_at,
            "effective_network": self.effective_network,
            "financial_checks_passed": self.financial_checks_passed,
        }


def verify_invoice(
    invoice: NormalizedInvoice,
    *,
    expected_network: str | None = None,
    expected_asset: str | None = None,
    now: int | None = None,
    expected_document_hash: str | None = None,
    trusted_issuer_keys: Iterable[str] | None = None,
    issuer_public_key: str | None = None,
) -> InvoiceVerificationResult:
    """Run deterministic verification checks and return structured findings."""
    if not isinstance(invoice, NormalizedInvoice):
        raise TypeError("invoice must be a NormalizedInvoice")
    current = int(time.time()) if now is None else now
    if type(current) is not int or current < 0:
        raise ValueError("now must be a non-negative integer Unix timestamp")
    if expected_document_hash is not None and (
        not isinstance(expected_document_hash, str) or not _HASH_RE.fullmatch(expected_document_hash)
    ):
        raise ValueError("expected_document_hash must be 64 lowercase hex characters")
    trusted_keys = frozenset(trusted_issuer_keys or ())

    findings: list[VerificationFinding] = []
    seen: set[tuple[str, str | None]] = set()

    def add(code: str, severity: str, field: str | None, message: str) -> None:
        key = (code, field)
        if key in seen:
            return
        seen.add(key)
        findings.append(VerificationFinding(code, severity, field, message))

    # Parser issues are evidence too (invalid/ambiguous fields, bad signature, OCR unavailable...).
    for issue in invoice.parse_issues:
        add(issue.code, issue.severity, issue.field, issue.message)
    if any(issue.code == "CONFLICTING_PAYMENT_INSTRUCTIONS" for issue in invoice.parse_issues):
        add(CONFLICTING_PAYMENT_INSTRUCTIONS, "ERROR", "payment_destination", "conflicting payment instructions in document")

    # 1. Required fields.
    for name in REQUIRED_FIELDS:
        extracted = getattr(invoice, name)
        if extracted.validation_status == STATUS_MISSING:
            add(MISSING_REQUIRED_FIELD, "ERROR", name, f"required field {name} is missing")
        elif extracted.validation_status in (STATUS_INVALID, STATUS_AMBIGUOUS):
            if not any(finding.field == name for finding in findings):
                add(INVALID_FIELD, "ERROR", name, f"required field {name} is invalid or ambiguous")

    # 2. Identifier, currency, amount.
    invoice_id = invoice.invoice_id_value
    if invoice_id is not None and not INVOICE_ID_RE.fullmatch(invoice_id):
        add(INVALID_INVOICE_ID, "ERROR", "invoice_id", "invoice_id does not match the required format")
    elif invoice.invoice_id.validation_status == STATUS_VALID and invoice.invoice_id.value in (None, ""):
        add(INVALID_INVOICE_ID, "ERROR", "invoice_id", "invoice_id is empty")
    if invoice.issuer_name.validation_status == STATUS_VALID and not invoice.issuer_name.value:
        add(INVALID_FIELD, "ERROR", "issuer_name", "issuer_name is empty")

    currency = invoice.currency_value
    if currency is not None:
        if currency not in SUPPORTED_CURRENCIES:
            add(UNSUPPORTED_CURRENCY, "ERROR", "currency", f"currency {currency!r} is not supported")
        if expected_asset is not None and currency != expected_asset:
            add(CURRENCY_MISMATCH, "ERROR", "currency", f"invoice currency {currency!r} does not match expected asset {expected_asset!r}")

    amount = invoice.amount_minor_value
    if amount is not None:
        if type(amount) is not int or amount <= 0:
            add(INVALID_AMOUNT, "ERROR", "amount_minor", "amount must be a positive integer in minor units")
        elif currency == "ZEC" and amount > MAX_AMOUNT_ZATOSHIS:
            add(AMOUNT_OUT_OF_RANGE, "ERROR", "amount_minor", "ZEC amount exceeds the 21 million ZEC supply cap")

    # 3. Dates / expiry.
    issue_date = _parse_iso_date_value(invoice.issue_date_value)
    due_date = _parse_iso_date_value(invoice.due_date_value)
    if invoice.issue_date.validation_status == STATUS_VALID and issue_date is None:
        add(INVALID_DATE, "ERROR", "issue_date", "issue_date is not a valid ISO date")
    if invoice.due_date.validation_status == STATUS_VALID and due_date is None:
        add(INVALID_DATE, "ERROR", "due_date", "due_date is not a valid ISO date")
    if issue_date is not None and due_date is not None:
        if due_date < issue_date:
            add(DUE_BEFORE_ISSUE, "ERROR", "due_date", "due_date is earlier than issue_date")
        today = datetime.fromtimestamp(current, tz=timezone.utc).date()
        if today > due_date:
            add(EXPIRED_INVOICE, "ERROR", "due_date", f"invoice due date {due_date.isoformat()} has passed (today is {today.isoformat()} UTC)")

    # 4. Financial consistency.
    subtotal = invoice.valid_value("subtotal_minor")
    tax = invoice.valid_value("tax_amount_minor")
    line_items_valid = all(item.amount_minor is not None for item in invoice.line_items)
    if any(item.amount_minor is None for item in invoice.line_items):
        add(INVALID_LINE_ITEM, "ERROR", "line_items", "one or more line items have no valid amount")
    for item in invoice.line_items:
        if item.amount_minor is not None and item.amount_minor < 0:
            add(FINANCIAL_INCONSISTENCY, "ERROR", "line_items", "line item amount cannot be negative")
    if subtotal is not None and line_items_valid and invoice.line_items:
        item_sum = sum(item.amount_minor or 0 for item in invoice.line_items)
        if item_sum != subtotal:
            add(LINE_ITEM_TOTAL_MISMATCH, "ERROR", "subtotal_minor", f"line items sum to {item_sum}, subtotal is {subtotal}")

    financial_ok = True
    if amount is not None:
        if subtotal is not None and tax is not None:
            if subtotal + tax != amount:
                financial_ok = False
                add(FINANCIAL_INCONSISTENCY, "ERROR", "amount_minor", f"subtotal {subtotal} + tax {tax} != total {amount}")
        elif subtotal is not None and tax is None:
            if subtotal != amount:
                financial_ok = False
                add(FINANCIAL_INCONSISTENCY, "ERROR", "amount_minor", f"subtotal {subtotal} != total {amount} with no tax")
        elif subtotal is None and line_items_valid and invoice.line_items:
            item_sum = sum(item.amount_minor or 0 for item in invoice.line_items)
            expected = item_sum + (tax or 0)
            if expected != amount:
                financial_ok = False
                add(FINANCIAL_INCONSISTENCY, "ERROR", "amount_minor", f"line items {item_sum} + tax {tax or 0} != total {amount}")
    if any(finding.code in (FINANCIAL_INCONSISTENCY, LINE_ITEM_TOTAL_MISMATCH, INVALID_LINE_ITEM) for finding in findings):
        financial_ok = False

    # 5. Payment destination / network.
    destination = invoice.payment_destination_value
    invoice_network = invoice.network_value
    effective_network = invoice_network or expected_network
    destination_status = "MISSING" if destination is None else "UNCHECKED"
    if invoice.network.validation_status == STATUS_VALID and invoice_network is None:
        add(INVALID_FIELD, "ERROR", "network", "network is empty")
    if invoice_network is not None:
        if invoice_network not in SUPPORTED_INVOICE_NETWORKS:
            add(UNSUPPORTED_NETWORK, "ERROR", "network", f"network {invoice_network!r} is not supported")
        if expected_network is not None and invoice_network != expected_network:
            add(NETWORK_MISMATCH, "ERROR", "network", f"invoice network {invoice_network!r} != expected {expected_network!r}")

    if destination is not None:
        if currency is not None and currency != "ZEC":
            add(CURRENCY_INCONSISTENCY, "ERROR", "payment_destination", "Zcash payment destination is incompatible with a non-ZEC invoice currency")
        if effective_network is None:
            destination_status = "UNCHECKED"
            add(MISSING_NETWORK, "ERROR", "network", "network is required to validate the payment destination")
        elif effective_network != SUPPORTED_NETWORK:
            destination_status = "INVALID"
            add(UNSUPPORTED_NETWORK, "ERROR", "network", f"network {effective_network!r} is not supported for payment destination validation")
        else:
            try:
                info = classify_testnet_address(destination)
            except AddressError as exc:
                destination_status = "INVALID"
                add(INVALID_PAYMENT_ADDRESS, "ERROR", "payment_destination", f"invalid testnet payment address: {exc.message}")
            else:
                if info.is_shielded:
                    destination_status = "VALID"
                else:
                    destination_status = "TRANSPARENT"
                    add(
                        TRANSPARENT_PAYMENT_ADDRESS, "WARNING", "payment_destination",
                        "payment destination has only a transparent receiver; policy will normally block it",
                    )
    elif invoice.payment_destination.validation_status in (STATUS_INVALID, STATUS_AMBIGUOUS):
        destination_status = "INVALID"
        add(INVALID_PAYMENT_ADDRESS, "ERROR", "payment_destination", "payment destination is invalid or ambiguous")

    # 6. Authenticity evidence.
    signature = invoice.signature
    if expected_document_hash is not None and expected_document_hash != invoice.document_sha256:
        add(DOCUMENT_HASH_MISMATCH, "CRITICAL", "document_sha256", "document SHA-256 does not match the expected hash")
    if signature.status == "INVALID":
        add(INVALID_SIGNATURE, "CRITICAL", "signature", signature.message or "issuer signature is invalid")
    elif signature.status == "UNSIGNED":
        add(UNSIGNED_DOCUMENT, "WARNING", "signature", "document is unsigned; no issuer authenticity evidence is available")
    elif signature.status == "NOT_SUPPORTED":
        add(SIGNATURE_NOT_VERIFIABLE, "INFO", "signature", signature.message or "format has no signature container")
    elif signature.status == "VALID":
        if issuer_public_key is not None and signature.public_key != issuer_public_key:
            add(INVALID_SIGNATURE, "CRITICAL", "signature", "document is signed by a different issuer public key")
        elif trusted_keys and signature.public_key not in trusted_keys:
            add(ISSUER_KEY_NOT_TRUSTED, "WARNING", "signature", "signing key is not in the configured trusted issuer key set")
        else:
            add(SIGNATURE_VALID, "INFO", "signature", "Ed25519 signature is cryptographically valid; issuer identity is not verified by the signature alone")

    valid = not any(finding.severity in _ERROR_SEVERITIES for finding in findings)
    return InvoiceVerificationResult(
        valid=valid,
        status="PASSED" if valid else "FAILED",
        findings=tuple(findings),
        signature_status=signature.status,
        destination_status=destination_status,
        document_sha256=invoice.document_sha256,
        checked_at=current,
        effective_network=effective_network,
        financial_checks_passed=financial_ok,
    )


def _parse_iso_date_value(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def verification_result_from_dict(data: dict[str, Any]) -> InvoiceVerificationResult:
    """Reconstruct an :class:`InvoiceVerificationResult` from its ``to_dict()`` form."""
    if not isinstance(data, dict):
        raise ValueError("stored verification must be an object")
    findings: list[VerificationFinding] = []
    for item in data.get("findings") or []:
        if not isinstance(item, dict) or not isinstance(item.get("code"), str):
            continue
        findings.append(
            VerificationFinding(
                code=item["code"],
                severity=item.get("severity") if isinstance(item.get("severity"), str) else "ERROR",
                field=item.get("field") if isinstance(item.get("field"), str) else None,
                message=item.get("message") if isinstance(item.get("message"), str) else "",
            )
        )
    return InvoiceVerificationResult(
        valid=bool(data.get("valid")),
        status=data.get("status") if isinstance(data.get("status"), str) else ("PASSED" if data.get("valid") else "FAILED"),
        findings=tuple(findings),
        signature_status=data.get("signature_status")
        if isinstance(data.get("signature_status"), str)
        else "NOT_SUPPORTED",
        destination_status=data.get("destination_status")
        if isinstance(data.get("destination_status"), str)
        else "UNCHECKED",
        document_sha256=data.get("document_sha256") if isinstance(data.get("document_sha256"), str) else "",
        checked_at=int(data.get("checked_at", 0)),
        effective_network=data.get("effective_network") if isinstance(data.get("effective_network"), str) else None,
        financial_checks_passed=bool(data.get("financial_checks_passed")),
    )
