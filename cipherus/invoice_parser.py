"""Invoice parsing and normalization with per-field provenance.

The parser is deliberately conservative: it accepts explicit JSON fields,
``Key: Value`` text/PDF lines, and a small set of optional fields. It never
guesses a missing amount/currency/address or converts currencies. Monetary
values use :class:`decimal.Decimal` during parsing and are stored as integer
minor units (currency-specific decimal places; ZEC minor unit = zatoshi).

Images are accepted by ingestion but not OCR'd; parsing an image returns an
empty invoice plus an ``OCR_NOT_SUPPORTED`` issue.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .invoice_ingestion import IngestedDocument

PARSER_VERSION = "1.0"
INVOICE_SIGNATURE_DOMAIN = b"CIPHERUS-INVOICE-JSON-V1\n"

# Currency decimal places used to convert exact Decimal amounts to minor units.
CURRENCY_DECIMALS: dict[str, int] = {
    "ZEC": 8,
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "CHF": 2,
    "CAD": 2,
    "AUD": 2,
    "JPY": 0,
}
# Currencies accepted by the verification layer for CIPHERUS payment matching.
SUPPORTED_CURRENCIES = frozenset({"ZEC", "USD", "EUR", "GBP"})

REQUIRED_FIELDS = (
    "invoice_id",
    "issuer_name",
    "amount_minor",
    "currency",
    "issue_date",
    "due_date",
    "payment_destination",
    "description",
)

INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DECIMAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_LOOSE_SLASH_DATE_RE = re.compile(r"^\d{1,2}[/-]\d{1,2}[/-]\d{2,4}$")
_LOOSE_WORD_DATE_RE = re.compile(r"^[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_LOW = "LOW"
CONFIDENCE_NONE = "NONE"

STATUS_VALID = "VALID"
STATUS_INVALID = "INVALID"
STATUS_AMBIGUOUS = "AMBIGUOUS"
STATUS_MISSING = "MISSING"
STATUS_UNVERIFIED = "UNVERIFIED"


class InvoiceParseError(ValueError):
    """Raised when a document cannot be parsed at all (e.g. invalid JSON)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ExtractedField:
    """One normalized field with provenance and validation status."""

    value: Any = None
    raw_value: str | None = None
    source_location: str | None = None
    source_text: str | None = None
    extraction_method: str = "missing"
    confidence: str = CONFIDENCE_NONE
    validation_status: str = STATUS_MISSING
    issues: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": _json_safe(self.value),
            "raw_value": self.raw_value,
            "source_location": self.source_location,
            "source_text": self.source_text,
            "extraction_method": self.extraction_method,
            "confidence": self.confidence,
            "validation_status": self.validation_status,
            "issues": list(self.issues),
        }


@dataclass(frozen=True)
class ParseIssue:
    code: str
    field: str | None
    message: str
    severity: str = "ERROR"  # INFO | WARNING | ERROR | CRITICAL

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "field": self.field, "message": self.message, "severity": self.severity}


@dataclass(frozen=True)
class LineItem:
    description: str
    amount_minor: int | None
    source_location: str | None = None
    source_text: str | None = None
    extraction_method: str = "line_item"
    issues: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "amount_minor": self.amount_minor,
            "source_location": self.source_location,
            "source_text": self.source_text,
            "extraction_method": self.extraction_method,
            "issues": list(self.issues),
        }


@dataclass(frozen=True)
class InvoiceSignatureEvidence:
    status: str  # VALID | INVALID | UNSIGNED | NOT_SUPPORTED
    algorithm: str | None = None
    public_key: str | None = None
    message: str = ""
    signed_payload_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "algorithm": self.algorithm,
            "public_key": self.public_key,
            "message": self.message,
            "signed_payload_sha256": self.signed_payload_sha256,
        }


def _json_safe(value: Any) -> Any:
    if isinstance(value, Decimal):
        return _decimal_plain(value)
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


@dataclass(frozen=True)
class NormalizedInvoice:
    document_sha256: str
    source_format: str
    invoice_id: ExtractedField = field(default_factory=ExtractedField)
    issuer_name: ExtractedField = field(default_factory=ExtractedField)
    payer_name: ExtractedField = field(default_factory=ExtractedField)
    amount_minor: ExtractedField = field(default_factory=ExtractedField)
    currency: ExtractedField = field(default_factory=ExtractedField)
    issue_date: ExtractedField = field(default_factory=ExtractedField)
    due_date: ExtractedField = field(default_factory=ExtractedField)
    payment_destination: ExtractedField = field(default_factory=ExtractedField)
    description: ExtractedField = field(default_factory=ExtractedField)
    network: ExtractedField = field(default_factory=ExtractedField)
    tax_amount_minor: ExtractedField = field(default_factory=ExtractedField)
    subtotal_minor: ExtractedField = field(default_factory=ExtractedField)
    reference: ExtractedField = field(default_factory=ExtractedField)
    issuer_email: ExtractedField = field(default_factory=ExtractedField)
    issuer_website: ExtractedField = field(default_factory=ExtractedField)
    purchase_order_id: ExtractedField = field(default_factory=ExtractedField)
    bank_details: ExtractedField = field(default_factory=ExtractedField)
    wallet_details: ExtractedField = field(default_factory=ExtractedField)
    metadata: ExtractedField = field(default_factory=ExtractedField)
    line_items: tuple[LineItem, ...] = ()
    line_items_source: ExtractedField = field(default_factory=ExtractedField)
    signature: InvoiceSignatureEvidence = field(
        default_factory=lambda: InvoiceSignatureEvidence("NOT_SUPPORTED", message="format carries no signature container")
    )
    parse_issues: tuple[ParseIssue, ...] = ()
    parser_version: str = PARSER_VERSION

    def field(self, name: str) -> ExtractedField:
        if name not in self.required_and_optional_fields():
            raise KeyError(name)
        return getattr(self, name)

    @staticmethod
    def required_and_optional_fields() -> tuple[str, ...]:
        return REQUIRED_FIELDS + (
            "payer_name",
            "network",
            "tax_amount_minor",
            "subtotal_minor",
            "reference",
            "issuer_email",
            "issuer_website",
            "purchase_order_id",
            "bank_details",
            "wallet_details",
            "metadata",
        )

    def valid_value(self, name: str) -> Any:
        extracted = self.field(name)
        return extracted.value if extracted.validation_status == STATUS_VALID else None

    @property
    def invoice_id_value(self) -> str | None:
        return self.valid_value("invoice_id")

    @property
    def issuer_name_value(self) -> str | None:
        return self.valid_value("issuer_name")

    @property
    def amount_minor_value(self) -> int | None:
        return self.valid_value("amount_minor")

    @property
    def currency_value(self) -> str | None:
        return self.valid_value("currency")

    @property
    def issue_date_value(self) -> str | None:
        return self.valid_value("issue_date")

    @property
    def due_date_value(self) -> str | None:
        return self.valid_value("due_date")

    @property
    def payment_destination_value(self) -> str | None:
        return self.valid_value("payment_destination")

    @property
    def description_value(self) -> str | None:
        return self.valid_value("description")

    @property
    def network_value(self) -> str | None:
        return self.valid_value("network")

    def to_dict(self, *, include_provenance: bool = True) -> dict[str, Any]:
        fields = {"document_sha256": self.document_sha256, "source_format": self.source_format}
        for name in self.required_and_optional_fields():
            extracted = getattr(self, name)
            fields[name] = extracted.to_dict() if include_provenance else _json_safe(extracted.value)
        fields["line_items"] = [item.to_dict() for item in self.line_items]
        fields["line_items_source"] = self.line_items_source.to_dict()
        fields["signature"] = self.signature.to_dict()
        fields["parse_issues"] = [issue.to_dict() for issue in self.parse_issues]
        fields["parser_version"] = self.parser_version
        return fields


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def invoice_id_key(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return _nfc(value.strip()).upper()


def issuer_key(value: str | None) -> str | None:
    """Normalized issuer identifier used for exact duplicate comparison."""
    if not isinstance(value, str):
        return None
    normalized = _nfc(value).casefold()
    normalized = re.sub(r"[^a-z0-9]+", " ", normalized).strip()
    return normalized or None


def normalize_text_for_fingerprint(value: str) -> str:
    normalized = _nfc(value).casefold()
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", normalized)).strip()


def build_invoice_fingerprint(invoice: NormalizedInvoice) -> str:
    """Deterministic normalized text used for Level-3 similarity."""
    parts = [
        invoice.issuer_name_value or "",
        invoice.invoice_id_value or "",
        invoice.currency_value or "",
        str(invoice.amount_minor_value) if invoice.amount_minor_value is not None else "",
        invoice.issue_date_value or "",
        invoice.description_value or "",
    ]
    return normalize_text_for_fingerprint(" ".join(parts))


def _decimal_plain(value: Decimal) -> str:
    if not value.is_finite():
        raise ValueError("non-finite decimal")
    if value == value.to_integral_value():
        return format(value.quantize(Decimal(1)), "f")
    return format(value.normalize(), "f")


def _canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        return str(value)
    if isinstance(value, Decimal):
        return _decimal_plain(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings")
        return "{" + ",".join(
            f"{json.dumps(key, ensure_ascii=False)}:{_canonical_json(value[key])}" for key in sorted(value)
        ) + "}"
    raise ValueError(f"unsupported JSON value type {type(value).__name__}")


def canonical_invoice_json(payload: dict[str, Any]) -> bytes:
    """Canonical JSON (sorted keys, compact, exact Decimal rendering) for signatures."""
    return _canonical_json(payload).encode("utf-8")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, expected_len: int) -> bytes | None:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return None
    if len(raw) != expected_len or _b64url_encode(raw) != value:
        return None
    return raw


def sign_json_invoice(payload: dict[str, Any], issuer: Any) -> dict[str, Any]:
    """Return a copy of a JSON invoice payload with an Ed25519 signature block.

    ``issuer`` is an ``IssuerKeyPair`` (Ed25519). The signature covers canonical
    JSON of every top-level field except ``signature`` under the invoice domain
    separator. This proves possession of the signing key only, not legal identity.
    """
    if not isinstance(payload, dict):
        raise InvoiceParseError("invalid_json", "JSON invoice must be an object")
    body = {key: copy.deepcopy(value) for key, value in payload.items() if key != "signature"}
    signing_bytes = INVOICE_SIGNATURE_DOMAIN + canonical_invoice_json(body)
    signature = issuer._private_key.sign(signing_bytes)
    body["signature"] = {
        "algorithm": "Ed25519",
        "public_key": issuer.public_key_b64,
        "value": _b64url_encode(signature),
    }
    return body


def verify_json_invoice_signature(payload: dict[str, Any]) -> InvoiceSignatureEvidence:
    """Verify an optional JSON invoice signature block deterministically."""
    if "signature" not in payload or payload["signature"] is None:
        return InvoiceSignatureEvidence("UNSIGNED", message="JSON invoice has no issuer signature")
    signature_obj = payload.get("signature")
    if not isinstance(signature_obj, dict):
        return InvoiceSignatureEvidence("INVALID", message="signature block must be an object")
    algorithm = signature_obj.get("algorithm")
    public_key_b64 = signature_obj.get("public_key")
    signature_b64 = signature_obj.get("value")
    if algorithm != "Ed25519":
        return InvoiceSignatureEvidence("INVALID", algorithm=str(algorithm), message="unsupported signature algorithm")
    public_bytes = _b64url_decode(public_key_b64, 32)
    signature_bytes = _b64url_decode(signature_b64, 64)
    if public_bytes is None or signature_bytes is None:
        return InvoiceSignatureEvidence(
            "INVALID", algorithm=algorithm, public_key=public_key_b64 if isinstance(public_key_b64, str) else None,
            message="signature public key or value has invalid base64url encoding/length",
        )
    body = {key: value for key, value in payload.items() if key != "signature"}
    try:
        canonical = canonical_invoice_json(body)
        signing_bytes = INVOICE_SIGNATURE_DOMAIN + canonical
        payload_hash = hashlib.sha256(canonical).hexdigest()
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature_bytes, signing_bytes)
    except (InvalidSignature, ValueError):
        return InvoiceSignatureEvidence(
            "INVALID", algorithm=algorithm, public_key=public_key_b64, message="signature does not match canonical invoice payload"
        )
    return InvoiceSignatureEvidence(
        "VALID", algorithm=algorithm, public_key=public_key_b64, message="Ed25519 signature is cryptographically valid (issuer identity not verified)", signed_payload_sha256=payload_hash
    )


def _parse_decimal_value(raw: Any) -> tuple[Decimal | None, str | None]:
    """Return (Decimal, None) or (None, error_code). Never uses float()."""
    if isinstance(raw, bool) or raw is None:
        return None, "INVALID_AMOUNT"
    if isinstance(raw, int):
        return Decimal(raw), None
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            return None, "INVALID_AMOUNT"
        return raw, None
    if isinstance(raw, float):  # defensive: float input to parser is rejected, not used for money
        return None, "INVALID_AMOUNT"
    if isinstance(raw, str):
        text = raw.strip()
        if not _DECIMAL_RE.fullmatch(text):
            return None, "INVALID_AMOUNT"
        try:
            return Decimal(text), None
        except InvalidOperation:
            return None, "INVALID_AMOUNT"
    return None, "INVALID_AMOUNT"


def _to_minor(value: Decimal, decimals: int) -> tuple[int | None, str | None]:
    try:
        scaled = value * (Decimal(10) ** decimals)
        if scaled != scaled.to_integral_value():
            return None, "INVALID_AMOUNT"
        minor = int(scaled)
    except (InvalidOperation, ValueError, OverflowError):
        return None, "INVALID_AMOUNT"
    if minor <= 0:
        return None, "INVALID_AMOUNT"
    return minor, None


def _parse_iso_date(raw: Any) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (iso_value, raw_text, issue_code, issue_message)."""
    if not isinstance(raw, str):
        return None, None, "INVALID_DATE", "date must be a YYYY-MM-DD string"
    text = raw.strip()
    if _LOOSE_SLASH_DATE_RE.fullmatch(text) or _LOOSE_WORD_DATE_RE.fullmatch(text):
        return None, text, "AMBIGUOUS_DATE", "date format is ambiguous; use ISO YYYY-MM-DD"
    match = _ISO_DATE_RE.fullmatch(text)
    if not match:
        return None, text, "INVALID_DATE", "date must be ISO YYYY-MM-DD"
    try:
        parsed = date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return None, text, "INVALID_DATE", "date is not a valid calendar date"
    return parsed.isoformat(), text, None, None


def _missing() -> ExtractedField:
    return ExtractedField()


def _text_value(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = _nfc(value.strip())
        return stripped or None
    return None


def _short_repr(value: Any, limit: int = 160) -> str:
    try:
        text = value if isinstance(value, str) else _canonical_json(value)
    except Exception:
        text = repr(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# JSON invoice parser
# ---------------------------------------------------------------------------


def _json_reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InvoiceParseError("invalid_json", f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _json_constant(value: str) -> Any:
    raise InvoiceParseError("invalid_json", f"non-finite JSON number {value!r} is not allowed")


def _alias_candidates(payload: dict[str, Any], aliases: tuple[str, ...]) -> list[tuple[str, Any]]:
    return [(key, payload[key]) for key in aliases if key in payload and payload[key] is not None]


def _json_string_field(
    payload: dict[str, Any],
    aliases: tuple[str, ...],
    *,
    field_name: str,
    required_pattern: re.Pattern[str] | None = None,
    invalid_code: str | None = None,
    optional: bool = False,
) -> tuple[ExtractedField, list[ParseIssue]]:
    issues: list[ParseIssue] = []
    found = _alias_candidates(payload, aliases)
    if not found:
        return _missing(), issues
    values: list[tuple[str, str, Any]] = []
    for key, raw in found:
        if not isinstance(raw, str):
            issues.append(ParseIssue(invalid_code or "INVALID_FIELD", field_name, f"{key} must be a string"))
            return ExtractedField(
                raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
                extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
                issues=(invalid_code or "INVALID_FIELD",),
            ), issues
        stripped = _nfc(raw.strip())
        if not stripped:
            continue
        values.append((key, stripped, raw))
    if not values:
        return _missing(), issues
    distinct = {value for _, value, _ in values}
    source_lines = ", ".join(f"json:$.{key}" for key, _, _ in values)
    raw_joined = " | ".join(raw if isinstance(raw, str) else _short_repr(raw) for _, _, raw in values)
    if len(distinct) > 1:
        code = f"AMBIGUOUS_{field_name.upper()}"
        issues.append(ParseIssue(code, field_name, f"conflicting values for {field_name}: {sorted(distinct)}"))
        return ExtractedField(
            raw_value=raw_joined, source_location=source_lines, source_text=_short_repr(raw_joined),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_AMBIGUOUS,
            issues=(code,),
        ), issues
    key, value, raw = values[0]
    if required_pattern is not None and not required_pattern.fullmatch(value):
        code = invalid_code or f"INVALID_{field_name.upper()}"
        issues.append(ParseIssue(code, field_name, f"{field_name} does not match the required format"))
        return ExtractedField(
            value=value, raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
            issues=(code,),
        ), issues
    return ExtractedField(
        value=value, raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
        extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
    ), issues


def _json_date_field(payload: dict[str, Any], aliases: tuple[str, ...], field_name: str) -> tuple[ExtractedField, list[ParseIssue]]:
    issues: list[ParseIssue] = []
    found = _alias_candidates(payload, aliases)
    if not found:
        return _missing(), issues
    candidates: list[tuple[str, Any]] = []
    for key, raw in found:
        iso, raw_text, code, message = _parse_iso_date(raw)
        if code is not None:
            issues.append(ParseIssue(code, field_name, message, severity="ERROR"))
            return ExtractedField(
                raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
                extraction_method="json_field", confidence=CONFIDENCE_HIGH,
                validation_status=STATUS_AMBIGUOUS if code == "AMBIGUOUS_DATE" else STATUS_INVALID,
                issues=(code,),
            ), issues
        candidates.append((key, iso))
    distinct = {iso for _, iso in candidates}
    if len(distinct) > 1:
        issues.append(ParseIssue("AMBIGUOUS_DATE", field_name, f"conflicting values for {field_name}"))
        return ExtractedField(
            raw_value=" | ".join(sorted(distinct)), source_location=", ".join(f"json:$.{k}" for k, _ in candidates),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_AMBIGUOUS,
            issues=("AMBIGUOUS_DATE",),
        ), issues
    key, iso = candidates[0]
    return ExtractedField(
        value=iso, raw_value=payload[key] if isinstance(payload[key], str) else _short_repr(payload[key]),
        source_location=f"json:$.{key}", source_text=_short_repr(payload[key]), extraction_method="json_field",
        confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
    ), issues


def _parse_json_amount_with_currency(raw: Any) -> tuple[Decimal | None, str | None, str | None]:
    """Return (decimal, suffix_currency, error_code)."""
    if isinstance(raw, str):
        match = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]{3,4})?\s*", raw)
        if not match:
            return None, None, "AMBIGUOUS_AMOUNT" if "," in raw or len(re.findall(r"\d+(?:\.\d+)?", raw)) > 1 else "INVALID_AMOUNT"
        try:
            return Decimal(match.group(1)), (match.group(2).upper() if match.group(2) else None), None
        except InvalidOperation:
            return None, None, "INVALID_AMOUNT"
    dec, code = _parse_decimal_value(raw)
    return dec, None, code


def _json_amount_and_currency_fields(
    payload: dict[str, Any],
    *,
    amount_aliases: tuple[str, ...] = ("amount", "total"),
) -> tuple[ExtractedField, ExtractedField, list[ParseIssue], str | None]:
    """Parse amount + currency and return (amount_field, currency_field, issues, currency_for_scaling)."""
    issues: list[ParseIssue] = []
    amount_candidates = _alias_candidates(payload, amount_aliases)
    currency_candidates = _alias_candidates(payload, ("currency",))

    explicit_currency: str | None = None
    currency_issues: list[ParseIssue] = []
    currency_field = _missing()
    if currency_candidates:
        values = []
        for key, raw in currency_candidates:
            if not isinstance(raw, str) or not re.fullmatch(r"[A-Za-z]{3,4}", raw.strip()):
                currency_issues.append(ParseIssue("INVALID_CURRENCY", "currency", f"{key} is not a 3-4 letter currency code"))
                currency_field = ExtractedField(
                    raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
                    extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
                    issues=("INVALID_CURRENCY",),
                )
                issues.extend(currency_issues)
                return _missing(), currency_field, issues, None
            values.append((key, raw.strip().upper(), raw))
        distinct = {v for _, v, _ in values}
        if len(distinct) > 1:
            currency_issues.append(ParseIssue("CURRENCY_CONFLICT", "currency", "conflicting currency fields"))
            currency_field = ExtractedField(
                raw_value=" | ".join(sorted(distinct)), source_location=", ".join(f"json:$.{k}" for k, _, _ in values),
                extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_AMBIGUOUS,
                issues=("CURRENCY_CONFLICT",),
            )
            issues.extend(currency_issues)
            return _missing(), currency_field, issues, None
        key, explicit_currency, raw_currency = values[0]
        currency_field = ExtractedField(
            value=explicit_currency, raw_value=raw_currency, source_location=f"json:$.{key}",
            source_text=_short_repr(raw_currency), extraction_method="json_field", confidence=CONFIDENCE_HIGH,
            validation_status=STATUS_VALID,
        )

    if not amount_candidates:
        issues.extend(currency_issues)
        return _missing(), currency_field, issues, explicit_currency

    parsed: list[tuple[str, Decimal, str | None, Any]] = []
    amount_issue: ParseIssue | None = None
    for key, raw in amount_candidates:
        dec, suffix, code = _parse_json_amount_with_currency(raw)
        if code is not None or dec is None:
            amount_issue = ParseIssue(code or "INVALID_AMOUNT", "amount_minor", f"invalid amount in {key}")
            break
        parsed.append((key, dec, suffix, raw))
    if amount_issue is not None:
        issues.append(amount_issue)
        issues.extend(currency_issues)
        return ExtractedField(
            raw_value=_short_repr(amount_candidates[0][1]), source_location=", ".join(f"json:$.{k}" for k, _ in amount_candidates),
            source_text=_short_repr(amount_candidates[0][1]), extraction_method="json_field", confidence=CONFIDENCE_HIGH,
            validation_status=STATUS_AMBIGUOUS if amount_issue.code.startswith("AMBIGUOUS") else STATUS_INVALID,
            issues=(amount_issue.code,),
        ), currency_field, issues, explicit_currency

    distinct_amounts = {dec for _, dec, _, _ in parsed}
    if len(distinct_amounts) > 1:
        issue = ParseIssue("AMBIGUOUS_AMOUNT", "amount_minor", "amount and total fields disagree")
        issues.append(issue)
        issues.extend(currency_issues)
        return ExtractedField(
            raw_value=" | ".join(f"{k}={_short_repr(raw)}" for k, _, _, raw in parsed),
            source_location=", ".join(f"json:$.{k}" for k, _, _, _ in parsed),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_AMBIGUOUS,
            issues=("AMBIGUOUS_AMOUNT",),
        ), currency_field, issues, explicit_currency

    key, dec, suffix, raw = parsed[0]
    suffixes = {s for _, _, s, _ in parsed if s is not None}
    if len(suffixes) > 1 or (explicit_currency is not None and suffixes and explicit_currency not in suffixes):
        issue = ParseIssue("CURRENCY_CONFLICT", "currency", "amount suffix currency conflicts with currency field")
        issues.append(issue)
        issues.extend(currency_issues)
        return _missing(), ExtractedField(
            raw_value=" | ".join(sorted(suffixes | ({explicit_currency} if explicit_currency else set()))),
            source_location=f"json:$.{key}", extraction_method="json_field", confidence=CONFIDENCE_HIGH,
            validation_status=STATUS_AMBIGUOUS, issues=("CURRENCY_CONFLICT",),
        ), issues, None
    currency = explicit_currency or next(iter(suffixes), None)
    if explicit_currency is None and currency is not None:
        currency_field = ExtractedField(
            value=currency, raw_value=currency, source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_amount_suffix", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
        )
    issues.extend(currency_issues)
    if currency is None:
        issue = ParseIssue("MISSING_CURRENCY", "currency", "currency is required to scale the amount")
        issues.append(issue)
        return ExtractedField(
            raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
            issues=("MISSING_CURRENCY",),
        ), _missing(), issues, None
    decimals = CURRENCY_DECIMALS.get(currency)
    if decimals is None:
        issue = ParseIssue("UNSUPPORTED_CURRENCY", "currency", f"no minor-unit scale is known for {currency}")
        issues.append(issue)
        return ExtractedField(
            raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
            issues=("UNSUPPORTED_CURRENCY",),
        ), currency_field, issues, currency
    minor, code = _to_minor(dec, decimals)
    if code is not None or minor is None:
        issues.append(ParseIssue(code or "INVALID_AMOUNT", "amount_minor", "amount is invalid or has too many decimal places"))
        return ExtractedField(
            value=None, raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
            issues=(code or "INVALID_AMOUNT",),
        ), currency_field, issues, currency
    return ExtractedField(
        value=minor, raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
        extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
    ), currency_field, issues, currency


def _json_optional_minor_field(
    payload: dict[str, Any], aliases: tuple[str, ...], field_name: str, currency: str | None
) -> tuple[ExtractedField, list[ParseIssue]]:
    issues: list[ParseIssue] = []
    found = _alias_candidates(payload, aliases)
    if not found:
        return _missing(), issues
    key, raw = found[0]
    dec, code = _parse_decimal_value(raw)
    if code is not None or dec is None:
        code = f"INVALID_{field_name.upper()}"
        issues.append(ParseIssue(code, field_name, f"invalid {field_name}"))
        return ExtractedField(
            raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID, issues=(code,),
        ), issues
    decimals = CURRENCY_DECIMALS.get(currency or "")
    if decimals is None:
        code = f"INVALID_{field_name.upper()}"
        issues.append(ParseIssue(code, field_name, f"{field_name} cannot be scaled without a known currency"))
        return ExtractedField(
            raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID, issues=(code,),
        ), issues
    scaled = dec * (Decimal(10) ** decimals)
    if scaled != scaled.to_integral_value() or scaled < 0:
        code = f"INVALID_{field_name.upper()}"
        issues.append(ParseIssue(code, field_name, f"{field_name} has invalid precision or negative value"))
        return ExtractedField(
            raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID, issues=(code,),
        ), issues
    return ExtractedField(
        value=int(scaled), raw_value=str(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
        extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
    ), issues


def _json_optional_object_field(payload: dict[str, Any], aliases: tuple[str, ...], field_name: str) -> ExtractedField:
    found = _alias_candidates(payload, aliases)
    if not found:
        return _missing()
    key, raw = found[0]
    if isinstance(raw, str):
        value = _nfc(raw.strip())
        if not value:
            return _missing()
        return ExtractedField(
            value=value, raw_value=value, source_location=f"json:$.{key}", source_text=_short_repr(value),
            extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
        )
    if isinstance(raw, (dict, list)):
        try:
            text = _canonical_json(raw)
        except Exception:
            return ExtractedField(
                raw_value=_short_repr(raw), source_location=f"json:$.{key}", extraction_method="json_field",
                confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID, issues=("INVALID_FIELD",),
            )
        return ExtractedField(
            value=text, raw_value=text, source_location=f"json:$.{key}", source_text=_short_repr(text),
            extraction_method="json_object", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
        )
    return ExtractedField(
        raw_value=_short_repr(raw), source_location=f"json:$.{key}", source_text=_short_repr(raw),
        extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
        issues=("INVALID_FIELD",),
    )



_MAX_JSON_DEPTH = 32


def _json_nesting_depth(text: str) -> int:
    """Return the maximum object/array nesting depth, ignoring brackets inside strings."""
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
        elif ch in "]}":
            depth -= 1
    return deepest

def _parse_json_invoice(document: IngestedDocument) -> NormalizedInvoice:
    text = document.extracted_text or ""
    if not text.strip():
        raise InvoiceParseError("invalid_json", "JSON document is empty")
    if _json_nesting_depth(text) > _MAX_JSON_DEPTH:
        # Newer Python versions parse very deep JSON without RecursionError, so the limit is explicit.
        raise InvoiceParseError("invalid_json", "malformed JSON invoice: nesting depth exceeds the supported limit")
    try:
        payload = json.loads(
            text,
            parse_float=Decimal,
            parse_int=int,
            parse_constant=_json_constant,
            object_pairs_hook=_json_reject_duplicates,
        )
    except InvoiceParseError:
        raise
    except RecursionError as exc:
        raise InvoiceParseError("invalid_json", "malformed JSON invoice: nesting depth exceeds the supported limit") from exc
    except (json.JSONDecodeError, ValueError, InvalidOperation) as exc:
        raise InvoiceParseError("invalid_json", f"malformed JSON invoice: {exc}") from exc
    if not isinstance(payload, dict):
        raise InvoiceParseError("invalid_json", "JSON invoice must be an object")

    issues: list[ParseIssue] = []

    invoice_id, id_issues = _json_string_field(
        payload, ("invoice_id", "invoice_number"), field_name="invoice_id", required_pattern=INVOICE_ID_RE,
        invalid_code="INVALID_INVOICE_ID",
    )
    issues.extend(id_issues)
    issuer_name, issuer_issues = _json_string_field(payload, ("issuer_name", "merchant_name"), field_name="issuer_name")
    issues.extend(issuer_issues)
    # Nested issuer object is supported as a source for issuer name/email/website/signature metadata.
    issuer_obj = payload.get("issuer")
    if isinstance(issuer_obj, dict):
        if issuer_name.validation_status == STATUS_MISSING and "name" in issuer_obj:
            issuer_name, nested_issues = _json_string_field(issuer_obj, ("name",), field_name="issuer_name")
            if nested_issues:
                # Prefix locations for nested issuer fields for provenance clarity.
                issues.extend(nested_issues)
    elif isinstance(issuer_obj, str) and issuer_name.validation_status == STATUS_MISSING:
        issuer_name, nested_issues = _json_string_field(payload, ("issuer",), field_name="issuer_name")
        issues.extend(nested_issues)

    payer_name, payer_issues = _json_string_field(
        payload, ("payer_name", "recipient_name", "customer_name"), field_name="payer_name"
    )
    issues.extend(payer_issues)

    amount_field, currency_field, money_issues, scaling_currency = _json_amount_and_currency_fields(payload)
    issues.extend(money_issues)

    issue_date, date_issues = _json_date_field(payload, ("issue_date", "invoice_date"), "issue_date")
    issues.extend(date_issues)
    due_date, date_issues = _json_date_field(payload, ("due_date", "payment_due_date"), "due_date")
    issues.extend(date_issues)

    payment_destination, pd_issues = _json_string_field(
        payload, ("payment_destination", "payment_address", "zcash_address", "destination_address"),
        field_name="payment_destination", invalid_code="INVALID_PAYMENT_ADDRESS",
    )
    if any(issue.code == "AMBIGUOUS_PAYMENT_DESTINATION" for issue in pd_issues):
        issues.extend(ParseIssue("CONFLICTING_PAYMENT_INSTRUCTIONS", "payment_destination", "multiple payment destinations disagree", "ERROR") for _ in [0])
    issues.extend(pd_issues)

    description, desc_issues = _json_string_field(payload, ("description", "purpose", "memo"), field_name="description")
    issues.extend(desc_issues)
    network, network_issues = _json_string_field(payload, ("network",), field_name="network", invalid_code="INVALID_NETWORK")
    issues.extend(network_issues)

    subtotal, subtotal_issues = _json_optional_minor_field(payload, ("subtotal", "sub_total"), "subtotal_minor", scaling_currency)
    issues.extend(subtotal_issues)
    tax, tax_issues = _json_optional_minor_field(payload, ("tax_amount", "tax", "vat"), "tax_amount_minor", scaling_currency)
    issues.extend(tax_issues)

    reference, ref_issues = _json_string_field(payload, ("reference", "reference_number"), field_name="reference")
    issues.extend(ref_issues)
    issuer_email, email_issues = _json_string_field(payload, ("issuer_email",), field_name="issuer_email")
    if issuer_email.validation_status == STATUS_VALID and not _EMAIL_RE.fullmatch(issuer_email.value):
        issues.extend([ParseIssue("INVALID_EMAIL", "issuer_email", "issuer_email format is invalid")])
        issuer_email = ExtractedField(
            value=issuer_email.value, raw_value=issuer_email.raw_value, source_location=issuer_email.source_location,
            source_text=issuer_email.source_text, extraction_method=issuer_email.extraction_method,
            confidence=issuer_email.confidence, validation_status=STATUS_INVALID, issues=("INVALID_EMAIL",),
        )
    issues.extend(email_issues)
    issuer_website, web_issues = _json_string_field(payload, ("issuer_website", "website"), field_name="issuer_website")
    issues.extend(web_issues)
    po_id, po_issues = _json_string_field(payload, ("purchase_order_id", "po_number"), field_name="purchase_order_id")
    issues.extend(po_issues)
    bank_details = _json_optional_object_field(payload, ("bank_details", "bank"), "bank_details")
    wallet_details = _json_optional_object_field(payload, ("wallet_details", "wallet"), "wallet_details")
    metadata = _missing()
    if "metadata" in payload and payload["metadata"] is not None:
        if isinstance(payload["metadata"], dict):
            metadata = ExtractedField(
                value=payload["metadata"], raw_value=_short_repr(payload["metadata"]), source_location="json:$.metadata",
                source_text=_short_repr(payload["metadata"]), extraction_method="json_metadata",
                confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
            )
        else:
            issues.append(ParseIssue("INVALID_METADATA", "metadata", "metadata must be a JSON object"))
            metadata = ExtractedField(
                raw_value=_short_repr(payload["metadata"]), source_location="json:$.metadata",
                extraction_method="json_field", confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID,
                issues=("INVALID_METADATA",),
            )

    # Line items
    line_items: list[LineItem] = []
    line_items_source = _missing()
    if "line_items" in payload and payload["line_items"] is not None:
        raw_items = payload["line_items"]
        if not isinstance(raw_items, list):
            issues.append(ParseIssue("INVALID_LINE_ITEMS", "line_items", "line_items must be an array"))
            line_items_source = ExtractedField(
                raw_value=_short_repr(raw_items), source_location="json:$.line_items", extraction_method="json_field",
                confidence=CONFIDENCE_HIGH, validation_status=STATUS_INVALID, issues=("INVALID_LINE_ITEMS",),
            )
        else:
            line_items_source = ExtractedField(
                value=len(raw_items), raw_value=str(len(raw_items)), source_location="json:$.line_items",
                extraction_method="json_array", confidence=CONFIDENCE_HIGH, validation_status=STATUS_VALID,
            )
            for index, item in enumerate(raw_items):
                loc = f"json:$.line_items[{index}]"
                if isinstance(item, str):
                    desc_part, sep, amount_part = item.rpartition("|")
                    if not sep:
                        issues.append(ParseIssue("INVALID_LINE_ITEM", "line_items", f"invalid line item at {loc}"))
                        line_items.append(LineItem("", None, loc, _short_repr(item), "json_line_item", ("INVALID_LINE_ITEM",)))
                        continue
                    description_text = _nfc(desc_part.strip())
                    amount_raw: Any = amount_part.strip()
                elif isinstance(item, dict):
                    description_text = _text_value(item.get("description") or item.get("name") or "") or ""
                    if "amount" in item:
                        amount_raw = item["amount"]
                    elif "total" in item:
                        amount_raw = item["total"]
                    elif "price" in item:
                        amount_raw = item["price"]
                    else:
                        amount_raw = None
                else:
                    issues.append(ParseIssue("INVALID_LINE_ITEM", "line_items", f"invalid line item at {loc}"))
                    line_items.append(LineItem("", None, loc, _short_repr(item), "json_line_item", ("INVALID_LINE_ITEM",)))
                    continue
                dec, suffix, code = _parse_json_amount_with_currency(amount_raw) if amount_raw is not None else (None, None, "INVALID_AMOUNT")
                if description_text == "":
                    code = code or "INVALID_LINE_ITEM"
                if suffix is not None and scaling_currency is not None and suffix != scaling_currency:
                    code = "CURRENCY_CONFLICT"
                decimals = CURRENCY_DECIMALS.get(scaling_currency or "")
                if code is None and dec is not None and decimals is not None:
                    scaled = dec * (Decimal(10) ** decimals)
                    if scaled != scaled.to_integral_value() or scaled < 0:
                        code = "INVALID_LINE_ITEM"
                    else:
                        line_items.append(
                            LineItem(description_text, int(scaled), loc, _short_repr(item), "json_line_item")
                        )
                        continue
                else:
                    code = code or "INVALID_LINE_ITEM"
                issues.append(ParseIssue("INVALID_LINE_ITEM", "line_items", f"invalid line item at {loc}: {code}"))
                line_items.append(LineItem(description_text, None, loc, _short_repr(item), "json_line_item", (code,)))

    signature = verify_json_invoice_signature(payload)
    if signature.status == "INVALID":
        issues.append(ParseIssue("INVALID_SIGNATURE", "signature", signature.message, "CRITICAL"))

    return NormalizedInvoice(
        document_sha256=document.document_sha256,
        source_format="json",
        invoice_id=invoice_id,
        issuer_name=issuer_name,
        payer_name=payer_name,
        amount_minor=amount_field,
        currency=currency_field,
        issue_date=issue_date,
        due_date=due_date,
        payment_destination=payment_destination,
        description=description,
        network=network,
        tax_amount_minor=tax,
        subtotal_minor=subtotal,
        reference=reference,
        issuer_email=issuer_email,
        issuer_website=issuer_website,
        purchase_order_id=po_id,
        bank_details=bank_details,
        wallet_details=wallet_details,
        metadata=metadata,
        line_items=tuple(line_items),
        line_items_source=line_items_source,
        signature=signature,
        parse_issues=tuple(issues),
    )


# ---------------------------------------------------------------------------
# Text / PDF-text parser
# ---------------------------------------------------------------------------

_TEXT_LABEL_ALIASES: dict[str, str] = {}


def _init_text_aliases() -> None:
    groups = {
        "invoice_id": ("invoice id", "invoice number", "invoice no", "invoice #", "invoice"),
        "issuer_name": ("issuer", "issuer name", "merchant", "merchant name", "vendor", "seller", "from"),
        "payer_name": ("payer", "payer name", "recipient", "recipient name", "recipient / payer", "customer", "bill to", "buyer"),
        "amount": ("amount", "total", "total amount", "amount due", "balance due", "grand total"),
        "currency": ("currency",),
        "issue_date": ("issue date", "invoice date"),
        "due_date": ("due date", "payment due date"),
        "payment_destination": ("payment address", "payment destination", "zcash address", "wallet address", "destination address"),
        "network": ("network",),
        "description": ("description", "purpose", "payment purpose", "memo"),
        "subtotal": ("subtotal", "sub total", "net amount"),
        "tax": ("tax", "tax amount", "vat", "gst"),
        "reference": ("reference", "reference number", "ref"),
        "issuer_email": ("issuer email", "email"),
        "issuer_website": ("issuer website", "website"),
        "purchase_order_id": ("purchase order", "purchase order id", "po number", "po id"),
        "bank_details": ("bank details", "bank"),
        "wallet_details": ("wallet details", "wallet"),
        "line_item": ("item", "line item"),
    }
    for canonical, aliases in groups.items():
        for alias in aliases:
            _TEXT_LABEL_ALIASES[alias] = canonical


_init_text_aliases()
_TEXT_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 /_#-]{0,39}?)\s*:\s*(.*?)\s*$")
_TEXT_AMOUNT_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]{3,4})?$")


@dataclass
class _TextEntry:
    value: str
    line_no: int
    raw_line: str

    @property
    def location(self) -> str:
        return f"line {self.line_no}"


def _parse_text_amount_candidate(entry: _TextEntry) -> tuple[Decimal | None, str | None, str | None]:
    text = entry.value.strip()
    match = _TEXT_AMOUNT_RE.fullmatch(text)
    if not match:
        if "," in text or len(re.findall(r"\d+(?:\.\d+)?", text)) > 1 or "$" in text or "€" in text or "£" in text:
            return None, None, "AMBIGUOUS_AMOUNT"
        return None, None, "INVALID_AMOUNT"
    try:
        return Decimal(match.group(1)), (match.group(2).upper() if match.group(2) else None), None
    except InvalidOperation:
        return None, None, "INVALID_AMOUNT"


def _parse_text_date(entry: _TextEntry) -> tuple[ExtractedField, ParseIssue | None]:
    iso, raw, code, message = _parse_iso_date(entry.value)
    if code is not None:
        return ExtractedField(
            raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
            extraction_method="text_label", confidence=CONFIDENCE_MEDIUM,
            validation_status=STATUS_AMBIGUOUS if code == "AMBIGUOUS_DATE" else STATUS_INVALID, issues=(code,),
        ), ParseIssue(code, "", message)
    return ExtractedField(
        value=iso, raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
        extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
    ), None


def _entries_text_field(
    entries: list[_TextEntry],
    *,
    field_name: str,
    ambiguous_code: str,
    normalize: Callable[[str], str] | None = None,
) -> tuple[ExtractedField, ParseIssue | None]:
    if not entries:
        return _missing(), None
    key_fn = normalize or (lambda value: value.strip())
    distinct = {key_fn(entry.value) for entry in entries}
    if len(distinct) > 1:
        raw_joined = " | ".join(entry.value for entry in entries)
        issue = ParseIssue(ambiguous_code, field_name, f"conflicting values for {field_name}")
        return ExtractedField(
            raw_value=raw_joined, source_location=", ".join(entry.location for entry in entries),
            source_text=" | ".join(e.raw_line[:80] for e in entries)[:160], extraction_method="text_label",
            confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS, issues=(ambiguous_code,),
        ), issue
    entry = entries[0]
    return ExtractedField(
        value=key_fn(entry.value), raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
        extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
    ), None


def _parse_text_invoice(document: IngestedDocument, text: str) -> NormalizedInvoice:
    issues: list[ParseIssue] = []
    entries: dict[str, list[_TextEntry]] = {}
    line_item_entries: list[_TextEntry] = []

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _TEXT_LINE_RE.match(line)
        if not match:
            continue
        label = re.sub(r"\s+", " ", match.group(1).strip().lower())
        canonical = _TEXT_LABEL_ALIASES.get(label)
        if canonical is None:
            continue
        value_text = match.group(2).strip()
        if not value_text:
            continue  # an empty labelled value is treated as missing, never guessed
        entry = _TextEntry(value=value_text, line_no=line_no, raw_line=line)
        if canonical == "line_item":
            line_item_entries.append(entry)
        else:
            entries.setdefault(canonical, []).append(entry)

    # invoice_id
    invoice_id = _missing()
    if entries.get("invoice_id"):
        field_value, issue = _entries_text_field(entries["invoice_id"], field_name="invoice_id", ambiguous_code="AMBIGUOUS_INVOICE_ID")
        if issue is not None:
            issues.append(issue)
            invoice_id = field_value
        elif field_value.value is not None and INVOICE_ID_RE.fullmatch(field_value.value):
            invoice_id = field_value
        else:
            issues.append(ParseIssue("INVALID_INVOICE_ID", "invoice_id", "invoice_id does not match the required format"))
            invoice_id = ExtractedField(
                raw_value=field_value.raw_value, source_location=field_value.source_location, source_text=field_value.source_text,
                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID,
                issues=("INVALID_INVOICE_ID",),
            )

    issuer_name, issue = _entries_text_field(entries.get("issuer_name", []), field_name="issuer_name", ambiguous_code="AMBIGUOUS_ISSUER_NAME")
    if issue: issues.append(issue)
    payer_name, issue = _entries_text_field(entries.get("payer_name", []), field_name="payer_name", ambiguous_code="AMBIGUOUS_PAYER_NAME")
    if issue: issues.append(issue)
    description, issue = _entries_text_field(entries.get("description", []), field_name="description", ambiguous_code="AMBIGUOUS_DESCRIPTION")
    if issue: issues.append(issue)
    network, issue = _entries_text_field(entries.get("network", []), field_name="network", ambiguous_code="AMBIGUOUS_NETWORK", normalize=lambda v: v.strip())
    if issue: issues.append(issue)

    # Currency (explicit and/or amount suffix)
    explicit_currency: str | None = None
    currency_entry: _TextEntry | None = None
    if entries.get("currency"):
        distinct_currency = {entry.value.strip().upper() for entry in entries["currency"]}
        if len(distinct_currency) > 1:
            issues.append(ParseIssue("CURRENCY_CONFLICT", "currency", "conflicting currency fields"))
            currency_field = ExtractedField(
                raw_value=" | ".join(sorted(distinct_currency)), source_location=", ".join(e.location for e in entries["currency"]),
                source_text=" | ".join(e.raw_line[:80] for e in entries["currency"])[:160], extraction_method="text_label",
                confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS, issues=("CURRENCY_CONFLICT",),
            )
        else:
            currency_entry = entries["currency"][0]
            candidate = currency_entry.value.strip().upper()
            if re.fullmatch(r"[A-Z]{3,4}", candidate):
                explicit_currency = candidate
                currency_field = ExtractedField(
                    value=candidate, raw_value=currency_entry.value, source_location=currency_entry.location,
                    source_text=currency_entry.raw_line[:160], extraction_method="text_label", confidence=CONFIDENCE_MEDIUM,
                    validation_status=STATUS_VALID,
                )
            else:
                issues.append(ParseIssue("INVALID_CURRENCY", "currency", "currency must be a 3-4 letter code"))
                currency_field = ExtractedField(
                    raw_value=currency_entry.value, source_location=currency_entry.location, source_text=currency_entry.raw_line[:160],
                    extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID,
                    issues=("INVALID_CURRENCY",),
                )
    else:
        currency_field = _missing()

    # Amount candidates: collect parsed decimals from all amount-like labels.
    amount_entries = entries.get("amount", [])
    amount_field = _missing()
    resolved_currency: str | None = explicit_currency
    amount_suffix_currencies: set[str] = set()
    amount_source_entries: list[_TextEntry] = []
    if amount_entries:
        parsed_amounts: list[tuple[_TextEntry, Decimal, str | None]] = []
        amount_error: tuple[str, _TextEntry] | None = None
        for entry in amount_entries:
            dec, suffix, code = _parse_text_amount_candidate(entry)
            if code is not None or dec is None:
                amount_error = (code or "INVALID_AMOUNT", entry)
                break
            parsed_amounts.append((entry, dec, suffix))
            if suffix:
                amount_suffix_currencies.add(suffix)
                amount_source_entries.append(entry)
        if amount_error is not None:
            code, entry = amount_error
            issues.append(ParseIssue(code, "amount_minor", f"invalid or ambiguous amount at {entry.location}"))
            amount_field = ExtractedField(
                raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM,
                validation_status=STATUS_AMBIGUOUS if code.startswith("AMBIGUOUS") else STATUS_INVALID, issues=(code,),
            )
            resolved_currency = None
        else:
            distinct_decimals = {dec for _, dec, _ in parsed_amounts}
            if len(amount_suffix_currencies) > 1 or (
                explicit_currency is not None and amount_suffix_currencies and explicit_currency not in amount_suffix_currencies
            ):
                issues.append(ParseIssue("CURRENCY_CONFLICT", "currency", "amount suffix currency conflicts with currency field"))
                all_currencies = sorted(amount_suffix_currencies | ({explicit_currency} if explicit_currency else set()))
                currency_field = ExtractedField(
                    raw_value=" | ".join(all_currencies), source_location=amount_entries[0].location,
                    source_text=amount_entries[0].raw_line[:160], extraction_method="text_amount_suffix",
                    confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS, issues=("CURRENCY_CONFLICT",),
                )
                resolved_currency = None
            else:
                if explicit_currency is None and amount_suffix_currencies:
                    resolved_currency = next(iter(amount_suffix_currencies))
                    suffix_entry = amount_source_entries[0]
                    currency_field = ExtractedField(
                        value=resolved_currency, raw_value=resolved_currency, source_location=suffix_entry.location,
                        source_text=suffix_entry.raw_line[:160], extraction_method="text_amount_suffix",
                        confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
                    )
                if len(distinct_decimals) > 1:
                    issues.append(ParseIssue("AMBIGUOUS_AMOUNT", "amount_minor", "multiple conflicting amount/total values"))
                    amount_field = ExtractedField(
                        value=None, raw_value=" | ".join(e.value for e, _, _ in parsed_amounts),
                        source_location=", ".join(e.location for e, _, _ in parsed_amounts),
                        source_text=" | ".join(e.raw_line[:80] for e, _, _ in parsed_amounts)[:160],
                        extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS,
                        issues=("AMBIGUOUS_AMOUNT",),
                    )
                elif resolved_currency is None:
                    entry, dec, _ = parsed_amounts[0]
                    issues.append(ParseIssue("MISSING_CURRENCY", "currency", "currency is required to scale the amount"))
                    amount_field = ExtractedField(
                        value=None, raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                        extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID,
                        issues=("MISSING_CURRENCY",),
                    )
                else:
                    entry, dec, _ = parsed_amounts[0]
                    decimals = CURRENCY_DECIMALS.get(resolved_currency)
                    if decimals is None:
                        issues.append(ParseIssue("UNSUPPORTED_CURRENCY", "currency", f"no minor-unit scale is known for {resolved_currency}"))
                        amount_field = ExtractedField(
                            value=None, raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                            extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID,
                            issues=("UNSUPPORTED_CURRENCY",),
                        )
                    else:
                        minor, code = _to_minor(dec, decimals)
                        if code is not None or minor is None:
                            issues.append(ParseIssue(code or "INVALID_AMOUNT", "amount_minor", "amount is invalid or has too many decimal places"))
                            amount_field = ExtractedField(
                                raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID,
                                issues=(code or "INVALID_AMOUNT",),
                            )
                        else:
                            amount_field = ExtractedField(
                                value=minor, raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
                            )

    def optional_minor(field_name: str, source_key: str) -> ExtractedField:
        source_entries = entries.get(source_key, [])
        if not source_entries:
            return _missing()
        values = {entry.value for entry in source_entries}
        if len(values) > 1:
            code = f"AMBIGUOUS_{field_name.upper()}"
            issues.append(ParseIssue(code, field_name, f"conflicting values for {field_name}"))
            return ExtractedField(
                raw_value=" | ".join(e.value for e in source_entries), source_location=", ".join(e.location for e in source_entries),
                source_text=" | ".join(e.raw_line[:80] for e in source_entries)[:160], extraction_method="text_label",
                confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS, issues=(code,),
            )
        entry = source_entries[0]
        dec, suffix, code = _parse_text_amount_candidate(entry)
        if suffix is not None and resolved_currency is not None and suffix != resolved_currency:
            code = "CURRENCY_CONFLICT"
        decimals = CURRENCY_DECIMALS.get(resolved_currency or "")
        if code is not None or dec is None or decimals is None or resolved_currency is None:
            code = f"INVALID_{field_name.upper()}" if code is None or code == "INVALID_AMOUNT" else code
            issues.append(ParseIssue(code, field_name, f"invalid {field_name}"))
            return ExtractedField(
                raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID, issues=(code,),
            )
        scaled = dec * (Decimal(10) ** decimals)
        if scaled != scaled.to_integral_value() or scaled < 0:
            code = f"INVALID_{field_name.upper()}"
            issues.append(ParseIssue(code, field_name, f"invalid precision or negative value for {field_name}"))
            return ExtractedField(
                raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_INVALID, issues=(code,),
            )
        return ExtractedField(
            value=int(scaled), raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
            extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
        )

    subtotal = optional_minor("subtotal_minor", "subtotal")
    tax = optional_minor("tax_amount_minor", "tax")

    # Dates
    def date_field(source_key: str, field_name: str) -> ExtractedField:
        source_entries = entries.get(source_key, [])
        if not source_entries:
            return _missing()
        parsed_fields: list[tuple[_TextEntry, ExtractedField, ParseIssue | None]] = []
        for entry in source_entries:
            field_value, issue = _parse_text_date(entry)
            parsed_fields.append((entry, field_value, issue))
        distinct = {field_value.value for _, field_value, _ in parsed_fields}
        if len(distinct) > 1:
            issues.append(ParseIssue("AMBIGUOUS_DATE", field_name, f"conflicting values for {field_name}"))
            return ExtractedField(
                raw_value=" | ".join(e.value for e in source_entries), source_location=", ".join(e.location for e in source_entries),
                source_text=" | ".join(e.raw_line[:80] for e in source_entries)[:160], extraction_method="text_label",
                confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS, issues=("AMBIGUOUS_DATE",),
            )
        entry, field_value, issue = parsed_fields[0]
        if issue is not None:
            issues.append(ParseIssue(issue.code, field_name, issue.message))
        return field_value

    issue_date = date_field("issue_date", "issue_date")
    due_date = date_field("due_date", "due_date")

    # Payment destination
    dest_entries = entries.get("payment_destination", [])
    if not dest_entries:
        payment_destination = _missing()
    else:
        distinct_dest = {entry.value for entry in dest_entries}
        if len(distinct_dest) > 1:
            issues.append(ParseIssue("CONFLICTING_PAYMENT_INSTRUCTIONS", "payment_destination", "multiple payment destinations disagree"))
            payment_destination = ExtractedField(
                raw_value=" | ".join(e.value for e in dest_entries), source_location=", ".join(e.location for e in dest_entries),
                source_text=" | ".join(e.raw_line[:80] for e in dest_entries)[:160], extraction_method="text_label",
                confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_AMBIGUOUS, issues=("CONFLICTING_PAYMENT_INSTRUCTIONS",),
            )
        else:
            entry = dest_entries[0]
            payment_destination = ExtractedField(
                value=entry.value, raw_value=entry.value, source_location=entry.location, source_text=entry.raw_line[:160],
                extraction_method="text_label", confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
            )

    # Optional text fields
    def optional_text(source_key: str, field_name: str) -> ExtractedField:
        source_entries = entries.get(source_key, [])
        if not source_entries:
            return _missing()
        field_value, issue = _entries_text_field(source_entries, field_name=field_name, ambiguous_code=f"AMBIGUOUS_{field_name.upper()}")
        if issue is not None:
            issues.append(issue)
        return field_value

    reference = optional_text("reference", "reference")
    issuer_email = optional_text("issuer_email", "issuer_email")
    if issuer_email.validation_status == STATUS_VALID and not _EMAIL_RE.fullmatch(issuer_email.value):
        issues.append(ParseIssue("INVALID_EMAIL", "issuer_email", "issuer_email format is invalid"))
        issuer_email = ExtractedField(
            value=issuer_email.value, raw_value=issuer_email.raw_value, source_location=issuer_email.source_location,
            source_text=issuer_email.source_text, extraction_method=issuer_email.extraction_method,
            confidence=issuer_email.confidence, validation_status=STATUS_INVALID, issues=("INVALID_EMAIL",),
        )
    issuer_website = optional_text("issuer_website", "issuer_website")
    po_id = optional_text("purchase_order_id", "purchase_order_id")
    bank_details = optional_text("bank_details", "bank_details")
    wallet_details = optional_text("wallet_details", "wallet_details")

    # Line items
    line_items: list[LineItem] = []
    line_items_source = _missing()
    if line_item_entries:
        line_items_source = ExtractedField(
            value=len(line_item_entries), raw_value=str(len(line_item_entries)), source_location=line_item_entries[0].location,
            source_text=line_item_entries[0].raw_line[:160], extraction_method="text_label",
            confidence=CONFIDENCE_MEDIUM, validation_status=STATUS_VALID,
        )
        for entry in line_item_entries:
            text_part, sep, amount_part = entry.value.rpartition("|")
            if not sep:
                issues.append(ParseIssue("INVALID_LINE_ITEM", "line_items", f"line item at {entry.location} needs 'description | amount'"))
                line_items.append(LineItem(entry.value, None, entry.location, entry.raw_line[:160], "text_line_item", ("INVALID_LINE_ITEM",)))
                continue
            item_description = _nfc(text_part.strip())
            amount_entry = _TextEntry(value=amount_part.strip(), line_no=entry.line_no, raw_line=entry.raw_line)
            dec, suffix, code = _parse_text_amount_candidate(amount_entry)
            decimals = CURRENCY_DECIMALS.get(resolved_currency or "")
            if suffix is not None and resolved_currency is not None and suffix != resolved_currency:
                code = "CURRENCY_CONFLICT"
            if code is not None or dec is None or decimals is None or resolved_currency is None or not item_description:
                code = code or "INVALID_LINE_ITEM"
                if code == "INVALID_AMOUNT":
                    code = "INVALID_LINE_ITEM"
                issues.append(ParseIssue("INVALID_LINE_ITEM", "line_items", f"invalid line item at {entry.location}"))
                line_items.append(LineItem(item_description, None, entry.location, entry.raw_line[:160], "text_line_item", (code,)))
                continue
            scaled = dec * (Decimal(10) ** decimals)
            if scaled != scaled.to_integral_value() or scaled < 0:
                issues.append(ParseIssue("INVALID_LINE_ITEM", "line_items", f"invalid line item at {entry.location}"))
                line_items.append(LineItem(item_description, None, entry.location, entry.raw_line[:160], "text_line_item", ("INVALID_LINE_ITEM",)))
                continue
            line_items.append(LineItem(item_description, int(scaled), entry.location, entry.raw_line[:160], "text_line_item"))

    metadata = _missing()
    if document.format == "pdf" and not text.strip():
        issues.append(ParseIssue("NO_EXTRACTABLE_TEXT", None, "PDF contains no extractable text; OCR is not supported", "WARNING"))

    return NormalizedInvoice(
        document_sha256=document.document_sha256,
        source_format=document.format,
        invoice_id=invoice_id,
        issuer_name=issuer_name,
        payer_name=payer_name,
        amount_minor=amount_field,
        currency=currency_field,
        issue_date=issue_date,
        due_date=due_date,
        payment_destination=payment_destination,
        description=description,
        network=network,
        tax_amount_minor=tax,
        subtotal_minor=subtotal,
        reference=reference,
        issuer_email=issuer_email,
        issuer_website=issuer_website,
        purchase_order_id=po_id,
        bank_details=bank_details,
        wallet_details=wallet_details,
        metadata=metadata,
        line_items=tuple(line_items),
        line_items_source=line_items_source,
        signature=InvoiceSignatureEvidence("NOT_SUPPORTED", message=f"{document.format} has no issuer-signature container; only JSON signatures are supported"),
        parse_issues=tuple(issues),
    )


def _empty_parsed_invoice(document: IngestedDocument, issues: tuple[ParseIssue, ...], signature: InvoiceSignatureEvidence) -> NormalizedInvoice:
    return NormalizedInvoice(
        document_sha256=document.document_sha256,
        source_format=document.format,
        signature=signature,
        parse_issues=issues,
    )


def parse_invoice(document: IngestedDocument) -> NormalizedInvoice:
    """Parse an ingested document into a normalized invoice with provenance."""
    if not isinstance(document, IngestedDocument):
        raise TypeError("document must be an IngestedDocument")
    if document.format == "json":
        return _parse_json_invoice(document)
    if document.format in ("text", "pdf"):
        return _parse_text_invoice(document, document.extracted_text or "")
    if document.format in ("png", "jpeg"):
        return _empty_parsed_invoice(
            document,
            (
                ParseIssue(
                    "OCR_NOT_SUPPORTED",
                    None,
                    "image invoice ingested and hashed, but OCR/text extraction is not implemented; fields cannot be extracted",
                    "WARNING",
                ),
            ),
            InvoiceSignatureEvidence("NOT_SUPPORTED", message="image format carries no verifiable issuer signature"),
        )
    raise InvoiceParseError("unsupported_format", f"unsupported document format {document.format!r}")

# ---------------------------------------------------------------------------
# Reconstruction from persisted normalized JSON
# ---------------------------------------------------------------------------


def _field_from_dict(data: Any) -> ExtractedField:
    if not isinstance(data, dict):
        return _missing()
    issues = data.get("issues") or ()
    return ExtractedField(
        value=data.get("value"),
        raw_value=data.get("raw_value") if isinstance(data.get("raw_value"), str) else None,
        source_location=data.get("source_location") if isinstance(data.get("source_location"), str) else None,
        source_text=data.get("source_text") if isinstance(data.get("source_text"), str) else None,
        extraction_method=data.get("extraction_method") if isinstance(data.get("extraction_method"), str) else "missing",
        confidence=data.get("confidence") if isinstance(data.get("confidence"), str) else CONFIDENCE_NONE,
        validation_status=data.get("validation_status")
        if isinstance(data.get("validation_status"), str)
        else STATUS_MISSING,
        issues=tuple(str(item) for item in issues) if isinstance(issues, (list, tuple)) else (),
    )


def normalized_invoice_from_dict(data: dict[str, Any]) -> NormalizedInvoice:
    """Reconstruct a :class:`NormalizedInvoice` from ``to_dict()`` output."""
    if not isinstance(data, dict):
        raise InvoiceParseError("invalid_normalized_invoice", "stored normalized invoice must be an object")
    document_sha256 = data.get("document_sha256")
    source_format = data.get("source_format")
    if not isinstance(document_sha256, str) or not isinstance(source_format, str):
        raise InvoiceParseError("invalid_normalized_invoice", "stored normalized invoice lacks identity fields")
    kwargs: dict[str, Any] = {
        "document_sha256": document_sha256,
        "source_format": source_format,
        "parser_version": data.get("parser_version") if isinstance(data.get("parser_version"), str) else PARSER_VERSION,
    }
    for name in NormalizedInvoice.required_and_optional_fields():
        kwargs[name] = _field_from_dict(data.get(name))
    line_items: list[LineItem] = []
    raw_items = data.get("line_items") or []
    if isinstance(raw_items, list):
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            item_issues = item.get("issues") or ()
            line_items.append(
                LineItem(
                    description=item.get("description") if isinstance(item.get("description"), str) else "",
                    amount_minor=item.get("amount_minor") if type(item.get("amount_minor")) is int else None,
                    source_location=item.get("source_location") if isinstance(item.get("source_location"), str) else None,
                    source_text=item.get("source_text") if isinstance(item.get("source_text"), str) else None,
                    extraction_method=item.get("extraction_method")
                    if isinstance(item.get("extraction_method"), str)
                    else "line_item",
                    issues=tuple(str(issue) for issue in item_issues) if isinstance(item_issues, (list, tuple)) else (),
                )
            )
    kwargs["line_items"] = tuple(line_items)
    kwargs["line_items_source"] = _field_from_dict(data.get("line_items_source"))
    signature = data.get("signature")
    if isinstance(signature, dict) and isinstance(signature.get("status"), str):
        kwargs["signature"] = InvoiceSignatureEvidence(
            status=signature["status"],
            algorithm=signature.get("algorithm") if isinstance(signature.get("algorithm"), str) else None,
            public_key=signature.get("public_key") if isinstance(signature.get("public_key"), str) else None,
            message=signature.get("message") if isinstance(signature.get("message"), str) else "",
            signed_payload_sha256=signature.get("signed_payload_sha256")
            if isinstance(signature.get("signed_payload_sha256"), str)
            else None,
        )
    issues: list[ParseIssue] = []
    raw_issues = data.get("parse_issues") or []
    if isinstance(raw_issues, list):
        for issue in raw_issues:
            if not isinstance(issue, dict) or not isinstance(issue.get("code"), str):
                continue
            issues.append(
                ParseIssue(
                    code=issue["code"],
                    field=issue.get("field") if isinstance(issue.get("field"), str) else None,
                    message=issue.get("message") if isinstance(issue.get("message"), str) else "",
                    severity=issue.get("severity") if isinstance(issue.get("severity"), str) else "ERROR",
                )
            )
    kwargs["parse_issues"] = tuple(issues)
    return NormalizedInvoice(**kwargs)
