"""CIPHERUS Signed Payment Intent (protocol version 1).

A payment intent is a small, strict JSON object. The issuer signs a
domain-separated canonical serialization of every field except ``signature``
with Ed25519. Verification is offline and deterministic given the intent,
the current time, and optional replay store.

This module authenticates the *issuer key*. It does not prove who controls
that key in the real world; identity binding is a separate trust problem.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import time
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .address import (
    ADDRESS_KIND_SAPLING,
    ADDRESS_KIND_TRANSPARENT,
    ADDRESS_KIND_UNIFIED,
    AddressError,
    AddressInfo,
    classify_testnet_address,
)

PROTOCOL_VERSION = "1"
SUPPORTED_NETWORK = "zcash-testnet"
SUPPORTED_ASSET = "ZEC"

# 21 million ZEC, in zatoshis (1 ZEC = 100,000,000 zatoshis).
MAX_AMOUNT_ZATOSHIS = 21_000_000 * 100_000_000

MAX_TTL_SECONDS = 24 * 60 * 60
DEFAULT_TTL_SECONDS = 15 * 60
MAX_CLOCK_SKEW_SECONDS = 5 * 60
NONCE_BYTES = 32

DOMAIN_SEPARATOR = b"CIPHERUS-PAYMENT-INTENT-V1\n"

SIGNED_FIELDS = (
    "protocol_version",
    "intent_id",
    "network",
    "recipient_address",
    "amount",
    "asset",
    "invoice_id",
    "purpose",
    "created_at",
    "expires_at",
    "nonce",
    "issuer_public_key",
)
ALL_FIELDS = SIGNED_FIELDS + ("signature",)

_INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class IntentValidationError(ValueError):
    """Structured validation failure with a stable machine-readable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    code: str
    message: str
    intent_id: str | None = None
    address: AddressInfo | None = None

    def __bool__(self) -> bool:  # allows ``if verify_payment_intent(...):``
        return self.valid


# ---------------------------------------------------------------------------
# Encodings
# ---------------------------------------------------------------------------


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, expected_len: int, field: str, code: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise IntentValidationError(code, f"{field} must be unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise IntentValidationError(code, f"{field} is not valid base64url") from exc
    # Reject non-canonical encodings (wrong length, stray trailing bits).
    if len(raw) != expected_len or _b64url_encode(raw) != value:
        raise IntentValidationError(code, f"{field} must decode to exactly {expected_len} bytes")
    return raw


# ---------------------------------------------------------------------------
# Issuer keys
# ---------------------------------------------------------------------------


class IssuerKeyPair:
    """An Ed25519 key pair used only to authenticate payment intents."""

    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key
        self._public_key = private_key.public_key()

    @classmethod
    def generate(cls) -> "IssuerKeyPair":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "IssuerKeyPair":
        if len(raw) != 32:
            raise ValueError("Ed25519 private key seed must be 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    @classmethod
    def from_private_key_b64(cls, value: str) -> "IssuerKeyPair":
        raw = _b64url_decode(value, 32, "private_key", "invalid_private_key")
        return cls.from_private_bytes(raw)

    @property
    def private_bytes(self) -> bytes:
        return self._private_key.private_bytes_raw()

    @property
    def private_key_b64(self) -> str:
        return _b64url_encode(self.private_bytes)

    @property
    def public_bytes(self) -> bytes:
        return self._public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def public_key_b64(self) -> str:
        return _b64url_encode(self.public_bytes)


# ---------------------------------------------------------------------------
# Canonical serialization
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise IntentValidationError("duplicate_json_key", f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def loads_payment_intent(text: str) -> dict[str, Any]:
    """Parse JSON while rejecting duplicate keys, floats, and NaN/Infinity."""
    if not isinstance(text, str):
        raise IntentValidationError("invalid_json", "intent JSON must be text")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=lambda _: (_ for _ in ()).throw(
                IntentValidationError("invalid_json", "floating-point values are not allowed")
            ),
            parse_constant=lambda value: (_ for _ in ()).throw(
                IntentValidationError("invalid_json", f"non-finite JSON value {value!r}")
            ),
        )
    except IntentValidationError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IntentValidationError("invalid_json", f"malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise IntentValidationError("invalid_json", "intent must be a JSON object")
    return parsed


def canonical_payload_bytes(intent: dict[str, Any]) -> bytes:
    """Return the canonical JSON bytes of the signed fields.

    Rules (stable for protocol version 1 and aligned with RFC 8785 for this
    schema): UTF-8, object keys sorted lexicographically, no insignificant
    whitespace, no HTML escaping, no floats, and only the fixed intent fields.
    """
    if not isinstance(intent, dict):
        raise IntentValidationError("invalid_type", "intent must be an object")
    unknown = set(intent) - set(ALL_FIELDS)
    if unknown:
        raise IntentValidationError(
            "unexpected_field", f"unexpected field(s): {', '.join(sorted(unknown))}"
        )
    missing = [field for field in SIGNED_FIELDS if field not in intent]
    if missing:
        raise IntentValidationError("missing_field", f"missing field(s): {', '.join(missing)}")
    signed = {field: intent[field] for field in SIGNED_FIELDS}
    try:
        return json.dumps(
            signed,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise IntentValidationError("non_canonical_value", f"cannot canonicalize payload: {exc}") from exc


def signing_bytes(intent: dict[str, Any]) -> bytes:
    """Domain-separated bytes that Ed25519 signs."""
    return DOMAIN_SEPARATOR + canonical_payload_bytes(intent)


# ---------------------------------------------------------------------------
# Field validation
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return type(value) is int


def validate_signed_fields(intent: dict[str, Any]) -> AddressInfo:
    """Validate every non-signature field; return recipient address info."""
    if not isinstance(intent, dict):
        raise IntentValidationError("invalid_type", "intent must be an object")

    unknown = set(intent) - set(ALL_FIELDS)
    if unknown:
        raise IntentValidationError(
            "unexpected_field", f"unexpected field(s): {', '.join(sorted(unknown))}"
        )
    missing = [field for field in SIGNED_FIELDS if field not in intent]
    if missing:
        raise IntentValidationError("missing_field", f"missing field(s): {', '.join(missing)}")

    if intent["protocol_version"] != PROTOCOL_VERSION:
        raise IntentValidationError(
            "unsupported_protocol_version",
            f"protocol_version must be {PROTOCOL_VERSION!r}",
        )

    intent_id = intent["intent_id"]
    if not isinstance(intent_id, str):
        raise IntentValidationError("invalid_intent_id", "intent_id must be a UUIDv4 string")
    try:
        parsed_uuid = uuid.UUID(intent_id)
    except (ValueError, AttributeError) as exc:
        raise IntentValidationError("invalid_intent_id", "intent_id must be a UUIDv4 string") from exc
    if parsed_uuid.version != 4 or str(parsed_uuid) != intent_id:
        raise IntentValidationError(
            "invalid_intent_id", "intent_id must be a canonical lowercase UUIDv4"
        )

    if intent["network"] != SUPPORTED_NETWORK:
        raise IntentValidationError(
            "unsupported_network", f"network must be {SUPPORTED_NETWORK!r}; mainnet is refused"
        )

    recipient = intent["recipient_address"]
    if not isinstance(recipient, str):
        raise IntentValidationError("invalid_address", "recipient_address must be a string")
    try:
        address_info = classify_testnet_address(recipient)
    except AddressError as exc:
        raise IntentValidationError(exc.code, exc.message) from exc

    amount = intent["amount"]
    if not _is_int(amount):
        raise IntentValidationError("invalid_amount", "amount must be an integer number of zatoshis")
    if amount <= 0:
        raise IntentValidationError("invalid_amount", "amount must be greater than zero")
    if amount > MAX_AMOUNT_ZATOSHIS:
        raise IntentValidationError("invalid_amount", "amount exceeds the 21 million ZEC supply cap")

    if intent["asset"] != SUPPORTED_ASSET:
        raise IntentValidationError("unsupported_asset", f"asset must be {SUPPORTED_ASSET!r}")

    invoice_id = intent["invoice_id"]
    if not isinstance(invoice_id, str) or not _INVOICE_ID_RE.fullmatch(invoice_id):
        raise IntentValidationError(
            "invalid_invoice_id",
            "invoice_id must match [A-Za-z0-9][A-Za-z0-9._:/-]{0,127}",
        )

    purpose = intent["purpose"]
    if not isinstance(purpose, str):
        raise IntentValidationError("invalid_purpose", "purpose must be a string")
    if not (1 <= len(purpose) <= 512):
        raise IntentValidationError("invalid_purpose", "purpose must contain 1..512 characters")
    if purpose != purpose.strip():
        raise IntentValidationError("invalid_purpose", "purpose must not have leading/trailing whitespace")
    if any(unicodedata.category(ch).startswith("C") for ch in purpose):
        raise IntentValidationError("invalid_purpose", "purpose must not contain control characters")
    if not unicodedata.is_normalized("NFC", purpose):
        raise IntentValidationError("invalid_purpose", "purpose must be NFC-normalized")

    created_at = intent["created_at"]
    expires_at = intent["expires_at"]
    if not _is_int(created_at) or created_at < 0:
        raise IntentValidationError("invalid_timestamp", "created_at must be a non-negative Unix timestamp")
    if not _is_int(expires_at):
        raise IntentValidationError("invalid_timestamp", "expires_at must be a Unix timestamp")
    if expires_at <= created_at:
        raise IntentValidationError("invalid_validity_window", "expires_at must be after created_at")
    if expires_at - created_at > MAX_TTL_SECONDS:
        raise IntentValidationError(
            "invalid_validity_window", f"intent lifetime may not exceed {MAX_TTL_SECONDS} seconds"
        )

    _b64url_decode(intent["nonce"], NONCE_BYTES, "nonce", "invalid_nonce")
    _b64url_decode(intent["issuer_public_key"], 32, "issuer_public_key", "invalid_issuer_public_key")

    return address_info


# ---------------------------------------------------------------------------
# Create / sign / verify
# ---------------------------------------------------------------------------


def sign_payment_intent(intent: dict[str, Any], issuer: IssuerKeyPair) -> dict[str, Any]:
    """Validate the signed fields and return a new intent with ``signature`` set."""
    if not isinstance(issuer, IssuerKeyPair):
        raise TypeError("issuer must be an IssuerKeyPair")
    validate_signed_fields(intent)
    if intent["issuer_public_key"] != issuer.public_key_b64:
        raise IntentValidationError(
            "issuer_key_mismatch", "issuer_public_key does not match the signing key"
        )
    signature = issuer._private_key.sign(signing_bytes(intent))
    signed = {field: intent[field] for field in SIGNED_FIELDS}
    signed["signature"] = _b64url_encode(signature)
    return signed


def create_payment_intent(
    issuer: IssuerKeyPair,
    *,
    recipient_address: str,
    amount: int,
    invoice_id: str,
    purpose: str,
    network: str = SUPPORTED_NETWORK,
    asset: str = SUPPORTED_ASSET,
    created_at: int | None = None,
    expires_at: int | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    intent_id: str | None = None,
    nonce: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Create and sign a payment intent. Amounts are integer zatoshis."""
    if not isinstance(issuer, IssuerKeyPair):
        raise TypeError("issuer must be an IssuerKeyPair")
    if not _is_int(ttl_seconds) or not (1 <= ttl_seconds <= MAX_TTL_SECONDS):
        raise IntentValidationError(
            "invalid_validity_window", f"ttl_seconds must be in 1..{MAX_TTL_SECONDS}"
        )
    current = int(time.time()) if now is None else now
    created = current if created_at is None else created_at
    expires = (created + ttl_seconds) if expires_at is None else expires_at
    payload: dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "intent_id": str(uuid.uuid4()) if intent_id is None else intent_id,
        "network": network,
        "recipient_address": recipient_address,
        "amount": amount,
        "asset": asset,
        "invoice_id": invoice_id,
        "purpose": purpose,
        "created_at": created,
        "expires_at": expires,
        "nonce": _b64url_encode(os.urandom(NONCE_BYTES)) if nonce is None else nonce,
        "issuer_public_key": issuer.public_key_b64,
    }
    return sign_payment_intent(payload, issuer)


def _resolve_pinned_public_key(public_key: Any) -> str | None:
    if public_key is None:
        return None
    if isinstance(public_key, IssuerKeyPair):
        return public_key.public_key_b64
    if isinstance(public_key, (bytes, bytearray)):
        if len(public_key) != 32:
            raise IntentValidationError("invalid_issuer_public_key", "pinned public key must be 32 bytes")
        return _b64url_encode(bytes(public_key))
    if isinstance(public_key, str):
        _b64url_decode(public_key, 32, "issuer_public_key", "invalid_issuer_public_key")
        return public_key
    raise IntentValidationError("invalid_issuer_public_key", "unsupported pinned public key type")


def verify_payment_intent(
    intent: dict[str, Any],
    *,
    now: int | None = None,
    public_key: Any = None,
    store: Any = None,
    max_clock_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS,
    require_shielded: bool = False,
) -> VerificationResult:
    """Verify structure, signature, validity window and (optionally) replay.

    Order of checks: structural/field validation, signature, time window, then
    replay registration. Invalid intents are never recorded in ``store``.
    """
    intent_id = intent.get("intent_id") if isinstance(intent, dict) else None
    if not isinstance(intent_id, str):
        intent_id = None
    try:
        if isinstance(intent, dict):
            missing = [field for field in ALL_FIELDS if field not in intent]
            if missing:
                raise IntentValidationError("missing_field", f"missing field(s): {', '.join(missing)}")
        address_info = validate_signed_fields(intent)
        signature = _b64url_decode(intent.get("signature"), 64, "signature", "invalid_signature")
        try:
            pinned = _resolve_pinned_public_key(public_key)
        except IntentValidationError:
            raise
        if pinned is not None and pinned != intent["issuer_public_key"]:
            raise IntentValidationError(
                "issuer_key_mismatch", "intent was not signed by the pinned issuer key"
            )
        public = Ed25519PublicKey.from_public_bytes(
            _b64url_decode(intent["issuer_public_key"], 32, "issuer_public_key", "invalid_issuer_public_key")
        )
        try:
            public.verify(signature, signing_bytes(intent))
        except InvalidSignature as exc:
            raise IntentValidationError(
                "invalid_signature", "signature does not match the canonical payload"
            ) from exc
    except IntentValidationError as exc:
        return VerificationResult(False, exc.code, exc.message, intent_id=intent_id)

    if require_shielded and not address_info.is_shielded:
        return VerificationResult(
            False,
            "transparent_recipient_refused",
            "recipient has no Orchard or Sapling receiver and policy requires a shielded recipient",
            intent_id=intent_id,
            address=address_info,
        )

    current = int(time.time()) if now is None else now
    if not _is_int(current):
        raise TypeError("now must be an integer Unix timestamp")
    if current >= intent["expires_at"]:
        return VerificationResult(
            False, "expired", "intent has expired", intent_id=intent_id, address=address_info
        )
    if intent["created_at"] > current + max_clock_skew_seconds:
        return VerificationResult(
            False,
            "not_yet_valid",
            "created_at is in the future beyond the allowed clock skew",
            intent_id=intent_id,
            address=address_info,
        )

    if store is not None:
        outcome = store.record_if_new(intent, recorded_at=current)
        if not outcome.recorded:
            return VerificationResult(
                False, outcome.reason or "duplicate_intent", outcome.message, intent_id=intent_id
            )

    return VerificationResult(
        True, "ok", "payment intent is valid", intent_id=intent_id, address=address_info
    )
