"""Canonical, signed external trust checkpoints (Milestone 008).

A checkpoint is a small canonical JSON document containing only hashes, counts,
version numbers and identifiers — never secrets, raw invoices, memos or private
customer data. It is bound to an application and network identifier, chained to
the previous checkpoint, hashed with a domain separator, and signed with
Ed25519. Checkpoints are immutable: the checkpoint id is derived from the hash.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CHECKPOINT_SCHEMA_VERSION = "cipherus-trust-checkpoint-v1"
CHECKPOINT_HASH_DOMAIN = "CIPHERUS-TRUST-CHECKPOINT-V1\n"
CHECKPOINT_SIGNATURE_DOMAIN = "CIPHERUS-TRUST-CHECKPOINT-SIG-V1\n"
ZERO_HASH = "0" * 64

CHECKPOINT_FIELDS = (
    "schema_version",
    "checkpoint_id",
    "sequence",
    "application_id",
    "network",
    "anchor_id",
    "created_at",
    "audit_event_count",
    "audit_head_hash",
    "treasury_policy_id",
    "treasury_policy_version",
    "treasury_policy_hash",
    "journal_heads",
    "previous_checkpoint_hash",
    "checkpoint_hash",
    "authentication",
)
_OPTIONAL_POLICY_FIELDS = {"treasury_policy_id", "treasury_policy_version", "treasury_policy_hash"}
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class TrustCheckpointError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class CheckpointVerification:
    valid: bool
    code: str
    message: str
    checkpoint_id: str | None = None
    errors: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "errors": [dict(e) for e in self.errors]}


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    code: str
    message: str
    count: int
    latest_sequence: int | None
    head_hash: str | None
    errors: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "errors": [dict(e) for e in self.errors]}


def canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise TrustCheckpointError("invalid_checkpoint_format", f"checkpoint is not canonical JSON: {exc}") from exc


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.fullmatch(value))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, expected_len: int, *, field_name: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise TrustCheckpointError("invalid_signature", f"{field_name} is not canonical base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - normalized below
        raise TrustCheckpointError("invalid_signature", f"{field_name} is not valid base64url") from exc
    if len(raw) != expected_len or _b64url_encode(raw) != value:
        raise TrustCheckpointError("invalid_signature", f"{field_name} has the wrong length or encoding")
    return raw


def _is_seq_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def validate_checkpoint_structure(checkpoint: Any) -> None:
    """Strictly validate fields and metadata; raises ``TrustCheckpointError``."""
    if not isinstance(checkpoint, Mapping):
        raise TrustCheckpointError("invalid_checkpoint_format", "checkpoint must be an object")
    keys = set(checkpoint)
    allowed = set(CHECKPOINT_FIELDS)
    unknown = keys - allowed
    if unknown:
        raise TrustCheckpointError("invalid_checkpoint_format", f"checkpoint has unexpected field(s): {sorted(unknown)}")
    missing = allowed - keys - _OPTIONAL_POLICY_FIELDS
    if missing:
        raise TrustCheckpointError("invalid_checkpoint_format", f"checkpoint is missing field(s): {sorted(missing)}")
    if checkpoint.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
        raise TrustCheckpointError("unsupported_schema_version", "checkpoint schema version is unsupported")
    for name in ("checkpoint_id", "application_id", "network", "anchor_id"):
        value = checkpoint.get(name)
        if not isinstance(value, str) or not value or len(value) > 256 or "\x00" in value:
            raise TrustCheckpointError("invalid_checkpoint_format", f"{name} must be a non-empty string")
    if not str(checkpoint["checkpoint_id"]).startswith("cp_"):
        raise TrustCheckpointError("invalid_checkpoint_format", "checkpoint_id must start with 'cp_'")
    if type(checkpoint.get("sequence")) is not int or checkpoint["sequence"] < 1:
        raise TrustCheckpointError("invalid_checkpoint_format", "sequence must be a positive integer")
    if not _is_seq_int(checkpoint.get("created_at")):
        raise TrustCheckpointError("invalid_checkpoint_format", "created_at must be a non-negative integer")
    if not _is_seq_int(checkpoint.get("audit_event_count")):
        raise TrustCheckpointError("invalid_checkpoint_format", "audit_event_count must be a non-negative integer")
    if not _is_hash(checkpoint.get("audit_head_hash")):
        raise TrustCheckpointError("invalid_checkpoint_format", "audit_head_hash must be 64 lowercase hex characters")
    if not _is_hash(checkpoint.get("previous_checkpoint_hash")):
        raise TrustCheckpointError("invalid_checkpoint_format", "previous_checkpoint_hash must be 64 lowercase hex characters")
    if not _is_hash(checkpoint.get("checkpoint_hash")):
        raise TrustCheckpointError("invalid_checkpoint_format", "checkpoint_hash must be 64 lowercase hex characters")
    policy_values = [checkpoint.get(name) for name in _OPTIONAL_POLICY_FIELDS]
    if all(value is None for value in policy_values):
        pass
    elif any(value is None for value in policy_values):
        raise TrustCheckpointError("invalid_checkpoint_format", "treasury policy fields must be all present or all absent")
    else:
        if not isinstance(checkpoint["treasury_policy_id"], str) or not checkpoint["treasury_policy_id"]:
            raise TrustCheckpointError("invalid_checkpoint_format", "treasury_policy_id is malformed")
        if type(checkpoint["treasury_policy_version"]) is not int or checkpoint["treasury_policy_version"] < 1:
            raise TrustCheckpointError("invalid_checkpoint_format", "treasury_policy_version must be a positive integer")
        if not _is_hash(checkpoint["treasury_policy_hash"]):
            raise TrustCheckpointError("invalid_checkpoint_format", "treasury_policy_hash must be 64 lowercase hex characters")
    journal_heads = checkpoint.get("journal_heads")
    if not isinstance(journal_heads, Mapping):
        raise TrustCheckpointError("invalid_checkpoint_format", "journal_heads must be an object")
    for store, head in journal_heads.items():
        if not isinstance(store, str) or not store or len(store) > 64:
            raise TrustCheckpointError("invalid_checkpoint_format", "journal head store name is malformed")
        if not isinstance(head, Mapping) or set(head) != {"count", "head_hash"}:
            raise TrustCheckpointError("invalid_checkpoint_format", f"journal head for {store!r} is malformed")
        if not _is_seq_int(head["count"]) or not _is_hash(head["head_hash"]):
            raise TrustCheckpointError("invalid_checkpoint_format", f"journal head for {store!r} is malformed")
    auth = checkpoint.get("authentication")
    if not isinstance(auth, Mapping) or set(auth) != {"algorithm", "public_key", "signature"}:
        raise TrustCheckpointError("invalid_checkpoint_format", "authentication must contain algorithm, public_key and signature")
    if auth.get("algorithm") != "Ed25519":
        raise TrustCheckpointError("invalid_signature", "unsupported checkpoint signature algorithm")
    _b64url_decode(auth.get("public_key"), 32, field_name="authentication.public_key")
    _b64url_decode(auth.get("signature"), 64, field_name="authentication.signature")


def checkpoint_body_without_proof(checkpoint: Mapping[str, Any]) -> dict[str, Any]:
    """Fields covered by ``checkpoint_hash`` (excludes hash and signature)."""
    body = {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "sequence": checkpoint["sequence"],
        "application_id": checkpoint["application_id"],
        "network": checkpoint["network"],
        "anchor_id": checkpoint["anchor_id"],
        "created_at": checkpoint["created_at"],
        "audit_event_count": checkpoint["audit_event_count"],
        "audit_head_hash": checkpoint["audit_head_hash"],
        "treasury_policy_id": checkpoint.get("treasury_policy_id"),
        "treasury_policy_version": checkpoint.get("treasury_policy_version"),
        "treasury_policy_hash": checkpoint.get("treasury_policy_hash"),
        "journal_heads": {
            store: {"count": head["count"], "head_hash": head["head_hash"]}
            for store, head in dict(checkpoint["journal_heads"]).items()
        },
        "previous_checkpoint_hash": checkpoint["previous_checkpoint_hash"],
    }
    return body


def compute_checkpoint_hash(checkpoint: Mapping[str, Any]) -> str:
    body = checkpoint_body_without_proof(checkpoint)
    return hashlib.sha256((CHECKPOINT_HASH_DOMAIN + canonical_json(body)).encode("utf-8")).hexdigest()


def checkpoint_id_for_hash(checkpoint_hash: str) -> str:
    if not _is_hash(checkpoint_hash):
        raise TrustCheckpointError("invalid_checkpoint_format", "checkpoint hash must be 64 lowercase hex characters")
    return "cp_" + checkpoint_hash[:24]


def _signing_bytes(checkpoint_hash: str) -> bytes:
    return (CHECKPOINT_SIGNATURE_DOMAIN + checkpoint_hash).encode("utf-8")


def _coerce_private_key(private_key: Any) -> Ed25519PrivateKey:
    if isinstance(private_key, Ed25519PrivateKey):
        return private_key
    if isinstance(private_key, (bytes, bytearray)) and len(private_key) == 32:
        return Ed25519PrivateKey.from_private_bytes(bytes(private_key))
    raise TrustCheckpointError("invalid_signing_key", "checkpoint signing key must be an Ed25519 private key or 32-byte seed")


def public_key_b64_for_private(private_key: Any) -> str:
    key = _coerce_private_key(private_key)
    raw = key.public_key().public_bytes_raw() if hasattr(key.public_key(), "public_bytes_raw") else key.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw,
    )
    return _b64url_encode(raw)


def create_signed_checkpoint(
    fields: Mapping[str, Any],
    private_key: Any,
    *,
    sequence: int,
    previous_checkpoint_hash: str,
) -> dict[str, Any]:
    """Build and sign an immutable checkpoint from unhashed state fields."""
    if type(sequence) is not int or sequence < 1:
        raise TrustCheckpointError("invalid_checkpoint_format", "sequence must be a positive integer")
    if not _is_hash(previous_checkpoint_hash):
        raise TrustCheckpointError("invalid_checkpoint_format", "previous_checkpoint_hash must be 64 lowercase hex characters")
    if sequence == 1 and previous_checkpoint_hash != ZERO_HASH:
        raise TrustCheckpointError("broken_chain", "first checkpoint must link to the zero previous hash")
    if sequence > 1 and previous_checkpoint_hash == ZERO_HASH:
        raise TrustCheckpointError("broken_chain", "non-initial checkpoint must link to a previous checkpoint")
    required_fields = ("application_id", "network", "anchor_id", "created_at", "audit_event_count", "audit_head_hash")
    missing_fields = [name for name in required_fields if name not in fields or fields[name] is None]
    if missing_fields:
        raise TrustCheckpointError("invalid_checkpoint_format", f"checkpoint is missing required field(s): {missing_fields}")
    draft: dict[str, Any] = {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "sequence": sequence,
        "application_id": fields["application_id"],
        "network": fields["network"],
        "anchor_id": fields["anchor_id"],
        "created_at": fields["created_at"],
        "audit_event_count": fields["audit_event_count"],
        "audit_head_hash": fields["audit_head_hash"],
        "treasury_policy_id": fields.get("treasury_policy_id"),
        "treasury_policy_version": fields.get("treasury_policy_version"),
        "treasury_policy_hash": fields.get("treasury_policy_hash"),
        "journal_heads": fields.get("journal_heads") or {},
        "previous_checkpoint_hash": previous_checkpoint_hash,
    }
    # Validate the unsigned body using a temporary structural pass.
    checkpoint_hash = compute_checkpoint_hash(draft)
    key = _coerce_private_key(private_key)
    public_raw = key.public_key().public_bytes_raw() if hasattr(key.public_key(), "public_bytes_raw") else key.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw,
    )
    signature = key.sign(_signing_bytes(checkpoint_hash))
    checkpoint = dict(draft)
    checkpoint["checkpoint_id"] = checkpoint_id_for_hash(checkpoint_hash)
    checkpoint["checkpoint_hash"] = checkpoint_hash
    checkpoint["authentication"] = {
        "algorithm": "Ed25519",
        "public_key": _b64url_encode(public_raw),
        "signature": _b64url_encode(signature),
    }
    validate_checkpoint_structure(checkpoint)
    if compute_checkpoint_hash(checkpoint) != checkpoint_hash:
        raise TrustCheckpointError("invalid_checkpoint_hash", "checkpoint hash changed during construction")
    return checkpoint


def verify_checkpoint(
    checkpoint: Any,
    *,
    public_key_b64: str | None = None,
    expected_application_id: str | None = None,
    expected_network: str | None = None,
) -> CheckpointVerification:
    errors: list[dict[str, Any]] = []
    checkpoint_id = checkpoint.get("checkpoint_id") if isinstance(checkpoint, Mapping) and isinstance(checkpoint.get("checkpoint_id"), str) else None
    try:
        validate_checkpoint_structure(checkpoint)
    except TrustCheckpointError as exc:
        return CheckpointVerification(False, exc.code, exc.message, checkpoint_id=checkpoint_id, errors=({"code": exc.code, "message": exc.message},))
    assert isinstance(checkpoint, Mapping)
    computed = compute_checkpoint_hash(checkpoint)
    if computed != checkpoint["checkpoint_hash"]:
        errors.append({"code": "invalid_checkpoint_hash", "message": "checkpoint_hash does not match canonical checkpoint body"})
    expected_id = checkpoint_id_for_hash(checkpoint["checkpoint_hash"])
    if checkpoint["checkpoint_id"] != expected_id:
        errors.append({"code": "invalid_checkpoint_id", "message": "checkpoint_id is not derived from checkpoint_hash"})
    if expected_application_id is not None and checkpoint["application_id"] != expected_application_id:
        errors.append({"code": "wrong_application_id", "message": f"checkpoint application_id {checkpoint['application_id']!r} does not match expected {expected_application_id!r}"})
    if expected_network is not None and checkpoint["network"] != expected_network:
        errors.append({"code": "wrong_network", "message": f"checkpoint network {checkpoint['network']!r} does not match expected {expected_network!r}"})
    auth = checkpoint["authentication"]
    if public_key_b64 is not None and auth["public_key"] != public_key_b64:
        errors.append({"code": "invalid_signature", "message": "checkpoint is signed by an unexpected public key"})
    try:
        public_raw = _b64url_decode(auth["public_key"], 32, field_name="authentication.public_key")
        signature = _b64url_decode(auth["signature"], 64, field_name="authentication.signature")
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, _signing_bytes(checkpoint["checkpoint_hash"]))
    except InvalidSignature:
        errors.append({"code": "invalid_signature", "message": "checkpoint Ed25519 signature does not verify"})
    except TrustCheckpointError as exc:
        errors.append({"code": exc.code, "message": exc.message})
    if errors:
        return CheckpointVerification(False, errors[0]["code"], errors[0]["message"], checkpoint_id=checkpoint_id, errors=tuple(errors))
    return CheckpointVerification(True, "ok", "checkpoint structure, hash and signature are valid", checkpoint_id=checkpoint_id)


def verify_checkpoint_chain(
    checkpoints: Iterable[Any],
    *,
    public_key_b64: str | None = None,
    expected_application_id: str | None = None,
    expected_network: str | None = None,
) -> ChainVerification:
    items = list(checkpoints)
    errors: list[dict[str, Any]] = []
    try:
        ordered = sorted(items, key=lambda c: (c.get("sequence") if isinstance(c, Mapping) and type(c.get("sequence")) is int else -1))
    except Exception:  # noqa: BLE001
        ordered = items
    if not ordered:
        return ChainVerification(False, "empty_chain", "no checkpoints available", 0, None, None)
    seen_ids: set[str] = set()
    seen_sequences: set[int] = set()
    previous: Mapping[str, Any] | None = None
    expected_sequence = 1
    for checkpoint in ordered:
        verification = verify_checkpoint(
            checkpoint, public_key_b64=public_key_b64, expected_application_id=expected_application_id, expected_network=expected_network
        )
        if not verification.valid:
            errors.append({"code": verification.code, "message": verification.message, "checkpoint_id": verification.checkpoint_id})
            continue
        assert isinstance(checkpoint, Mapping)
        seq = checkpoint["sequence"]
        if seq in seen_sequences:
            errors.append({"code": "sequence_duplicate", "message": f"duplicate checkpoint sequence {seq}", "checkpoint_id": checkpoint["checkpoint_id"]})
            continue
        seen_sequences.add(seq)
        if checkpoint["checkpoint_id"] in seen_ids:
            errors.append({"code": "checkpoint_duplicate", "message": "duplicate checkpoint id", "checkpoint_id": checkpoint["checkpoint_id"]})
        seen_ids.add(checkpoint["checkpoint_id"])
        if seq != expected_sequence:
            errors.append({"code": "sequence_regression" if seq < expected_sequence else "sequence_gap", "message": f"expected sequence {expected_sequence}, found {seq}", "checkpoint_id": checkpoint["checkpoint_id"]})
        if previous is None:
            if checkpoint["previous_checkpoint_hash"] != ZERO_HASH:
                errors.append({"code": "broken_chain", "message": "first checkpoint does not link to the zero hash", "checkpoint_id": checkpoint["checkpoint_id"]})
        else:
            if checkpoint.get("sequence") != previous.get("sequence") + 1:
                errors.append({"code": "broken_chain", "message": "checkpoint sequences are not contiguous", "checkpoint_id": checkpoint["checkpoint_id"]})
            if checkpoint["previous_checkpoint_hash"] != previous.get("checkpoint_hash"):
                errors.append({"code": "broken_chain", "message": "checkpoint does not link to the previous checkpoint hash", "checkpoint_id": checkpoint["checkpoint_id"]})
            if checkpoint["created_at"] < previous.get("created_at", 0):
                errors.append({"code": "sequence_regression", "message": "checkpoint timestamp went backwards", "checkpoint_id": checkpoint["checkpoint_id"]})
        previous = checkpoint
        expected_sequence = seq + 1
    if errors:
        return ChainVerification(
            False, errors[0]["code"], errors[0]["message"], len(ordered),
            previous.get("sequence") if previous is not None else None,
            previous.get("checkpoint_hash") if previous is not None else None,
            tuple(errors),
        )
    assert previous is not None
    return ChainVerification(True, "ok", f"{len(ordered)} checkpoint(s) form a valid monotonic chain", len(ordered), previous["sequence"], previous["checkpoint_hash"])


def checkpoint_summary(checkpoint: Mapping[str, Any]) -> dict[str, Any]:
    """Public summary without any signature material beyond the public key."""
    return {
        "checkpoint_id": checkpoint.get("checkpoint_id"),
        "sequence": checkpoint.get("sequence"),
        "application_id": checkpoint.get("application_id"),
        "network": checkpoint.get("network"),
        "anchor_id": checkpoint.get("anchor_id"),
        "created_at": checkpoint.get("created_at"),
        "audit_event_count": checkpoint.get("audit_event_count"),
        "audit_head_hash": checkpoint.get("audit_head_hash"),
        "treasury_policy_id": checkpoint.get("treasury_policy_id"),
        "treasury_policy_version": checkpoint.get("treasury_policy_version"),
        "treasury_policy_hash": checkpoint.get("treasury_policy_hash"),
        "journal_heads": checkpoint.get("journal_heads"),
        "previous_checkpoint_hash": checkpoint.get("previous_checkpoint_hash"),
        "checkpoint_hash": checkpoint.get("checkpoint_hash"),
        "signer_public_key": (checkpoint.get("authentication") or {}).get("public_key"),
    }
