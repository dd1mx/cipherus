"""Signed approval statements for CIPHERUS payment intents.

Two statement formats are supported:

* **v1 (legacy):** Ed25519 over a domain-separated canonical statement bound
  only to the intent hash, role, approver key and validity window. Kept so
  existing callers and tests continue to work when no treasury policy decision
  is involved.
* **v2 (policy-bound):** additionally commits to the policy decision ID,
  policy ID/version/hash and required approval configuration. A v2 approval is
  valid only for the exact decision produced under the active policy.

These functions authenticate approver keys and roles. They do not prove the
real-world identity of an approver; bind keys to people/roles in a trusted
registry and keep private keys in an HSM/KMS for production.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .payment_intent import (
    _b64url_decode,
    _b64url_encode,
    _is_int,
    IssuerKeyPair,
    IntentValidationError,
    signing_bytes,
    validate_signed_fields,
    verify_payment_intent,
)

APPROVAL_PROTOCOL_VERSION_V1 = "1"
APPROVAL_PROTOCOL_VERSION_V2 = "2"
APPROVAL_PROTOCOL_VERSION = APPROVAL_PROTOCOL_VERSION_V1  # legacy default

APPROVAL_DOMAIN_SEPARATOR = b"CIPHERUS-PAYMENT-APPROVAL-V1\n"
APPROVAL_DOMAIN_SEPARATOR_V2 = b"CIPHERUS-PAYMENT-APPROVAL-V2\n"

DEFAULT_APPROVAL_ROLES = frozenset({"treasury", "compliance", "risk"})
MAX_APPROVAL_TTL_SECONDS = 24 * 60 * 60
DEFAULT_APPROVAL_TTL_SECONDS = 15 * 60
MAX_CLOCK_SKEW_SECONDS = 5 * 60
NONCE_BYTES = 32
_ROLE_RE = re.compile(r"^[a-z][a-z_]{1,31}$")

# v1 legacy fields.
SIGNED_APPROVAL_FIELDS = (
    "protocol_version",
    "intent_id",
    "intent_hash",
    "role",
    "approver_public_key",
    "decided_at",
    "expires_at",
    "nonce",
)
ALL_APPROVAL_FIELDS = SIGNED_APPROVAL_FIELDS + ("signature",)

# v2 decision-bound fields.
SIGNED_APPROVAL_FIELDS_V2 = (
    "protocol_version",
    "intent_id",
    "intent_hash",
    "policy_decision_id",
    "policy_id",
    "policy_version",
    "policy_hash",
    "required_approvals",
    "required_roles",
    "allowed_roles",
    "role",
    "approver_public_key",
    "decided_at",
    "expires_at",
    "nonce",
)
ALL_APPROVAL_FIELDS_V2 = SIGNED_APPROVAL_FIELDS_V2 + ("signature",)


class ApprovalError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ApprovalPolicy:
    """Policy over distinct approvers and roles.

    ``min_approvals`` is the total number of distinct approver keys required.
    ``required_roles`` lists roles that must each be represented. The default
    policy is a 2-of-3: any two distinct approvers from treasury/compliance/risk.
    """

    allowed_roles: frozenset[str] = DEFAULT_APPROVAL_ROLES
    min_approvals: int = 2
    required_roles: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.allowed_roles:
            raise ApprovalError("invalid_policy", "allowed_roles must not be empty")
        for role in self.allowed_roles:
            if not isinstance(role, str) or not _ROLE_RE.fullmatch(role):
                raise ApprovalError("invalid_policy", f"invalid role name in policy: {role!r}")
        if not _is_int(self.min_approvals) or self.min_approvals < 1:
            raise ApprovalError("invalid_policy", "min_approvals must be a positive integer")
        if self.min_approvals > len(self.allowed_roles):
            raise ApprovalError("invalid_policy", "min_approvals cannot exceed allowed_roles count")
        if len(set(self.required_roles)) != len(self.required_roles):
            raise ApprovalError("invalid_policy", "required_roles contains duplicates")
        for role in self.required_roles:
            if role not in self.allowed_roles:
                raise ApprovalError("invalid_policy", f"required role {role!r} is not allowed by policy")
        if len(self.required_roles) > self.min_approvals:
            raise ApprovalError("invalid_policy", "required_roles cannot outnumber min_approvals")


@dataclass(frozen=True)
class ApprovalResult:
    valid: bool
    code: str
    message: str
    intent_hash: str | None = None
    approvals_count: int = 0
    approvers: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.valid


def intent_hash(intent: dict[str, Any]) -> str:
    """SHA-256 of the exact bytes the issuer signed (including domain separator)."""
    return hashlib.sha256(signing_bytes(intent)).hexdigest()


def _protocol(statement: dict[str, Any]) -> str:
    version = statement.get("protocol_version")
    if version not in (APPROVAL_PROTOCOL_VERSION_V1, APPROVAL_PROTOCOL_VERSION_V2):
        raise ApprovalError("unsupported_protocol_version", "unsupported approval protocol version")
    return str(version)


def _fields_for(protocol_version: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if protocol_version == APPROVAL_PROTOCOL_VERSION_V2:
        return SIGNED_APPROVAL_FIELDS_V2, ALL_APPROVAL_FIELDS_V2
    return SIGNED_APPROVAL_FIELDS, ALL_APPROVAL_FIELDS


def canonical_approval_bytes(statement: dict[str, Any]) -> bytes:
    """Canonical JSON bytes of the signed approval fields (excludes signature)."""
    if not isinstance(statement, dict):
        raise ApprovalError("invalid_type", "approval must be an object")
    if "protocol_version" not in statement:
        raise ApprovalError("missing_field", "missing field(s): protocol_version")
    protocol = _protocol(statement)
    signed_fields, all_fields = _fields_for(protocol)
    unknown = set(statement) - set(all_fields)
    if unknown:
        raise ApprovalError("unexpected_field", f"unexpected field(s): {', '.join(sorted(unknown))}")
    missing = [field for field in signed_fields if field not in statement]
    if missing:
        raise ApprovalError("missing_field", f"missing field(s): {', '.join(missing)}")
    signed = {field: statement[field] for field in signed_fields}
    try:
        return json.dumps(
            signed, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ApprovalError("non_canonical_value", f"cannot canonicalize approval: {exc}") from exc


def approval_signing_bytes(statement: dict[str, Any]) -> bytes:
    domain = (
        APPROVAL_DOMAIN_SEPARATOR_V2
        if statement.get("protocol_version") == APPROVAL_PROTOCOL_VERSION_V2
        else APPROVAL_DOMAIN_SEPARATOR
    )
    return domain + canonical_approval_bytes(statement)


def _approval_b64(value: Any, expected_len: int, field: str, code: str) -> bytes:
    try:
        return _b64url_decode(value, expected_len, field, code)
    except IntentValidationError as exc:
        raise ApprovalError(exc.code, exc.message) from exc


def _decision_view(decision: Any) -> dict[str, Any]:
    """Read the fields of a PolicyDecision-like object or mapping."""
    if decision is None:
        raise ApprovalError("policy_decision_required", "a policy decision is required for this approval")
    if isinstance(decision, dict):
        getter = decision.get
    else:
        getter = lambda name, default=None: getattr(decision, name, default)  # noqa: E731
    view = {
        "decision_id": getter("decision_id"),
        "intent_id": getter("intent_id"),
        "intent_hash": getter("intent_hash"),
        "decision": getter("decision"),
        "policy_id": getter("policy_id"),
        "policy_version": getter("policy_version"),
        "policy_hash": getter("policy_hash"),
        "required_approvals": getter("required_approvals"),
        "required_roles": tuple(getter("required_roles") or ()),
        "allowed_roles": tuple(getter("allowed_roles") or ()),
    }
    if not isinstance(view["decision_id"], str) or not view["decision_id"]:
        raise ApprovalError("invalid_policy_decision", "policy decision has no decision_id")
    if view["decision"] not in ("ALLOW", "REQUIRE_APPROVAL", "BLOCK"):
        raise ApprovalError("invalid_policy_decision", "policy decision has an invalid decision value")
    for name in ("policy_id", "policy_hash"):
        if not isinstance(view[name], str) or not view[name]:
            raise ApprovalError("invalid_policy_decision", f"policy decision has no {name}")
    if not _is_int(view["policy_version"]) or view["policy_version"] < 1:
        raise ApprovalError("invalid_policy_decision", "policy decision has an invalid policy_version")
    if not _is_int(view["required_approvals"]) or view["required_approvals"] < 0:
        raise ApprovalError("invalid_policy_decision", "policy decision has invalid required_approvals")
    if not all(isinstance(role, str) for role in view["required_roles"] + view["allowed_roles"]):
        raise ApprovalError("invalid_policy_decision", "policy decision roles must be strings")
    return view


def _validate_common_approval_fields(statement: dict[str, Any], intent: dict[str, Any]) -> None:
    if not isinstance(statement, dict):
        raise ApprovalError("invalid_type", "approval must be an object")
    from .security_runtime import runtime_global_gate_operation

    runtime_global_gate_operation("approval.create")
    if not isinstance(intent, dict):
        raise ApprovalError("invalid_intent", "intent must be an object")
    if statement["intent_id"] != intent.get("intent_id"):
        raise ApprovalError("intent_mismatch", "approval intent_id does not match the intent")
    expected_hash = intent_hash(intent)
    if statement["intent_hash"] != expected_hash:
        raise ApprovalError("intent_mismatch", "approval intent_hash does not match the canonical intent")
    role = statement["role"]
    if not isinstance(role, str) or not _ROLE_RE.fullmatch(role):
        raise ApprovalError("invalid_role", "approval role is malformed")
    _approval_b64(statement["approver_public_key"], 32, "approver_public_key", "invalid_approver_public_key")
    _approval_b64(statement["nonce"], NONCE_BYTES, "nonce", "invalid_nonce")
    decided_at = statement["decided_at"]
    expires_at = statement["expires_at"]
    if not _is_int(decided_at) or decided_at < 0:
        raise ApprovalError("invalid_timestamp", "decided_at must be a non-negative Unix timestamp")
    if not _is_int(expires_at) or expires_at <= decided_at:
        raise ApprovalError("invalid_validity_window", "expires_at must be after decided_at")
    if expires_at - decided_at > MAX_APPROVAL_TTL_SECONDS:
        raise ApprovalError("invalid_validity_window", "approval lifetime exceeds 24 hours")


def _validate_policy_binding(statement: dict[str, Any], decision: Any) -> dict[str, Any]:
    view = _decision_view(decision)
    if view["decision"] not in ("ALLOW", "REQUIRE_APPROVAL"):
        raise ApprovalError("policy_blocked", "approval cannot be bound to a BLOCK policy decision")
    if view["intent_id"] != statement["intent_id"] or view["intent_hash"] != statement["intent_hash"]:
        raise ApprovalError("decision_intent_mismatch", "policy decision is bound to a different intent")
    if statement["policy_decision_id"] != view["decision_id"]:
        raise ApprovalError("decision_mismatch", "approval is bound to a different policy decision")
    if statement["policy_id"] != view["policy_id"] or statement["policy_version"] != view["policy_version"]:
        raise ApprovalError("policy_version_mismatch", "approval is bound to a different policy version")
    if statement["policy_hash"] != view["policy_hash"]:
        raise ApprovalError("policy_hash_mismatch", "approval is bound to a different policy hash")
    if (
        statement["required_approvals"] != view["required_approvals"]
        or tuple(sorted(statement["required_roles"])) != tuple(sorted(view["required_roles"]))
        or tuple(sorted(statement["allowed_roles"])) != tuple(sorted(view["allowed_roles"]))
    ):
        raise ApprovalError(
            "approval_config_mismatch", "approval is bound to a different required-approval configuration"
        )
    if statement["role"] not in view["allowed_roles"]:
        raise ApprovalError("role_not_allowed", f"role {statement['role']!r} is not allowed by the policy decision")
    return view


def verify_approval_statement(
    statement: dict[str, Any],
    intent: dict[str, Any],
    *,
    now: int,
    allowed_roles: Iterable[str] | None = None,
    max_clock_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS,
    decision: Any = None,
    require_policy_binding: bool = False,
) -> str:
    """Verify one approval statement; return the approver public key."""
    if not isinstance(statement, dict):
        raise ApprovalError("invalid_type", "approval must be an object")
    if not isinstance(intent, dict):
        raise ApprovalError("invalid_intent", "intent must be an object")
    if "protocol_version" not in statement:
        raise ApprovalError("missing_field", "missing field(s): protocol_version")
    protocol = _protocol(statement)
    signed_fields, all_fields = _fields_for(protocol)
    missing = [field for field in all_fields if field not in statement]
    if missing:
        raise ApprovalError("missing_field", f"missing field(s): {', '.join(missing)}")
    unknown = set(statement) - set(all_fields)
    if unknown:
        raise ApprovalError("unexpected_field", f"unexpected field(s): {', '.join(sorted(unknown))}")
    _validate_common_approval_fields(statement, intent)

    view: dict[str, Any] | None = None
    if protocol == APPROVAL_PROTOCOL_VERSION_V2:
        if decision is None:
            raise ApprovalError("policy_decision_required", "v2 approval requires its policy decision")
        view = _validate_policy_binding(statement, decision)
    else:
        if decision is not None or require_policy_binding:
            raise ApprovalError(
                "approval_not_bound_to_policy",
                "v1 approval is not bound to a policy decision; create a policy-bound approval (decision=...)",
            )

    effective_allowed = view["allowed_roles"] if view is not None else None
    if allowed_roles is not None:
        allowed_set = set(allowed_roles)
        if statement["role"] not in allowed_set:
            raise ApprovalError("role_not_allowed", f"role {statement['role']!r} is not allowed by policy")
        if effective_allowed is not None:
            effective_allowed = tuple(role for role in effective_allowed if role in allowed_set)
    if view is not None and effective_allowed is not None and statement["role"] not in effective_allowed:
        raise ApprovalError("role_not_allowed", f"role {statement['role']!r} is not allowed by policy")

    signature = _approval_b64(statement["signature"], 64, "signature", "invalid_signature")
    public = Ed25519PublicKey.from_public_bytes(
        _approval_b64(
            statement["approver_public_key"], 32, "approver_public_key", "invalid_approver_public_key"
        )
    )
    try:
        public.verify(signature, approval_signing_bytes(statement))
    except InvalidSignature as exc:
        raise ApprovalError("invalid_signature", "approval signature does not match the statement") from exc
    if now >= statement["expires_at"]:
        raise ApprovalError("approval_expired", "approval statement has expired")
    if statement["decided_at"] > now + max_clock_skew_seconds:
        raise ApprovalError("approval_not_yet_valid", "approval decided_at is in the future")
    return statement["approver_public_key"]


def build_approval_statement(
    intent: dict[str, Any],
    approver_public_key: str,
    role: str,
    *,
    decided_at: int | None = None,
    expires_at: int | None = None,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    nonce: str | None = None,
    now: int | None = None,
    decision: Any = None,
) -> dict[str, Any]:
    """Build an unsigned approval statement (v1 without decision, v2 with decision).

    This is the canonical statement construction used by both the legacy
    in-process ``IssuerKeyPair`` path and managed-key signing through a KMS
    provider. ``approver_public_key`` is canonical base64url for a 32-byte
    Ed25519 public key. The returned dict contains every signed field and is
    ready for :func:`sign_approval_statement`.
    """
    _approval_b64(approver_public_key, 32, "approver_public_key", "invalid_approver_public_key")
    if not isinstance(role, str) or not _ROLE_RE.fullmatch(role):
        raise ApprovalError("invalid_role", "approval role is malformed")
    try:
        validate_signed_fields(intent)
    except IntentValidationError as exc:
        raise ApprovalError("invalid_intent", f"intent is not structurally valid: {exc.code}") from exc
    if not _is_int(ttl_seconds) or not (1 <= ttl_seconds <= MAX_APPROVAL_TTL_SECONDS):
        raise ApprovalError("invalid_validity_window", f"ttl_seconds must be in 1..{MAX_APPROVAL_TTL_SECONDS}")
    current = int(time.time()) if now is None else now
    decided = current if decided_at is None else decided_at
    expires = (decided + ttl_seconds) if expires_at is None else expires_at
    if not (_is_int(decided) and decided >= 0):
        raise ApprovalError("invalid_timestamp", "decided_at must be a non-negative Unix timestamp")
    if not (_is_int(expires) and decided < expires <= decided + MAX_APPROVAL_TTL_SECONDS):
        raise ApprovalError("invalid_validity_window", "approval expiry is outside the allowed window")
    nonce_value = _b64url_encode(os.urandom(NONCE_BYTES)) if nonce is None else nonce
    _approval_b64(nonce_value, NONCE_BYTES, "nonce", "invalid_nonce")

    if decision is None:
        if role not in DEFAULT_APPROVAL_ROLES:
            raise ApprovalError("invalid_role", f"role must be one of {sorted(DEFAULT_APPROVAL_ROLES)}")
        return {
            "protocol_version": APPROVAL_PROTOCOL_VERSION_V1,
            "intent_id": intent["intent_id"],
            "intent_hash": intent_hash(intent),
            "role": role,
            "approver_public_key": approver_public_key,
            "decided_at": decided,
            "expires_at": expires,
            "nonce": nonce_value,
        }
    view = _decision_view(decision)
    if view["decision"] == "BLOCK":
        raise ApprovalError("policy_blocked", "cannot create approval for a BLOCK policy decision")
    if view["decision"] == "ALLOW":
        raise ApprovalError("approvals_not_required", "ALLOW decision requires no approvals")
    if view["decision"] not in ("ALLOW", "REQUIRE_APPROVAL"):
        raise ApprovalError("invalid_policy_decision", "unsupported decision value")
    digest = intent_hash(intent)
    if view["intent_id"] != intent["intent_id"] or view["intent_hash"] != digest:
        raise ApprovalError("decision_intent_mismatch", "policy decision is bound to a different intent")
    if role not in view["allowed_roles"]:
        raise ApprovalError("role_not_allowed", f"role {role!r} is not allowed by the policy decision")
    return {
        "protocol_version": APPROVAL_PROTOCOL_VERSION_V2,
        "intent_id": intent["intent_id"],
        "intent_hash": digest,
        "policy_decision_id": view["decision_id"],
        "policy_id": view["policy_id"],
        "policy_version": view["policy_version"],
        "policy_hash": view["policy_hash"],
        "required_approvals": view["required_approvals"],
        "required_roles": sorted(view["required_roles"]),
        "allowed_roles": sorted(view["allowed_roles"]),
        "role": role,
        "approver_public_key": approver_public_key,
        "decided_at": decided,
        "expires_at": expires,
        "nonce": nonce_value,
    }


def sign_approval_statement(
    statement: dict[str, Any],
    signer: Callable[[bytes], bytes],
) -> dict[str, Any]:
    """Attach a detached Ed25519 signature to a statement built by :func:`build_approval_statement`.

    ``signer`` receives the exact domain-separated signing bytes and must return
    a 64-byte signature. It may be a KMS provider handle wrapper; private key
    bytes are never passed to or returned by this function.
    """
    if not isinstance(statement, dict):
        raise ApprovalError("invalid_type", "statement must be an object")
    from .security_runtime import runtime_global_gate_operation

    runtime_global_gate_operation("approval.sign")
    if "signature" in statement:
        raise ApprovalError("unexpected_field", "statement already contains a signature")
    if not callable(signer):
        raise TypeError("signer must be callable")
    try:
        signature = signer(approval_signing_bytes(statement))
    except ApprovalError:
        raise
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise ApprovalError("invalid_signature", "signer must return a 64-byte Ed25519 signature")
    signed = dict(statement)
    signed["signature"] = _b64url_encode(bytes(signature))
    return signed


def create_approval(
    intent: dict[str, Any],
    approver: IssuerKeyPair,
    role: str,
    *,
    decided_at: int | None = None,
    expires_at: int | None = None,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    nonce: str | None = None,
    now: int | None = None,
    decision: Any = None,
) -> dict[str, Any]:
    """Create and sign an approval statement with a legacy in-process key pair.

    Without ``decision`` this creates the legacy v1 statement. With a policy
    decision it creates a v2 statement bound to that exact decision. Existing
    behavior is preserved; new production approvals should sign through managed
    key handles (:mod:`cipherus.managed_approvals`).
    """
    if not isinstance(approver, IssuerKeyPair):
        raise TypeError("approver must be an IssuerKeyPair with an Ed25519 key")
    payload = build_approval_statement(
        intent,
        approver.public_key_b64,
        role,
        decided_at=decided_at,
        expires_at=expires_at,
        ttl_seconds=ttl_seconds,
        nonce=nonce,
        now=now,
        decision=decision,
    )
    return sign_approval_statement(payload, lambda message: approver._private_key.sign(message))


def evaluate_approvals(
    intent: dict[str, Any],
    approvals: Iterable[dict[str, Any]],
    policy: ApprovalPolicy | None = None,
    *,
    now: int | None = None,
    max_clock_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS,
    verify_intent: bool = True,
    decision: Any = None,
    require_policy_binding: bool = False,
) -> ApprovalResult:
    """Evaluate approval statements against a policy and optional policy decision."""
    current = int(time.time()) if now is None else now
    try:
        computed_hash = intent_hash(intent)
    except Exception as exc:  # malformed intent object
        return ApprovalResult(False, "invalid_intent", f"cannot hash intent: {exc}")

    view: dict[str, Any] | None = None
    if decision is not None:
        try:
            view = _decision_view(decision)
        except ApprovalError as exc:
            return ApprovalResult(False, exc.code, exc.message, intent_hash=computed_hash)
        if view["decision"] == "BLOCK":
            return ApprovalResult(False, "policy_blocked", "BLOCK decision cannot be approved", intent_hash=computed_hash)
        if view["intent_id"] != intent.get("intent_id") or view["intent_hash"] != computed_hash:
            return ApprovalResult(
                False, "decision_intent_mismatch", "policy decision is bound to a different intent", intent_hash=computed_hash
            )
        if view["decision"] == "ALLOW":
            try:
                statements_for_allow = list(approvals)
            except TypeError:
                return ApprovalResult(False, "invalid_approvals", "approvals must be iterable", computed_hash)
            if statements_for_allow:
                return ApprovalResult(
                    False, "approvals_not_required", "ALLOW decision does not accept approval statements", computed_hash
                )
            if verify_intent:
                intent_check = verify_payment_intent(intent, now=current)
                if not intent_check.valid:
                    return ApprovalResult(
                        False, "invalid_intent", f"intent verification failed: {intent_check.code}", computed_hash
                    )
            return ApprovalResult(True, "ok", "ALLOW decision requires no approvals", intent_hash=computed_hash)
        try:
            expected_policy = ApprovalPolicy(
                allowed_roles=frozenset(view["allowed_roles"]),
                min_approvals=view["required_approvals"],
                required_roles=tuple(view["required_roles"]),
            )
        except ApprovalError as exc:
            return ApprovalResult(False, "invalid_policy_decision", exc.message, intent_hash=computed_hash)
        if policy is not None and (
            frozenset(policy.allowed_roles) != frozenset(expected_policy.allowed_roles)
            or policy.min_approvals != expected_policy.min_approvals
            or tuple(sorted(policy.required_roles)) != tuple(sorted(expected_policy.required_roles))
        ):
            return ApprovalResult(
                False,
                "approval_policy_mismatch",
                "approval policy does not match the policy decision's required approval configuration",
                intent_hash=computed_hash,
            )
        policy = expected_policy
        require_policy_binding = True
    else:
        if require_policy_binding:
            return ApprovalResult(
                False, "policy_decision_required", "a policy decision is required for policy-bound approvals", computed_hash
            )
        policy = policy or ApprovalPolicy()

    if verify_intent:
        intent_check = verify_payment_intent(intent, now=current)
        if not intent_check.valid:
            return ApprovalResult(
                False,
                "invalid_intent",
                f"intent verification failed: {intent_check.code}",
                intent_hash=computed_hash,
            )

    try:
        statements = list(approvals)
    except TypeError:
        return ApprovalResult(False, "invalid_approvals", "approvals must be an iterable of statements", computed_hash)

    seen_approvers: set[str] = set()
    seen_nonces: set[str] = set()
    roles_present: set[str] = set()
    approvers: list[str] = []
    roles: list[str] = []

    for index, statement in enumerate(statements):
        try:
            approver_key = verify_approval_statement(
                statement,
                intent,
                now=current,
                allowed_roles=policy.allowed_roles,
                max_clock_skew_seconds=max_clock_skew_seconds,
                decision=decision,
                require_policy_binding=require_policy_binding,
            )
        except ApprovalError as exc:
            return ApprovalResult(
                False,
                exc.code,
                f"approval[{index}]: {exc.message}",
                intent_hash=computed_hash,
                approvals_count=len(approvers),
                approvers=tuple(approvers),
                roles=tuple(roles),
            )
        except IntentValidationError as exc:
            return ApprovalResult(
                False,
                "invalid_intent",
                f"approval[{index}] could not be checked: {exc.code}",
                intent_hash=computed_hash,
                approvals_count=len(approvers),
                approvers=tuple(approvers),
                roles=tuple(roles),
            )
        if approver_key in seen_approvers:
            return ApprovalResult(
                False,
                "duplicate_approver",
                f"approver {approver_key} appears more than once; each approver counts once",
                intent_hash=computed_hash,
                approvals_count=len(approvers),
                approvers=tuple(approvers),
                roles=tuple(roles),
            )
        if statement["nonce"] in seen_nonces:
            return ApprovalResult(
                False,
                "duplicate_nonce",
                "two approval statements reuse the same nonce",
                intent_hash=computed_hash,
                approvals_count=len(approvers),
                approvers=tuple(approvers),
                roles=tuple(roles),
            )
        seen_approvers.add(approver_key)
        seen_nonces.add(statement["nonce"])
        roles_present.add(statement["role"])
        approvers.append(approver_key)
        roles.append(statement["role"])

    if len(approvers) < policy.min_approvals:
        return ApprovalResult(
            False,
            "insufficient_approvals",
            f"need at least {policy.min_approvals} distinct approver(s), got {len(approvers)}",
            intent_hash=computed_hash,
            approvals_count=len(approvers),
            approvers=tuple(approvers),
            roles=tuple(roles),
        )
    missing_roles = [role for role in policy.required_roles if role not in roles_present]
    if missing_roles:
        return ApprovalResult(
            False,
            "missing_required_role",
            f"missing required approval role(s): {', '.join(missing_roles)}",
            intent_hash=computed_hash,
            approvals_count=len(approvers),
            approvers=tuple(approvers),
            roles=tuple(roles),
        )
    return ApprovalResult(
        True,
        "ok",
        "approval policy satisfied",
        intent_hash=computed_hash,
        approvals_count=len(approvers),
        approvers=tuple(approvers),
        roles=tuple(roles),
    )
