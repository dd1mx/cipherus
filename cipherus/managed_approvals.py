"""Managed-key approval creation and verification (Milestone 006).

Integrates the Key Management Service with the existing approval statements
without rebuilding the approval system:

* statements are still built by :func:`cipherus.approvals.build_approval_statement`
  (identical v1/v2 fields, canonical hash and domain separation);
* signatures are produced through a KMS key handle — private key material never
  reaches approval code;
* :func:`evaluate_managed_approvals` first runs the unchanged cryptographic/
  threshold/decision checks in :func:`cipherus.approvals.evaluate_approvals`,
  then adds registry authorization checks: the approver public key must belong
  to a registered key that is currently ACTIVE (not pending/suspended/revoked/
  expired/retired), its identity must be ACTIVE, the identity must currently
  hold the approval's role and must have held it when the approval was signed,
  and the same identity may not satisfy two approvals.

Legacy v1/v2 statements signed by ephemeral keys remain verifiable through the
original :func:`cipherus.approvals.evaluate_approvals` and
:func:`verify_historical_approval`; they are rejected by the managed path as
``unknown_approver_key`` because they are not bound to registered identities.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .approvals import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    MAX_CLOCK_SKEW_SECONDS,
    ApprovalError,
    ApprovalPolicy,
    ApprovalResult,
    approval_signing_bytes,
    build_approval_statement,
    evaluate_approvals,
    intent_hash,
    sign_approval_statement,
    verify_approval_statement,
)
from .identity import effective_key_status, role_assignments_at, validate_identity_id, validate_role
from .key_management import EV_VERIFICATION_FAILED, KeyManagementService
from .key_provider import (
    DEFAULT_KEY_PURPOSE,
    IDENTITY_STATUS_ACTIVE,
    STATUS_ACTIVE,
    STATUS_EXPIRED,
    STATUS_PENDING,
    STATUS_RETIRED,
    STATUS_REVOKED,
    STATUS_SUSPENDED,
    KeyManagementError,
    KeyStoreError,
)
from .key_store import KeyStore


@dataclass(frozen=True)
class ManagedApprovalResult:
    valid: bool
    code: str
    message: str
    intent_hash: str | None = None
    approvals_count: int = 0
    approvers: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()
    identity_ids: tuple[str, ...] = ()
    key_ids: tuple[str, ...] = ()
    signers: tuple[dict[str, Any], ...] = ()
    base_result: ApprovalResult | None = None

    def __bool__(self) -> bool:
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "code": self.code,
            "message": self.message,
            "intent_hash": self.intent_hash,
            "approvals_count": self.approvals_count,
            "approvers": list(self.approvers),
            "roles": list(self.roles),
            "identity_ids": list(self.identity_ids),
            "key_ids": list(self.key_ids),
            "signers": [dict(item) for item in self.signers],
        }


@dataclass(frozen=True)
class HistoricalVerificationResult:
    valid: bool
    code: str
    message: str
    key_id: str | None = None
    identity_id: str | None = None
    current_key_status: str | None = None
    decided_at: int | None = None
    intent_hash: str | None = None

    def __bool__(self) -> bool:
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "code": self.code,
            "message": self.message,
            "key_id": self.key_id,
            "identity_id": self.identity_id,
            "current_key_status": self.current_key_status,
            "decided_at": self.decided_at,
            "intent_hash": self.intent_hash,
        }


def _store_of(service_or_store: KeyManagementService | KeyStore) -> KeyStore:
    if isinstance(service_or_store, KeyManagementService):
        return service_or_store.store
    if isinstance(service_or_store, KeyStore):
        return service_or_store
    raise TypeError("expected KeyManagementService or KeyStore")


def _active_key_for_identity(service: KeyManagementService, identity_id: str, role: str, now: int) -> Mapping[str, Any]:
    with service.store.atomic() as conn:
        identity = service.store.get_identity_conn(conn, identity_id)
        if identity is None:
            raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
        if identity["status"] != IDENTITY_STATUS_ACTIVE:
            raise KeyManagementError("identity_not_active", f"identity {identity_id} is not active")
        if not role_assignments_at(conn, identity_id, role, now):
            raise KeyManagementError("role_not_authorized", f"identity {identity_id} holds no active authorization for role {role}")
        rows = conn.execute(
            "SELECT * FROM keys WHERE identity_id = ? AND purpose = ? AND status = 'ACTIVE' AND material_deleted = 0 ORDER BY activated_at ASC, key_id ASC",
            (identity_id, DEFAULT_KEY_PURPOSE),
        ).fetchall()
        candidates = [service.store._key_row(row) for row in rows]
        candidates = [key for key in candidates if effective_key_status(key, now) == STATUS_ACTIVE]
        if not candidates:
            raise KeyStoreError("no_active_key", f"identity {identity_id} has no active key for purpose {DEFAULT_KEY_PURPOSE}")
        if len(candidates) > 1:  # defensive: the partial unique index prevents this
            raise KeyStoreError("multiple_active_keys", f"identity {identity_id} has multiple active keys for purpose {DEFAULT_KEY_PURPOSE}")
        return candidates[0]


def create_managed_approval(
    service: KeyManagementService,
    intent: dict[str, Any],
    identity_id: str,
    role: str,
    *,
    key_id: str | None = None,
    decided_at: int | None = None,
    expires_at: int | None = None,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    nonce: str | None = None,
    now: int | None = None,
    decision: Any = None,
) -> dict[str, Any]:
    """Create and sign an approval statement through a managed key handle."""
    if not isinstance(service, KeyManagementService):
        raise TypeError("service must be a KeyManagementService")
    if hasattr(service, "_require_trust"):
        service._require_trust("approval.create")
    identity_id = validate_identity_id(identity_id)
    role = validate_role(role)
    current = service._now(now)
    if key_id is None:
        key = _active_key_for_identity(service, identity_id, role, current)
        key_id = key["key_id"]
        public_key = key["public_key"]
    else:
        key = service.store.require_key(key_id)
        if key["identity_id"] != identity_id:
            raise KeyManagementError("key_identity_mismatch", "key does not belong to the requested identity")
        public_key = key["public_key"]
    statement = build_approval_statement(
        intent,
        public_key,
        role,
        decided_at=decided_at,
        expires_at=expires_at,
        ttl_seconds=ttl_seconds,
        nonce=nonce,
        now=current,
        decision=decision,
    )
    signing_bytes = approval_signing_bytes(statement)
    intent_id = intent.get("intent_id") if isinstance(intent, dict) and isinstance(intent.get("intent_id"), str) else None
    decision_id = getattr(decision, "decision_id", None) if decision is not None else None
    result = service.sign_with_key(
        key_id,
        signing_bytes,
        now=current,
        required_role=role,
        purpose=DEFAULT_KEY_PURPOSE,
        expected_identity_id=identity_id,
        operation_ref=f"approval:{intent_id}:{role}" if intent_id else f"approval:{role}",
        details={
            "intent_id": intent_id,
            "role": role,
            "decision_id": decision_id if isinstance(decision_id, str) else None,
            "statement_sha256": hashlib.sha256(signing_bytes).hexdigest(),
        },
    )
    signed = sign_approval_statement(statement, lambda _message: result.signature.signature)
    return signed


_STATUS_DENIAL = {
    STATUS_PENDING: ("key_not_active", "approver key is PENDING and not authorized for approvals"),
    STATUS_SUSPENDED: ("key_suspended", "approver key is SUSPENDED"),
    STATUS_REVOKED: ("key_revoked", "approver key is REVOKED"),
    STATUS_EXPIRED: ("key_expired", "approver key is EXPIRED"),
    STATUS_RETIRED: ("key_retired", "approver key is RETIRED (rotated out) and cannot authorize new payments"),
}


def evaluate_managed_approvals(
    service: KeyManagementService,
    intent: dict[str, Any],
    approvals: Iterable[dict[str, Any]],
    policy: ApprovalPolicy | None = None,
    *,
    now: int | None = None,
    max_clock_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS,
    verify_intent: bool = True,
    decision: Any = None,
    require_policy_binding: bool = False,
    audit_failures: bool = True,
) -> ManagedApprovalResult:
    """Cryptographically verify approvals and check current registry authorization.

    Safe for new payment authorization: keys must be ACTIVE (not revoked,
    suspended, expired or retired), identities ACTIVE and roles actively
    authorized now and at signing time. Duplicate approver identities are
    rejected even if they present different historical keys.
    """
    if not isinstance(service, KeyManagementService):
        raise TypeError("service must be a KeyManagementService")
    current = service._now(now)
    try:
        statements = list(approvals)
    except TypeError:
        try:
            digest = intent_hash(intent)
        except Exception:
            digest = None
        return ManagedApprovalResult(False, "invalid_approvals", "approvals must be an iterable of statements", intent_hash=digest)

    base = evaluate_approvals(
        intent,
        statements,
        policy,
        now=current,
        max_clock_skew_seconds=max_clock_skew_seconds,
        verify_intent=verify_intent,
        decision=decision,
        require_policy_binding=require_policy_binding,
    )
    intent_id = intent.get("intent_id") if isinstance(intent, dict) and isinstance(intent.get("intent_id"), str) else None
    decision_id = getattr(decision, "decision_id", None) if decision is not None else None

    def fail(code: str, message: str, *, key_id: str | None = None, identity_id: str | None = None,
             details: Mapping[str, Any] | None = None) -> ManagedApprovalResult:
        if audit_failures:
            payload: dict[str, Any] = {"intent_id": intent_id, "decision_id": decision_id if isinstance(decision_id, str) else None}
            if details:
                payload.update({k: v for k, v in details.items() if v is None or isinstance(v, (str, bool, int))})
            try:
                service.record_verification_failure(
                    code,
                    operation_ref=f"approval_verification:{intent_id}" if intent_id else "approval_verification",
                    key_id=key_id,
                    identity_id=identity_id,
                    details=payload,
                    now=current,
                )
            except Exception:
                # Verification must fail closed even if audit persistence fails.
                pass
        return ManagedApprovalResult(
            False, code, message, intent_hash=base.intent_hash or (intent_hash(intent) if _safe_intent(intent) else None),
            base_result=base,
        )

    if not base.valid:
        return fail(base.code, base.message)

    if not statements:
        # Only valid with an ALLOW decision (no approvals required).
        return ManagedApprovalResult(
            True, "ok", base.message, intent_hash=base.intent_hash, approvals_count=0, base_result=base
        )

    failure: tuple[str, str, str | None, str | None] | None = None
    identity_ids: list[str] = []
    key_ids: list[str] = []
    signers: list[dict[str, Any]] = []
    seen_identities: set[str] = set()
    with service.store.atomic() as conn:
        for statement in statements:
            public_key = statement.get("approver_public_key")
            role = statement.get("role")
            decided_at = statement.get("decided_at")
            key = service.store.find_key_by_public_key_conn(conn, public_key) if isinstance(public_key, str) else None
            if key is None:
                failure = ("unknown_approver_key", "approval is signed by a key that is not registered in the identity registry", None, None)
                break
            key_id = key["key_id"]
            identity_id = key["identity_id"]
            status = effective_key_status(key, current)
            if status != STATUS_ACTIVE:
                code, message = _STATUS_DENIAL.get(status, ("key_not_active", f"approver key status {status} is not ACTIVE"))
                failure = (code, message, key_id, identity_id)
                break
            if key["material_deleted"]:
                failure = ("key_material_deleted", "approver key material has been deleted", key_id, identity_id)
                break
            if key["purpose"] != DEFAULT_KEY_PURPOSE:
                failure = ("key_purpose_mismatch", f"approver key purpose {key['purpose']!r} is not valid for approvals", key_id, identity_id)
                break
            identity = service.store.get_identity_conn(conn, identity_id)
            if identity is None:
                failure = ("identity_not_found", "approver key is bound to an unknown identity", key_id, identity_id)
                break
            if identity["status"] == "SUSPENDED":
                failure = ("identity_suspended", "approver identity is SUSPENDED", key_id, identity_id)
                break
            if identity["status"] == "REVOKED":
                failure = ("identity_revoked", "approver identity is REVOKED", key_id, identity_id)
                break
            if identity["status"] != IDENTITY_STATUS_ACTIVE:
                failure = ("identity_not_active", "approver identity is not ACTIVE", key_id, identity_id)
                break
            if not isinstance(decided_at, int) or decided_at < 0:
                failure = ("invalid_approval_timestamp", "approval decided_at is invalid", key_id, identity_id)
                break
            activated_at = key.get("activated_at")
            if activated_at is None or activated_at > decided_at:
                failure = ("key_not_active_at_signing", "approver key was not active when the approval was decided", key_id, identity_id)
                break
            assignments_now = role_assignments_at(conn, identity_id, role, current) if isinstance(role, str) else []
            if not assignments_now:
                failure = ("role_not_authorized", f"approver identity {identity_id!r} is not currently authorized for role {role!r}", key_id, identity_id)
                break
            if not any(assignment["assigned_at"] <= decided_at for assignment in assignments_now):
                failure = ("role_not_authorized_at_signing", "approver identity was not authorized for this role when the approval was decided", key_id, identity_id)
                break
            if identity_id in seen_identities:
                failure = ("duplicate_approver_identity", "the same organizational identity cannot satisfy multiple approvals", key_id, identity_id)
                break
            seen_identities.add(identity_id)
            identity_ids.append(identity_id)
            key_ids.append(key_id)
            signers.append({
                "identity_id": identity_id,
                "key_id": key_id,
                "role": role,
                "public_key": public_key,
                "decided_at": decided_at,
            })
        if failure is not None and audit_failures:
            code, message, key_id, identity_id = failure
            try:
                service.store.append_audit_conn(
                    conn, EV_VERIFICATION_FAILED, timestamp=current, key_id=key_id, identity_id=identity_id,
                    actor_identity_id=None, reason_code=code,
                    operation_ref=f"approval_verification:{intent_id}" if intent_id else "approval_verification",
                    details={"intent_id": intent_id, "decision_id": decision_id if isinstance(decision_id, str) else None},
                )
            except Exception:
                pass
    if failure is not None:
        code, message, key_id, identity_id = failure
        return ManagedApprovalResult(False, code, message, intent_hash=base.intent_hash, base_result=base)
    return ManagedApprovalResult(
        True,
        "ok",
        f"{len(statements)} managed approval(s) cryptographically and organizationally verified",
        intent_hash=base.intent_hash,
        approvals_count=base.approvals_count,
        approvers=base.approvers,
        roles=base.roles,
        identity_ids=tuple(identity_ids),
        key_ids=tuple(key_ids),
        signers=tuple(signers),
        base_result=base,
    )


def _safe_intent(intent: Any) -> bool:
    try:
        intent_hash(intent)
        return True
    except Exception:
        return False


def verify_historical_approval(
    service_or_store: KeyManagementService | KeyStore,
    statement: Mapping[str, Any],
    intent: dict[str, Any],
    *,
    decision: Any = None,
    now: int | None = None,
) -> HistoricalVerificationResult:
    """Verify a signature as it was valid when signed, regardless of current key state.

    This proves: the Ed25519 signature matches the statement, the statement is
    bound to this intent (and decision for v2), the signing key was registered
    and active at ``decided_at``, and the identity held the claimed role at that
    time. It does **not** mean the key is currently authorized for a new
    payment — use :func:`evaluate_managed_approvals` for that.
    """
    store = _store_of(service_or_store)
    if not isinstance(statement, Mapping):
        return HistoricalVerificationResult(False, "invalid_type", "approval must be an object")
    statement_dict = dict(statement)
    decided_at = statement_dict.get("decided_at")
    if type(decided_at) is not int or decided_at < 0:
        return HistoricalVerificationResult(False, "invalid_approval_timestamp", "approval decided_at is invalid")
    try:
        public_key = verify_approval_statement(statement_dict, intent, now=decided_at, decision=decision)
        digest = intent_hash(intent)
    except ApprovalError as exc:
        return HistoricalVerificationResult(False, exc.code, exc.message, decided_at=decided_at)
    except Exception as exc:
        return HistoricalVerificationResult(False, "invalid_intent", f"cannot verify approval: {type(exc).__name__}", decided_at=decided_at)
    current = int(time.time()) if now is None else now
    with store.atomic() as conn:
        key = store.find_key_by_public_key_conn(conn, public_key)
        if key is None:
            return HistoricalVerificationResult(False, "unknown_approver_key", "approval key is not registered", decided_at=decided_at, intent_hash=digest)
        key_id = key["key_id"]
        identity_id = key["identity_id"]
        current_status = effective_key_status(key, current)
        if key["activated_at"] is None or key["activated_at"] > decided_at:
            return HistoricalVerificationResult(False, "key_not_active_at_signing", "key was not active when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
        if key["created_at"] > decided_at:
            return HistoricalVerificationResult(False, "key_not_yet_created", "key did not exist when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
        if key["revoked_at"] is not None and key["revoked_at"] <= decided_at:
            return HistoricalVerificationResult(False, "key_revoked_at_signing", "key was already revoked when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
        if key["retired_at"] is not None and key["retired_at"] <= decided_at:
            return HistoricalVerificationResult(False, "key_retired_at_signing", "key was already retired when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
        if key["expires_at"] is not None and decided_at >= key["expires_at"]:
            return HistoricalVerificationResult(False, "key_expired_at_signing", "key had expired when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
        identity = store.get_identity_conn(conn, identity_id)
        if identity is None:
            return HistoricalVerificationResult(False, "identity_not_found", "approval identity is not registered", key_id, identity_id, current_status, decided_at, digest)
        if identity["created_at"] > decided_at:
            return HistoricalVerificationResult(False, "identity_not_yet_created", "identity did not exist when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
        role = statement_dict.get("role")
        if not isinstance(role, str) or not role_assignments_at(conn, identity_id, role, decided_at):
            return HistoricalVerificationResult(False, "role_not_authorized_at_signing", "identity did not hold the claimed role when the approval was decided", key_id, identity_id, current_status, decided_at, digest)
    return HistoricalVerificationResult(
        True, "ok", "signature and role binding were valid at signing time; current authorization requires evaluate_managed_approvals",
        key_id=key_id, identity_id=identity_id, current_key_status=current_status, decided_at=decided_at, intent_hash=digest,
    )


def verify_historical_approvals(
    service_or_store: KeyManagementService | KeyStore,
    intent: dict[str, Any],
    approvals: Iterable[Mapping[str, Any]],
    *,
    decision: Any = None,
    now: int | None = None,
) -> list[HistoricalVerificationResult]:
    return [verify_historical_approval(service_or_store, statement, intent, decision=decision, now=now) for statement in approvals]
