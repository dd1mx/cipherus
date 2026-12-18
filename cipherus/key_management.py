"""Key Management Service facade for CIPHERUS (Milestone 006).

The service orchestrates a :class:`KeyProvider` (key material operations) and a
:class:`KeyStore` (metadata, identities, roles, lifecycle, audit). Application
code signs through key IDs / provider handles; private key bytes are never
returned by this API.

Authorization boundaries
------------------------
* **Administrative actions** (identity/key/role/lifecycle) run in a
  ``BEGIN IMMEDIATE`` transaction and require an active administrator identity
  with an active key (except the one-time local bootstrap when the registry is
  empty).
* **Signing** performs the registry/identity/role/expiry check, the provider
  signature and the audit append inside one ``BEGIN IMMEDIATE`` transaction.
  Revocation/suspension/rotation use the same lock, so a signing request is
  linearized before or after a lifecycle change. Approvals are re-verified
  against the registry at payment authorization time, so a key revoked after
  signing cannot authorize a new payment even though its historical signature
  remains cryptographically valid.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .identity import (
    effective_key_status,
    require_administrator_conn,
    role_assignments_at,
    validate_display_name,
    validate_identity_id,
    validate_purpose,
    validate_role,
)
from .key_provider import (
    ALGORITHM_ED25519,
    DEFAULT_KEY_PURPOSE,
    IDENTITY_STATUS_ACTIVE,
    KEY_ID_RE,
    MAX_SIGN_MESSAGE_BYTES,
    PROVIDER_STATUS_AVAILABLE,
    PROVIDER_STATUS_CORRUPTED,
    PROVIDER_STATUS_MISSING,
    ROLE_ADMINISTRATOR,
    STATUS_ACTIVE,
    STATUS_EXPIRED,
    STATUS_PENDING,
    STATUS_RETIRED,
    STATUS_REVOKED,
    STATUS_SUSPENDED,
    KeyHandle,
    KeyManagementError,
    KeyProvider,
    KeyProviderError,
    KeyStoreError,
    ProviderCapabilities,
    Signature,
)
from .key_store import KeyStore, _safe_details

# Audit event types.
EV_PROVIDER_REGISTERED = "PROVIDER_REGISTERED"
EV_IDENTITY_CREATED = "IDENTITY_CREATED"
EV_IDENTITY_STATUS_CHANGED = "IDENTITY_STATUS_CHANGED"
EV_ROLE_ASSIGNED = "ROLE_ASSIGNED"
EV_ROLE_REVOKED = "ROLE_REVOKED"
EV_KEY_GENERATED = "KEY_GENERATED"
EV_KEY_REGISTERED = "KEY_REGISTERED"
EV_KEY_ACTIVATED = "KEY_ACTIVATED"
EV_KEY_SUSPENDED = "KEY_SUSPENDED"
EV_KEY_RESUMED = "KEY_RESUMED"
EV_KEY_REVOKED = "KEY_REVOKED"
EV_KEY_RETIRED = "KEY_RETIRED"
EV_KEY_EXPIRED = "KEY_EXPIRED"
EV_KEY_DELETED = "KEY_DELETED"
EV_ROTATION_REQUESTED = "KEY_ROTATION_REQUESTED"
EV_ROTATION_AUTHORIZED = "KEY_ROTATION_AUTHORIZED"
EV_ROTATION_ACTIVATED = "KEY_ROTATION_ACTIVATED"
EV_ROTATION_RETIRED = "KEY_ROTATION_RETIRED"
EV_ROTATION_ROLLED_BACK = "KEY_ROTATION_ROLLED_BACK"
EV_SIGN_SUCCEEDED = "SIGN_SUCCEEDED"
EV_SIGN_DENIED = "SIGN_DENIED"
EV_SIGN_FAILED = "SIGN_FAILED"
EV_VERIFICATION_FAILED = "VERIFICATION_FAILED"

BOOTSTRAP_ACTOR = "bootstrap:local-operator"


@dataclass(frozen=True)
class SignatureResult:
    key_id: str
    identity_id: str
    provider_id: str
    security_level: str
    public_key: str
    signature: Signature
    signed_at: int
    audit_event_id: str
    audit_event_hash: str
    role: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "identity_id": self.identity_id,
            "provider_id": self.provider_id,
            "security_level": self.security_level,
            "public_key": self.public_key,
            "algorithm": self.signature.algorithm,
            "signature_b64": self.signature.signature_b64,
            "signed_at": self.signed_at,
            "audit_event_id": self.audit_event_id,
            "audit_event_hash": self.audit_event_hash,
            "role": self.role,
        }


class KeyManagementService:
    """Public KMS facade. Private key material never crosses this API."""

    def __init__(
        self,
        store: KeyStore | str | Path,
        provider: KeyProvider,
        *,
        clock: Callable[[], float] = time.time,
        trust_gate: Any = None,
    ):
        if not isinstance(provider, KeyProvider):
            raise TypeError("provider must implement KeyProvider")
        from .security_runtime import require_constructor_gate

        require_constructor_gate(trust_gate, "KeyManagementService")
        self.store = store if isinstance(store, KeyStore) else KeyStore(store)
        self.provider = provider
        self.trust_gate = trust_gate
        self._clock = clock
        capabilities = provider.get_capabilities()
        if not isinstance(capabilities, ProviderCapabilities):
            raise KeyManagementError("invalid_provider", "provider get_capabilities() must return ProviderCapabilities")
        if capabilities.hardware_backed and capabilities.security_level not in ("hsm",):
            raise KeyManagementError("invalid_provider", "inconsistent provider capability metadata")
        self.capabilities = capabilities
        current = self._now(None)
        existing = self.store.get_provider(provider.provider_id)
        self.store.ensure_provider(
            provider.provider_id, capabilities.provider_type, capabilities.security_level, capabilities.to_dict(), now=current
        )
        if existing is None:
            self.store.append_audit(
                EV_PROVIDER_REGISTERED,
                timestamp=current,
                actor_identity_id=None,
                operation_ref=f"provider:{provider.provider_id}",
                details={
                    "provider_type": capabilities.provider_type,
                    "security_level": capabilities.security_level,
                    "hardware_backed": capabilities.hardware_backed,
                    "encrypted_at_rest": capabilities.encrypted_at_rest,
                },
            )

    # -- helpers -----------------------------------------------------------

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise KeyManagementError("invalid_timestamp", "now must be a non-negative integer Unix timestamp")
        return current

    def _require_trust(self, operation: str) -> None:
        from .security_runtime import runtime_operation_guard

        try:
            runtime_operation_guard(self.trust_gate, operation)
        except Exception as exc:
            code = getattr(exc, "code", "trust_verification_required")
            message = getattr(exc, "message", str(exc))
            raise KeyManagementError(code, message) from exc

    def _require_admin_conn(self, conn: Any, actor: Any, now: int) -> dict[str, Any]:
        self._require_trust("key.admin")
        return require_administrator_conn(conn, actor, now)

    def _audit_conn(
        self,
        conn: Any,
        event_type: str,
        *,
        now: int,
        key_id: str | None = None,
        identity_id: str | None = None,
        actor: str | None = None,
        reason_code: str | None = None,
        operation_ref: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.store.append_audit_conn(
            conn, event_type, timestamp=now, key_id=key_id, identity_id=identity_id,
            actor_identity_id=actor, reason_code=reason_code, operation_ref=operation_ref, details=details,
        )

    def _provider_handle(self, key: Mapping[str, Any]) -> KeyHandle:
        if key["provider_id"] != self.provider.provider_id:
            raise KeyManagementError("provider_mismatch", f"key {key['key_id']} belongs to a different provider")
        return KeyHandle(
            key_id=key["key_id"],
            provider_id=key["provider_id"],
            provider_type=key["provider_type"],
            security_level=key["security_level"],
            algorithm=key["algorithm"],
        )

    def _new_key_id(self) -> str:
        return f"key_{uuid.uuid4().hex}"

    def _cleanup_provider_key(self, key_id: str) -> None:
        try:
            handle = KeyHandle(
                key_id=key_id, provider_id=self.provider.provider_id,
                provider_type=self.capabilities.provider_type, security_level=self.capabilities.security_level,
            )
            self.provider.delete_key(handle, confirm=True)
        except Exception:
            # Best-effort cleanup of an unregistered pending key; never mask the original error.
            pass

    # -- bootstrap / identities -------------------------------------------

    def bootstrap_administrator(
        self,
        identity_id: str,
        display_name: str,
        *,
        key_id: str | None = None,
        purpose: str = DEFAULT_KEY_PURPOSE,
        expires_at: int | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """One-time local bootstrap: create the first identity, administrator role and active key.

        Allowed only while the identity registry is empty. The bootstrap is
        attributed to ``bootstrap:local-operator`` and recorded in the audit log.
        """
        validate_identity_id(identity_id)
        name = validate_display_name(display_name)
        purpose = validate_purpose(purpose)
        current = self._now(now)
        if expires_at is not None and (type(expires_at) is not int or expires_at <= current):
            raise KeyManagementError("invalid_expiry", "expires_at must be a future Unix timestamp or None")
        identifier = self._new_key_id() if key_id is None else key_id
        if not KEY_ID_RE.fullmatch(identifier):
            raise KeyManagementError("invalid_key_id", "key_id is malformed")
        self.capabilities.require("supports_generate")
        generated = False
        with self.store.atomic() as conn:
            count = int(conn.execute("SELECT COUNT(*) AS n FROM identities").fetchone()["n"])
            if count != 0:
                raise KeyManagementError("bootstrap_already_initialized", "administrator bootstrap is only allowed when the identity registry is empty")
            handle = self.provider.generate_key(identifier, context={"identity_id": identity_id, "purpose": purpose})
            generated = True
            try:
                public = self.provider.get_public_key(handle)
                if public.key_id != identifier or public.provider_id != self.provider.provider_id:
                    raise KeyProviderError("invalid_public_key", "provider returned a mismatched public key")
                identity = self.store.insert_identity_conn(
                    conn, identity_id=identity_id, display_name=name, status=IDENTITY_STATUS_ACTIVE,
                    notes="initial local administrator bootstrap", created_by=BOOTSTRAP_ACTOR, created_at=current,
                )
                self._audit_conn(
                    conn, EV_IDENTITY_CREATED, now=current, identity_id=identity_id, actor=BOOTSTRAP_ACTOR,
                    operation_ref=f"identity:{identity_id}", details={"display_name": name, "bootstrap": True},
                )
                key = self.store.insert_key_conn(
                    conn, key_id=identifier, identity_id=identity_id, provider_id=self.provider.provider_id,
                    provider_type=self.capabilities.provider_type, security_level=self.capabilities.security_level,
                    algorithm=ALGORITHM_ED25519, public_key=public.public_key_b64, purpose=purpose,
                    status=STATUS_ACTIVE, created_at=current, activated_at=current, expires_at=expires_at,
                )
                self.store.append_status_history_conn(
                    conn, key_id=identifier, old_status=None, new_status=STATUS_ACTIVE,
                    reason_code="bootstrap_administrator", actor_identity_id=BOOTSTRAP_ACTOR,
                    operation_ref=f"identity:{identity_id}", timestamp=current,
                )
                self._audit_conn(
                    conn, EV_KEY_GENERATED, now=current, key_id=identifier, identity_id=identity_id, actor=BOOTSTRAP_ACTOR,
                    operation_ref=f"identity:{identity_id}",
                    details={"provider_id": self.provider.provider_id, "provider_type": self.capabilities.provider_type,
                             "security_level": self.capabilities.security_level, "purpose": purpose},
                )
                self._audit_conn(
                    conn, EV_KEY_REGISTERED, now=current, key_id=identifier, identity_id=identity_id, actor=BOOTSTRAP_ACTOR,
                    operation_ref=f"identity:{identity_id}", details={"public_key": public.public_key_b64, "purpose": purpose},
                )
                self._audit_conn(
                    conn, EV_KEY_ACTIVATED, now=current, key_id=identifier, identity_id=identity_id, actor=BOOTSTRAP_ACTOR,
                    reason_code="bootstrap_administrator", operation_ref=f"identity:{identity_id}",
                )
                assignment = self.store.insert_role_assignment_conn(
                    conn, identity_id=identity_id, role=ROLE_ADMINISTRATOR, granted_by=BOOTSTRAP_ACTOR,
                    reason="initial administrator bootstrap", assigned_at=current,
                )
                self._audit_conn(
                    conn, EV_ROLE_ASSIGNED, now=current, identity_id=identity_id, actor=BOOTSTRAP_ACTOR,
                    operation_ref=assignment["assignment_id"], details={"role": ROLE_ADMINISTRATOR, "bootstrap": True},
                )
            except BaseException:
                # The transaction will roll back; remove the not-yet-registered key material.
                if generated and conn.in_transaction:
                    # cannot call provider cleanup after rollback while holding transaction? It is independent of DB.
                    try:
                        self.provider.delete_key(handle, confirm=True)
                    except Exception:
                        pass
                    generated = False
                raise
        return {"identity": identity, "key": key, "role_assignment": assignment, "security_level": self.capabilities.security_level}

    def create_identity(
        self, actor: str, identity_id: str, display_name: str, *, notes: str | None = None, now: int | None = None,
    ) -> dict[str, Any]:
        validate_identity_id(identity_id)
        name = validate_display_name(display_name)
        if notes is not None and (not isinstance(notes, str) or len(notes) > 500):
            raise KeyManagementError("invalid_notes", "notes must be a string up to 500 characters or None")
        current = self._now(now)
        with self.store.atomic() as conn:
            self._require_admin_conn(conn, actor, current)
            identity = self.store.insert_identity_conn(
                conn, identity_id=identity_id, display_name=name, status=IDENTITY_STATUS_ACTIVE,
                notes=notes, created_by=actor, created_at=current,
            )
            self._audit_conn(
                conn, EV_IDENTITY_CREATED, now=current, identity_id=identity_id, actor=actor,
                operation_ref=f"identity:{identity_id}", details={"display_name": name},
            )
            return identity

    def set_identity_status(
        self, actor: str, identity_id: str, status: str, *, reason: str, now: int | None = None,
    ) -> dict[str, Any]:
        if status not in ("ACTIVE", "SUSPENDED", "REVOKED"):
            raise KeyManagementError("invalid_identity_status", "identity status must be ACTIVE, SUSPENDED or REVOKED")
        if not isinstance(reason, str) or not reason.strip():
            raise KeyManagementError("reason_required", "a non-empty reason is required for identity status changes")
        current = self._now(now)
        with self.store.atomic() as conn:
            self._require_admin_conn(conn, actor, current)
            identity = self.store.get_identity_conn(conn, identity_id)
            if identity is None:
                raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
            if identity["identity_id"] == actor and status != IDENTITY_STATUS_ACTIVE:
                raise KeyManagementError("self_lockout_refused", "an administrator cannot suspend or revoke its own identity")
            self.store.update_identity_status_conn(conn, identity_id, status=status, updated_at=current, notes=identity["notes"])
            self._audit_conn(
                conn, EV_IDENTITY_STATUS_CHANGED, now=current, identity_id=identity_id, actor=actor,
                reason_code=reason.strip(), operation_ref=f"identity:{identity_id}",
                details={"old_status": identity["status"], "new_status": status},
            )
            return self.store.get_identity_conn(conn, identity_id)

    def assign_role(
        self, actor: str, identity_id: str, role: str, *, reason: str | None = None, now: int | None = None,
    ) -> dict[str, Any]:
        role = validate_role(role)
        if reason is not None and not isinstance(reason, str):
            raise KeyManagementError("invalid_reason", "reason must be a string or None")
        current = self._now(now)
        with self.store.atomic() as conn:
            self._require_admin_conn(conn, actor, current)
            identity = self.store.get_identity_conn(conn, identity_id)
            if identity is None:
                raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
            if identity["status"] != IDENTITY_STATUS_ACTIVE:
                raise KeyManagementError("identity_not_active", f"identity {identity_id} is not active")
            assignment = self.store.insert_role_assignment_conn(
                conn, identity_id=identity_id, role=role, granted_by=actor, reason=reason, assigned_at=current,
            )
            self._audit_conn(
                conn, EV_ROLE_ASSIGNED, now=current, identity_id=identity_id, actor=actor,
                operation_ref=assignment["assignment_id"], details={"role": role, "reason": reason},
            )
            return assignment

    def revoke_role(
        self, actor: str, identity_id: str, role: str, *, reason: str, now: int | None = None,
    ) -> dict[str, Any]:
        role = validate_role(role)
        if not isinstance(reason, str) or not reason.strip():
            raise KeyManagementError("reason_required", "a non-empty reason is required to revoke a role")
        current = self._now(now)
        with self.store.atomic() as conn:
            self._require_admin_conn(conn, actor, current)
            assignment = self.store.get_active_role_conn(conn, identity_id, role)
            if assignment is None:
                raise KeyStoreError("role_assignment_not_found", f"identity {identity_id} holds no active role {role}")
            self.store.revoke_role_assignment_conn(
                conn, assignment["assignment_id"], revoked_by=actor, revoke_reason=reason.strip(), revoked_at=current,
            )
            self._audit_conn(
                conn, EV_ROLE_REVOKED, now=current, identity_id=identity_id, actor=actor,
                reason_code=reason.strip(), operation_ref=assignment["assignment_id"], details={"role": role},
            )
            return {"assignment_id": assignment["assignment_id"], "identity_id": identity_id, "role": role, "revoked_at": current}

    def list_roles(self, identity_id: str, *, active_only: bool = True) -> list[dict[str, Any]]:
        rows = self.store.list_role_assignments(identity_id)
        if active_only:
            return [row for row in rows if row["revoked_at"] is None]
        return rows

    # -- keys --------------------------------------------------------------

    def generate_key(
        self,
        actor: str,
        identity_id: str,
        *,
        key_id: str | None = None,
        purpose: str = DEFAULT_KEY_PURPOSE,
        expires_at: int | None = None,
        now: int | None = None,
        activate: bool = True,
    ) -> dict[str, Any]:
        purpose = validate_purpose(purpose)
        current = self._now(now)
        if expires_at is not None and (type(expires_at) is not int or expires_at <= current):
            raise KeyManagementError("invalid_expiry", "expires_at must be a future Unix timestamp or None")
        if not isinstance(activate, bool):
            raise KeyManagementError("invalid_arguments", "activate must be boolean")
        identifier = self._new_key_id() if key_id is None else key_id
        if not KEY_ID_RE.fullmatch(identifier):
            raise KeyManagementError("invalid_key_id", "key_id is malformed")
        self.capabilities.require("supports_generate")
        with self.store.atomic() as conn:
            self._require_admin_conn(conn, actor, current)
            identity = self.store.get_identity_conn(conn, identity_id)
            if identity is None:
                raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
            if identity["status"] != IDENTITY_STATUS_ACTIVE:
                raise KeyManagementError("identity_not_active", f"identity {identity_id} is not active")
            if self.store.get_key_conn(conn, identifier) is not None:
                raise KeyStoreError("duplicate_key_id", f"key_id already registered: {identifier}")
            if activate:
                active = conn.execute(
                    "SELECT key_id FROM keys WHERE identity_id = ? AND purpose = ? AND status = 'ACTIVE'",
                    (identity_id, purpose),
                ).fetchone()
                if active is not None:
                    raise KeyStoreError(
                        "active_key_exists",
                        f"identity {identity_id} already has an active key for purpose {purpose}; use rotation",
                    )
            handle = self.provider.generate_key(identifier, context={"identity_id": identity_id, "purpose": purpose})
            try:
                public = self.provider.get_public_key(handle)
                if public.key_id != identifier or public.provider_id != self.provider.provider_id:
                    raise KeyProviderError("invalid_public_key", "provider returned a mismatched public key")
                key = self.store.insert_key_conn(
                    conn, key_id=identifier, identity_id=identity_id, provider_id=self.provider.provider_id,
                    provider_type=self.capabilities.provider_type, security_level=self.capabilities.security_level,
                    algorithm=ALGORITHM_ED25519, public_key=public.public_key_b64, purpose=purpose,
                    status=STATUS_PENDING, created_at=current, expires_at=expires_at,
                )
                self.store.append_status_history_conn(
                    conn, key_id=identifier, old_status=None, new_status=STATUS_PENDING,
                    reason_code="key_generated", actor_identity_id=actor, operation_ref=f"key:{identifier}", timestamp=current,
                )
                self._audit_conn(
                    conn, EV_KEY_GENERATED, now=current, key_id=identifier, identity_id=identity_id, actor=actor,
                    operation_ref=f"key:{identifier}",
                    details={"provider_id": self.provider.provider_id, "provider_type": self.capabilities.provider_type,
                             "security_level": self.capabilities.security_level, "purpose": purpose},
                )
                self._audit_conn(
                    conn, EV_KEY_REGISTERED, now=current, key_id=identifier, identity_id=identity_id, actor=actor,
                    operation_ref=f"key:{identifier}", details={"public_key": public.public_key_b64, "purpose": purpose, "expires_at": expires_at},
                )
                if activate:
                    key = self.store.update_key_conn(conn, identifier, status=STATUS_ACTIVE, activated_at=current, updated_at=current)
                    self.store.append_status_history_conn(
                        conn, key_id=identifier, old_status=STATUS_PENDING, new_status=STATUS_ACTIVE,
                        reason_code="key_activated", actor_identity_id=actor, operation_ref=f"key:{identifier}", timestamp=current,
                    )
                    self._audit_conn(
                        conn, EV_KEY_ACTIVATED, now=current, key_id=identifier, identity_id=identity_id, actor=actor,
                        operation_ref=f"key:{identifier}",
                    )
            except BaseException:
                if conn.in_transaction:
                    try:
                        self.provider.delete_key(handle, confirm=True)
                    except Exception:
                        pass
                raise
            return key

    def activate_key(self, actor: str, key_id: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        with self.store.atomic() as conn:
            self._require_admin_conn(conn, actor, current)
            key = self.store.get_key_conn(conn, key_id)
            if key is None:
                raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
            if key["status"] != STATUS_PENDING:
                raise KeyManagementError("invalid_key_state", f"only PENDING keys can be activated (status {key['status']})")
            if key["material_deleted"]:
                raise KeyManagementError("key_material_deleted", "key material was deleted and cannot be activated")
            if effective_key_status(key, current) == STATUS_EXPIRED:
                raise KeyManagementError("key_expired", "key has already expired")
            identity = self.store.get_identity_conn(conn, key["identity_id"])
            if identity is None or identity["status"] != IDENTITY_STATUS_ACTIVE:
                raise KeyManagementError("identity_not_active", "key identity is not active")
            handle = self._provider_handle(key)
            provider_status = self.provider.get_key_status(handle)
            if provider_status.status != PROVIDER_STATUS_AVAILABLE:
                raise KeyProviderError("key_material_unavailable", f"provider reports key material {provider_status.status}")
            updated = self.store.update_key_conn(conn, key_id, status=STATUS_ACTIVE, activated_at=current, updated_at=current)
            self.store.append_status_history_conn(
                conn, key_id=key_id, old_status=STATUS_PENDING, new_status=STATUS_ACTIVE,
                reason_code="key_activated", actor_identity_id=actor, operation_ref=f"key:{key_id}", timestamp=current,
            )
            self._audit_conn(
                conn, EV_KEY_ACTIVATED, now=current, key_id=key_id, identity_id=key["identity_id"], actor=actor,
                operation_ref=f"key:{key_id}",
            )
            return updated

    def expire_due_keys(self, *, now: int | None = None, actor: str = "system:scheduler") -> list[dict[str, Any]]:
        """Persist EXPIRED state for ACTIVE keys whose expires_at has passed."""
        current = self._now(now)
        expired: list[dict[str, Any]] = []
        with self.store.atomic() as conn:
            rows = conn.execute(
                "SELECT * FROM keys WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= ? ORDER BY key_id ASC",
                (current,),
            ).fetchall()
            for row in rows:
                key = self.store._key_row(row)
                updated = self.store.update_key_conn(
                    conn, key["key_id"], status=STATUS_EXPIRED, status_reason="key_expired", updated_at=current
                )
                self.store.append_status_history_conn(
                    conn, key_id=key["key_id"], old_status=STATUS_ACTIVE, new_status=STATUS_EXPIRED,
                    reason_code="key_expired", actor_identity_id=actor, operation_ref=f"key:{key['key_id']}", timestamp=current,
                )
                self._audit_conn(
                    conn, EV_KEY_EXPIRED, now=current, key_id=key["key_id"], identity_id=key["identity_id"], actor=actor,
                    reason_code="key_expired", operation_ref=f"key:{key['key_id']}",
                )
                expired.append(updated)
        return expired

    # -- signing -----------------------------------------------------------

    def sign_with_key(
        self,
        key_id: str,
        message: bytes,
        *,
        now: int | None = None,
        required_role: str | None = None,
        purpose: str = DEFAULT_KEY_PURPOSE,
        expected_identity_id: str | None = None,
        operation_ref: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> SignatureResult:
        """Authorize and sign with a managed key inside one serialized transaction.

        The registry status (ACTIVE, not expired/revoked/suspended/retired),
        identity status, optional role authorization, provider material
        availability, the signature operation and the audit event all occur
        within the same ``BEGIN IMMEDIATE`` transaction, so concurrent
        revocation/rotation cannot create an authorization race.
        """
        self._require_trust("key.sign")
        current = self._now(now)
        if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
            raise KeyManagementError("invalid_key_handle", "key_id is malformed")
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise KeyManagementError("invalid_message", "message to sign must be bytes-like")
        message_bytes = bytes(message)
        if len(message_bytes) > MAX_SIGN_MESSAGE_BYTES:
            raise KeyManagementError("message_too_large", f"message exceeds {MAX_SIGN_MESSAGE_BYTES} bytes")
        purpose = validate_purpose(purpose)
        if required_role is not None:
            required_role = validate_role(required_role)
        if expected_identity_id is not None:
            validate_identity_id(expected_identity_id)
        safe_extra = _safe_details(details)
        if operation_ref is not None and (not isinstance(operation_ref, str) or not operation_ref):
            raise KeyManagementError("invalid_operation_ref", "operation_ref must be a non-empty string or None")
        base_details: dict[str, Any] = {
            "message_sha256": hashlib.sha256(message_bytes).hexdigest(),
            "message_length": len(message_bytes),
            "purpose": purpose,
            "role": required_role,
        }
        base_details.update(safe_extra)
        self.capabilities.require("supports_sign")

        denial: KeyManagementError | None = None
        failure: KeyManagementError | None = None
        result: SignatureResult | None = None
        with self.store.atomic() as conn:
            key = self.store.get_key_conn(conn, key_id)
            identity_id = key["identity_id"] if key is not None else None

            def deny(code: str, message: str) -> None:
                nonlocal denial
                denial = KeyManagementError(code, message)
                self._audit_conn(
                    conn, EV_SIGN_DENIED, now=current, key_id=key_id, identity_id=identity_id, actor=None,
                    reason_code=code, operation_ref=operation_ref, details=base_details,
                )

            if key is None:
                deny("key_not_found", f"key not found in registry: {key_id}")
            elif key["provider_id"] != self.provider.provider_id:
                deny("provider_mismatch", "key belongs to a different provider")
            elif key["material_deleted"]:
                deny("key_material_deleted", "key material has been deleted")
            else:
                status = effective_key_status(key, current)
                if status != STATUS_ACTIVE:
                    mapping = {
                        STATUS_PENDING: ("key_not_active", "key is PENDING and not authorized for signing"),
                        STATUS_SUSPENDED: ("key_suspended", "key is SUSPENDED and cannot sign"),
                        STATUS_REVOKED: ("key_revoked", "key is REVOKED and cannot sign"),
                        STATUS_EXPIRED: ("key_expired", "key has EXPIRED and cannot sign"),
                        STATUS_RETIRED: ("key_retired", "key is RETIRED after rotation and cannot sign"),
                    }
                    code, message = mapping.get(status, ("key_not_active", f"key status {status} is not authorized for signing"))
                    deny(code, message)
                elif expected_identity_id is not None and key["identity_id"] != expected_identity_id:
                    deny("key_identity_mismatch", "key does not belong to the expected identity")
                elif key["purpose"] != purpose:
                    deny("key_purpose_mismatch", f"key purpose {key['purpose']!r} does not allow signing for purpose {purpose!r}")
                else:
                    identity = self.store.get_identity_conn(conn, key["identity_id"])
                    if identity is None:
                        deny("identity_not_found", "key identity is not registered")
                    elif identity["status"] == "SUSPENDED":
                        deny("identity_suspended", "key identity is suspended")
                    elif identity["status"] == "REVOKED":
                        deny("identity_revoked", "key identity is revoked")
                    elif identity["status"] != IDENTITY_STATUS_ACTIVE:
                        deny("identity_not_active", "key identity is not active")
                    elif required_role is not None and not role_assignments_at(conn, key["identity_id"], required_role, current):
                        deny("role_not_authorized", f"identity is not authorized for role {required_role!r}")
                    if denial is None:
                        handle = self._provider_handle(key)
                        try:
                            provider_status = self.provider.get_key_status(handle)
                            if provider_status.status == PROVIDER_STATUS_MISSING:
                                raise KeyProviderError("key_material_missing", "provider reports key material MISSING")
                            if provider_status.status == PROVIDER_STATUS_CORRUPTED:
                                raise KeyProviderError("key_material_corrupted", "provider reports key material CORRUPTED")
                            if provider_status.status != PROVIDER_STATUS_AVAILABLE:
                                raise KeyProviderError("key_material_unavailable", "provider reports key material unavailable")
                            signature = self.provider.sign(handle, message_bytes)
                            if signature.key_id != key_id or signature.provider_id != self.provider.provider_id:
                                raise KeyProviderError("invalid_signature", "provider returned a signature for a different key/provider")
                            if signature.algorithm != ALGORITHM_ED25519 or len(signature.signature) != 64:
                                raise KeyProviderError("invalid_signature", "provider returned a malformed signature")
                        except KeyManagementError as exc:
                            failure = exc
                            self._audit_conn(
                                conn, EV_SIGN_FAILED, now=current, key_id=key_id, identity_id=identity_id, actor=None,
                                reason_code=exc.code, operation_ref=operation_ref, details=base_details,
                            )
                        except Exception as exc:  # provider bug/unexpected failure; fail closed, no secret detail
                            failure = KeyProviderError("provider_error", f"key provider failed: {type(exc).__name__}")
                            self._audit_conn(
                                conn, EV_SIGN_FAILED, now=current, key_id=key_id, identity_id=identity_id, actor=None,
                                reason_code="provider_error", operation_ref=operation_ref, details=base_details,
                            )
                        else:
                            event = self._audit_conn(
                                conn, EV_SIGN_SUCCEEDED, now=current, key_id=key_id, identity_id=identity_id, actor=None,
                                reason_code=None, operation_ref=operation_ref, details=base_details,
                            )
                            result = SignatureResult(
                                key_id=key_id,
                                identity_id=key["identity_id"],
                                provider_id=key["provider_id"],
                                security_level=key["security_level"],
                                public_key=key["public_key"],
                                signature=signature,
                                signed_at=current,
                                audit_event_id=event["event_id"],
                                audit_event_hash=event["event_hash"],
                                role=required_role,
                            )
        if denial is not None:
            raise denial
        if failure is not None:
            raise failure
        if result is None:  # pragma: no cover - defensive
            raise KeyManagementError("signing_failed", "signing did not produce a result")
        return result

    # -- read helpers ------------------------------------------------------

    def handle_for(self, key_id: str) -> KeyHandle:
        key = self.store.require_key(key_id)
        return self._provider_handle(key)

    def key_status(self, key_id: str, *, now: int | None = None) -> dict[str, Any]:
        """Combined view of registry lifecycle state and provider material availability."""
        current = self._now(now)
        key = self.store.require_key(key_id)
        effective = effective_key_status(key, current)
        provider_view: dict[str, Any]
        try:
            provider_view = self.provider.get_key_status(self._provider_handle(key)).to_dict()
        except KeyManagementError as exc:
            provider_view = {"status": "ERROR", "detail": exc.code, "error": exc.message}
        return {
            "key_id": key_id,
            "identity_id": key["identity_id"],
            "registry_status": effective,
            "stored_status": key["status"],
            "expired": effective == STATUS_EXPIRED,
            "material_deleted": key["material_deleted"],
            "provider_status": provider_view,
            "authorized_for_new_signatures": effective == STATUS_ACTIVE and not key["material_deleted"],
        }

    def describe_key(self, key_id: str, *, now: int | None = None) -> dict[str, Any]:
        key = self.store.require_key(key_id)
        status = self.key_status(key_id, now=now)
        identity = self.store.get_identity(key["identity_id"])
        roles = [row for row in self.store.list_role_assignments(key["identity_id"]) if row["revoked_at"] is None]
        return {
            **key,
            "effective_status": status["registry_status"],
            "provider_status": status["provider_status"],
            "authorized_for_new_signatures": status["authorized_for_new_signatures"],
            "identity": identity,
            "roles": [row["role"] for row in roles],
            "status_history": self.store.list_status_history(key_id),
            "rotations": [row for row in self.store.list_rotations(identity_id=key["identity_id"]) if key_id in (row["old_key_id"], row["new_key_id"])],
        }

    def list_keys_view(self, *, now: int | None = None) -> list[dict[str, Any]]:
        current = self._now(now)
        result = []
        for key in self.store.list_keys():
            view = dict(key)
            view["effective_status"] = effective_key_status(key, current)
            result.append(view)
        return result

    # -- audit -------------------------------------------------------------

    def record_verification_failure(
        self,
        reason_code: str,
        *,
        operation_ref: str | None = None,
        key_id: str | None = None,
        identity_id: str | None = None,
        details: Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(reason_code, str) or not reason_code:
            raise KeyManagementError("invalid_reason", "reason_code must be a non-empty string")
        current = self._now(now)
        with self.store.atomic() as conn:
            return self._audit_conn(
                conn, EV_VERIFICATION_FAILED, now=current, key_id=key_id, identity_id=identity_id, actor=None,
                reason_code=reason_code, operation_ref=operation_ref, details=details,
            )

    def verify_audit(self, *, expected_head: str | None = None, expected_count: int | None = None):
        return self.store.verify_audit_chain(expected_head=expected_head, expected_count=expected_count)

    def audit_checkpoint(self) -> dict[str, Any]:
        return self.store.audit_checkpoint()

    def get_audit_events(self, **kwargs: Any) -> list[dict[str, Any]]:
        return self.store.get_audit_events(**kwargs)
