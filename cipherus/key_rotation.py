"""Explicit key rotation state machine.

States: ``PENDING → AUTHORIZED → ACTIVE → RETIRED`` (plus terminal ``FAILED``
for pre-activation rollback/cancellation).

* ``request_rotation`` generates a new PENDING replacement key at the provider
  and records a PENDING rotation; the old key stays ACTIVE and keeps signing.
* ``authorize_rotation`` records administrator authorization (PENDING →
  AUTHORIZED).
* ``activate_rotation`` atomically retires the old key and activates the new
  key inside one ``BEGIN IMMEDIATE`` transaction. The partial unique index on
  ``(identity_id, purpose) WHERE status = 'ACTIVE'`` prevents two active keys.
  A failure at any point rolls the database transaction back, leaving the old
  key ACTIVE and the new key PENDING.
* ``complete_rotation`` archives the rotation (ACTIVE → RETIRED). Public keys
  and historical records are never deleted.
* ``rollback_rotation`` cancels a PENDING/AUTHORIZED rotation: the replacement
  key is marked REVOKED (and its never-used material removed), the old key is
  untouched and the rotation becomes FAILED.

Historical approvals signed by the old key before retirement remain
cryptographically verifiable; new approvals require the newly ACTIVE key.
"""

from __future__ import annotations

import uuid
from typing import Any

from .identity import effective_key_status
from .key_management import (
    EV_KEY_ACTIVATED,
    EV_KEY_DELETED,
    EV_KEY_GENERATED,
    EV_KEY_REGISTERED,
    EV_KEY_RETIRED,
    EV_KEY_REVOKED,
    EV_ROTATION_ACTIVATED,
    EV_ROTATION_AUTHORIZED,
    EV_ROTATION_REQUESTED,
    EV_ROTATION_RETIRED,
    EV_ROTATION_ROLLED_BACK,
    KeyManagementService,
)
from .key_provider import (
    ALGORITHM_ED25519,
    KEY_ID_RE,
    PROVIDER_STATUS_AVAILABLE,
    ROTATION_ACTIVE,
    ROTATION_AUTHORIZED,
    ROTATION_FAILED,
    ROTATION_PENDING,
    ROTATION_RETIRED,
    STATUS_ACTIVE,
    STATUS_EXPIRED,
    STATUS_PENDING,
    STATUS_RETIRED,
    STATUS_REVOKED,
    KeyManagementError,
    KeyProviderError,
    KeyStoreError,
)


def _optional_reason(reason: Any) -> str | None:
    if reason is None:
        return None
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 200:
        raise KeyManagementError("invalid_reason", "reason must be None or a non-empty string up to 200 characters")
    return reason.strip()


def _required_reason(reason: Any) -> str:
    value = _optional_reason(reason)
    if value is None:
        raise KeyManagementError("reason_required", "a non-empty reason is required")
    return value


def request_rotation(
    service: KeyManagementService,
    actor: str,
    key_id: str,
    *,
    reason: str | None = None,
    new_key_id: str | None = None,
    expires_at: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    reason = _optional_reason(reason)
    current = service._now(now)
    if expires_at is not None and (type(expires_at) is not int or expires_at <= current):
        raise KeyManagementError("invalid_expiry", "expires_at must be a future Unix timestamp or None")
    identifier = f"key_{uuid.uuid4().hex}" if new_key_id is None else new_key_id
    if not KEY_ID_RE.fullmatch(identifier):
        raise KeyManagementError("invalid_key_id", "new_key_id is malformed")
    if identifier == key_id:
        raise KeyManagementError("invalid_key_id", "replacement key_id must differ from the old key_id")
    service.capabilities.require("supports_generate")
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        old_key = service.store.get_key_conn(conn, key_id)
        if old_key is None:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        identity = service.store.get_identity_conn(conn, old_key["identity_id"])
        if identity is None or identity["status"] != "ACTIVE":
            raise KeyManagementError("identity_not_active", "key identity is not active")
        effective_old = effective_key_status(old_key, current)
        if old_key["status"] != STATUS_ACTIVE or effective_old not in (STATUS_ACTIVE, STATUS_EXPIRED):
            raise KeyManagementError(
                "key_not_rotatable",
                f"only ACTIVE/expired ACTIVE keys can be rotated (status {effective_old}); resume a suspended key first",
            )
        if service.store.get_key_conn(conn, identifier) is not None:
            raise KeyStoreError("duplicate_key_id", f"key_id already registered: {identifier}")
        # Fail early on an open rotation (the unique index is the final guard).
        open_row = conn.execute(
            "SELECT rotation_id FROM key_rotations WHERE identity_id = ? AND purpose = ? AND (status = 'PENDING' OR status = 'AUTHORIZED')",
            (old_key["identity_id"], old_key["purpose"]),
        ).fetchone()
        if open_row is not None:
            raise KeyStoreError("rotation_in_progress", f"an open rotation already exists: {open_row['rotation_id']}")
        handle = service.provider.generate_key(identifier, context={"identity_id": old_key["identity_id"], "purpose": old_key["purpose"]})
        rotation_id = f"rot_{uuid.uuid4().hex}"
        try:
            public = service.provider.get_public_key(handle)
            if public.key_id != identifier or public.provider_id != service.provider.provider_id:
                raise KeyProviderError("invalid_public_key", "provider returned a mismatched public key")
            new_key = service.store.insert_key_conn(
                conn, key_id=identifier, identity_id=old_key["identity_id"], provider_id=service.provider.provider_id,
                provider_type=service.capabilities.provider_type, security_level=service.capabilities.security_level,
                algorithm=ALGORITHM_ED25519, public_key=public.public_key_b64, purpose=old_key["purpose"],
                status=STATUS_PENDING, created_at=current, expires_at=expires_at,
            )
            service.store.append_status_history_conn(
                conn, key_id=identifier, old_status=None, new_status=STATUS_PENDING,
                reason_code="rotation_replacement_generated", actor_identity_id=actor,
                operation_ref=f"rotation:{rotation_id}", timestamp=current,
            )
            service._audit_conn(
                conn, EV_KEY_GENERATED, now=current, key_id=identifier, identity_id=old_key["identity_id"], actor=actor,
                operation_ref=f"rotation:{rotation_id}",
                details={"provider_id": service.provider.provider_id, "provider_type": service.capabilities.provider_type,
                         "security_level": service.capabilities.security_level, "purpose": old_key["purpose"], "rotation": True},
            )
            service._audit_conn(
                conn, EV_KEY_REGISTERED, now=current, key_id=identifier, identity_id=old_key["identity_id"], actor=actor,
                operation_ref=f"rotation:{rotation_id}", details={"public_key": public.public_key_b64, "purpose": old_key["purpose"], "expires_at": expires_at},
            )
            rotation = service.store.insert_rotation_conn(
                conn, rotation_id=rotation_id, identity_id=old_key["identity_id"], old_key_id=key_id,
                new_key_id=identifier, purpose=old_key["purpose"], requested_by=actor, requested_at=current, reason=reason,
            )
            service._audit_conn(
                conn, EV_ROTATION_REQUESTED, now=current, key_id=key_id, identity_id=old_key["identity_id"], actor=actor,
                reason_code=reason, operation_ref=f"rotation:{rotation_id}",
                details={"rotation_id": rotation_id, "old_key_id": key_id, "new_key_id": identifier, "reason": reason},
            )
        except BaseException:
            if conn.in_transaction:
                try:
                    service.provider.delete_key(handle, confirm=True)
                except Exception:
                    pass
            raise
        return {"rotation": rotation, "old_key": old_key, "new_key": new_key}


def authorize_rotation(
    service: KeyManagementService,
    actor: str,
    rotation_id: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    current = service._now(now)
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        rotation = service.store.get_rotation_conn(conn, rotation_id)
        if rotation is None:
            raise KeyStoreError("rotation_not_found", f"rotation not found: {rotation_id}")
        if rotation["status"] != ROTATION_PENDING:
            raise KeyManagementError("invalid_rotation_state", f"only PENDING rotations can be authorized (status {rotation['status']})")
        updated = service.store.update_rotation_conn(
            conn, rotation_id, status=ROTATION_AUTHORIZED, authorized_by=actor, authorized_at=current
        )
        service._audit_conn(
            conn, EV_ROTATION_AUTHORIZED, now=current, key_id=rotation["old_key_id"], identity_id=rotation["identity_id"],
            actor=actor, operation_ref=f"rotation:{rotation_id}",
            details={"rotation_id": rotation_id, "new_key_id": rotation["new_key_id"]},
        )
        return updated


def activate_rotation(
    service: KeyManagementService,
    actor: str,
    rotation_id: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Atomically retire the old key and activate the replacement key."""
    current = service._now(now)
    failure: KeyManagementError | None = None
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        rotation = service.store.get_rotation_conn(conn, rotation_id)
        if rotation is None:
            raise KeyStoreError("rotation_not_found", f"rotation not found: {rotation_id}")
        if rotation["status"] != ROTATION_AUTHORIZED:
            raise KeyManagementError(
                "invalid_rotation_state",
                f"rotation must be AUTHORIZED before activation (status {rotation['status']})",
            )
        identity = service.store.get_identity_conn(conn, rotation["identity_id"])
        if identity is None or identity["status"] != "ACTIVE":
            raise KeyManagementError("identity_not_active", "rotation identity is not active")
        old_key = service.store.get_key_conn(conn, rotation["old_key_id"])
        new_key = service.store.get_key_conn(conn, rotation["new_key_id"])
        if old_key is None or new_key is None:
            raise KeyStoreError("rotation_integrity_error", "rotation references missing key metadata")
        old_effective = effective_key_status(old_key, current)
        if old_key["status"] != STATUS_ACTIVE or old_effective not in (STATUS_ACTIVE, STATUS_EXPIRED):
            raise KeyManagementError(
                "old_key_not_active",
                f"old key is {old_effective} and cannot be rotated out atomically; rollback the rotation instead",
            )
        if new_key["status"] != STATUS_PENDING:
            raise KeyManagementError("new_key_not_pending", f"replacement key status is {new_key['status']}, expected PENDING")
        if new_key["material_deleted"]:
            raise KeyManagementError("key_material_deleted", "replacement key material was deleted")
        if new_key["expires_at"] is not None and current >= new_key["expires_at"]:
            raise KeyManagementError("new_key_expired", "replacement key has already expired")
        active_other = conn.execute(
            "SELECT key_id FROM keys WHERE identity_id = ? AND purpose = ? AND status = 'ACTIVE' AND key_id != ?",
            (rotation["identity_id"], rotation["purpose"], rotation["old_key_id"]),
        ).fetchone()
        if active_other is not None:
            raise KeyManagementError(
                "active_key_exists",
                f"identity already has another active key {active_other['key_id']} for purpose {rotation['purpose']}",
            )
        handle = service._provider_handle(new_key)
        provider_status = service.provider.get_key_status(handle)
        if provider_status.status != PROVIDER_STATUS_AVAILABLE:
            raise KeyProviderError("key_material_unavailable", f"provider reports replacement key material {provider_status.status}")
        try:
            # 1. Retire the old key first, freeing the partial unique active slot.
            old_updated = service.store.update_key_conn(
                conn, old_key["key_id"], status=STATUS_RETIRED, retired_at=current,
                status_reason=f"rotated_to:{new_key['key_id']}", updated_at=current,
            )
            service.store.append_status_history_conn(
                conn, key_id=old_key["key_id"], old_status=old_effective, new_status=STATUS_RETIRED,
                reason_code="rotated_out", actor_identity_id=actor, operation_ref=f"rotation:{rotation_id}", timestamp=current,
            )
            service._audit_conn(
                conn, EV_KEY_RETIRED, now=current, key_id=old_key["key_id"], identity_id=rotation["identity_id"],
                actor=actor, reason_code="rotated_out", operation_ref=f"rotation:{rotation_id}",
                details={"rotation_id": rotation_id, "replaced_by": new_key["key_id"]},
            )
            # 2. Activate the replacement key.
            new_updated = service.store.update_key_conn(
                conn, new_key["key_id"], status=STATUS_ACTIVE, activated_at=current, updated_at=current
            )
            service.store.append_status_history_conn(
                conn, key_id=new_key["key_id"], old_status=STATUS_PENDING, new_status=STATUS_ACTIVE,
                reason_code="rotation_activated", actor_identity_id=actor, operation_ref=f"rotation:{rotation_id}", timestamp=current,
            )
            service._audit_conn(
                conn, EV_KEY_ACTIVATED, now=current, key_id=new_key["key_id"], identity_id=rotation["identity_id"],
                actor=actor, reason_code="rotation_activated", operation_ref=f"rotation:{rotation_id}",
                details={"rotation_id": rotation_id, "replaces": old_key["key_id"]},
            )
            # 3. Mark the rotation ACTIVE (new key active, old key retired).
            updated_rotation = service.store.update_rotation_conn(
                conn, rotation_id, status=ROTATION_ACTIVE, activated_at=current
            )
            service._audit_conn(
                conn, EV_ROTATION_ACTIVATED, now=current, key_id=new_key["key_id"], identity_id=rotation["identity_id"],
                actor=actor, operation_ref=f"rotation:{rotation_id}",
                details={"rotation_id": rotation_id, "old_key_id": old_key["key_id"], "new_key_id": new_key["key_id"]},
            )
        except KeyManagementError:
            raise
        except Exception as exc:
            # Any unexpected failure aborts the transaction; old key remains ACTIVE.
            raise KeyManagementError("rotation_activation_failed", f"rotation activation failed and was rolled back: {type(exc).__name__}") from exc
        return {"rotation": updated_rotation, "old_key": old_updated, "new_key": new_updated}


def complete_rotation(
    service: KeyManagementService,
    actor: str,
    rotation_id: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    current = service._now(now)
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        rotation = service.store.get_rotation_conn(conn, rotation_id)
        if rotation is None:
            raise KeyStoreError("rotation_not_found", f"rotation not found: {rotation_id}")
        if rotation["status"] == ROTATION_RETIRED:
            return rotation  # idempotent archival
        if rotation["status"] != ROTATION_ACTIVE:
            raise KeyManagementError(
                "invalid_rotation_state",
                f"only ACTIVE rotations can be retired (status {rotation['status']})",
            )
        updated = service.store.update_rotation_conn(
            conn, rotation_id, status=ROTATION_RETIRED, retired_at=current
        )
        service._audit_conn(
            conn, EV_ROTATION_RETIRED, now=current, key_id=rotation["new_key_id"], identity_id=rotation["identity_id"],
            actor=actor, operation_ref=f"rotation:{rotation_id}",
            details={"rotation_id": rotation_id, "old_key_id": rotation["old_key_id"], "new_key_id": rotation["new_key_id"]},
        )
        return updated


def rollback_rotation(
    service: KeyManagementService,
    actor: str,
    rotation_id: str,
    *,
    reason: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Roll back a PENDING/AUTHORIZED rotation before activation."""
    reason = _required_reason(reason)
    current = service._now(now)
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        rotation = service.store.get_rotation_conn(conn, rotation_id)
        if rotation is None:
            raise KeyStoreError("rotation_not_found", f"rotation not found: {rotation_id}")
        if rotation["status"] not in (ROTATION_PENDING, ROTATION_AUTHORIZED):
            raise KeyManagementError(
                "invalid_rotation_state",
                f"only PENDING/AUTHORIZED rotations can be rolled back (status {rotation['status']})",
            )
        new_key = service.store.get_key_conn(conn, rotation["new_key_id"])
        if new_key is None:
            raise KeyStoreError("rotation_integrity_error", "rotation references missing replacement key metadata")
        if new_key["status"] == STATUS_PENDING:
            service.store.update_key_conn(
                conn, new_key["key_id"], status=STATUS_REVOKED, revoked_at=current,
                revocation_reason=f"rotation_rolled_back:{reason}", status_reason=f"rotation_rolled_back:{reason}", updated_at=current,
            )
            service.store.append_status_history_conn(
                conn, key_id=new_key["key_id"], old_status=STATUS_PENDING, new_status=STATUS_REVOKED,
                reason_code="rotation_rolled_back", actor_identity_id=actor, operation_ref=f"rotation:{rotation_id}", timestamp=current,
            )
            service._audit_conn(
                conn, EV_KEY_REVOKED, now=current, key_id=new_key["key_id"], identity_id=rotation["identity_id"], actor=actor,
                reason_code="rotation_rolled_back", operation_ref=f"rotation:{rotation_id}",
                details={"rotation_id": rotation_id, "reason": reason},
            )
            # Never-activated replacement material is removed; metadata/public key stays for audit.
            try:
                removed = service.provider.delete_key(service._provider_handle(new_key), confirm=True)
            except Exception:
                removed = False
            if removed:
                service.store.update_key_conn(conn, new_key["key_id"], material_deleted=1, updated_at=current)
                service._audit_conn(
                    conn, EV_KEY_DELETED, now=current, key_id=new_key["key_id"], identity_id=rotation["identity_id"], actor=actor,
                    reason_code="rotation_rollback_cleanup", operation_ref=f"rotation:{rotation_id}",
                )
        elif new_key["status"] != STATUS_REVOKED:
            raise KeyManagementError("invalid_rotation_state", "replacement key is not PENDING and cannot be rolled back")
        updated = service.store.update_rotation_conn(
            conn, rotation_id, status=ROTATION_FAILED, failed_at=current, failure_reason=reason
        )
        service._audit_conn(
            conn, EV_ROTATION_ROLLED_BACK, now=current, key_id=rotation["old_key_id"], identity_id=rotation["identity_id"],
            actor=actor, reason_code="rotation_rolled_back", operation_ref=f"rotation:{rotation_id}",
            details={"rotation_id": rotation_id, "new_key_id": rotation["new_key_id"], "reason": reason},
        )
        return updated


def rotate_key(
    service: KeyManagementService,
    actor: str,
    key_id: str,
    *,
    reason: str | None = None,
    new_key_id: str | None = None,
    expires_at: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Convenience workflow: request → authorize → activate → complete.

    On failure before activation the replacement is rolled back and the old key
    remains ACTIVE; the original error is re-raised.
    """
    requested = request_rotation(
        service, actor, key_id, reason=reason, new_key_id=new_key_id, expires_at=expires_at, now=now
    )
    rotation_id = requested["rotation"]["rotation_id"]
    try:
        authorize_rotation(service, actor, rotation_id, now=now)
        activated = activate_rotation(service, actor, rotation_id, now=now)
        completed = complete_rotation(service, actor, rotation_id, now=now)
    except BaseException:
        rotation = service.store.get_rotation(rotation_id)
        if rotation is not None and rotation["status"] in (ROTATION_PENDING, ROTATION_AUTHORIZED):
            try:
                rollback_rotation(service, actor, rotation_id, reason="rotation_failed_before_activation", now=now)
            except Exception:
                pass
        raise
    return {
        "rotation": completed,
        "old_key": activated["old_key"],
        "new_key": activated["new_key"],
        "steps": [ROTATION_PENDING, ROTATION_AUTHORIZED, ROTATION_ACTIVE, ROTATION_RETIRED],
    }
