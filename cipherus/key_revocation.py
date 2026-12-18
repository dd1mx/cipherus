"""Key suspension, revocation, expiry and material deletion workflows.

Lifecycle states: ``PENDING``, ``ACTIVE``, ``SUSPENDED``, ``REVOKED``,
``EXPIRED``, ``RETIRED``. Public keys and status history are never deleted:
revocation/suspension only affects *current authorization* for new signatures
and new payment approvals. Historical signatures remain cryptographically
verifiable (see :mod:`cipherus.managed_approvals`).

All transitions run inside the store's ``BEGIN IMMEDIATE`` transaction with an
administrator identity check, a status-history row and a hash-chained audit
event. Revoked keys can never be reactivated; replacement is an explicit
rotation/new-key workflow.
"""

from __future__ import annotations

from typing import Any

from .identity import effective_key_status
from .key_management import (
    EV_KEY_DELETED,
    EV_KEY_EXPIRED,
    EV_KEY_RESUMED,
    EV_KEY_REVOKED,
    EV_KEY_SUSPENDED,
    KeyManagementService,
)
from .key_provider import (
    STATUS_ACTIVE,
    STATUS_EXPIRED,
    STATUS_PENDING,
    STATUS_RETIRED,
    STATUS_REVOKED,
    STATUS_SUSPENDED,
    KeyManagementError,
    KeyProviderError,
    KeyStoreError,
)


def _require_reason(reason: Any) -> str:
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 200:
        raise KeyManagementError("reason_required", "a non-empty reason (up to 200 characters) is required")
    return reason.strip()


def suspend_key(
    service: KeyManagementService,
    actor: str,
    key_id: str,
    *,
    reason: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Temporarily block an ACTIVE key from signing/authorizing."""
    reason = _require_reason(reason)
    current = service._now(now)
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        key = service.store.get_key_conn(conn, key_id)
        if key is None:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        status = effective_key_status(key, current)
        if status == STATUS_SUSPENDED:
            return key  # idempotent; no duplicate event
        if status != STATUS_ACTIVE:
            raise KeyManagementError("invalid_key_state", f"only ACTIVE keys can be suspended (status {status})")
        updated = service.store.update_key_conn(
            conn, key_id, status=STATUS_SUSPENDED, status_reason=reason, updated_at=current
        )
        service.store.append_status_history_conn(
            conn, key_id=key_id, old_status=STATUS_ACTIVE, new_status=STATUS_SUSPENDED,
            reason_code=reason, actor_identity_id=actor, operation_ref=f"key:{key_id}", timestamp=current,
        )
        service._audit_conn(
            conn, EV_KEY_SUSPENDED, now=current, key_id=key_id, identity_id=key["identity_id"], actor=actor,
            reason_code=reason, operation_ref=f"key:{key_id}",
        )
        return updated


def resume_key(
    service: KeyManagementService,
    actor: str,
    key_id: str,
    *,
    reason: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Return a SUSPENDED key to ACTIVE. Revoked keys can never be resumed."""
    if reason is not None:
        reason = _require_reason(reason)
    current = service._now(now)
    expired_error: KeyManagementError | None = None
    result: dict[str, Any] | None = None
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        key = service.store.get_key_conn(conn, key_id)
        if key is None:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        if key["status"] == STATUS_REVOKED:
            raise KeyManagementError("key_revoked_irrecoverable", "a REVOKED key cannot be reactivated; rotate to a replacement key")
        if key["status"] == STATUS_RETIRED:
            raise KeyManagementError("key_retired_irrecoverable", "a RETIRED key cannot be reactivated; rotate to a replacement key")
        if key["status"] != STATUS_SUSPENDED:
            raise KeyManagementError("invalid_key_state", f"only SUSPENDED keys can be resumed (status {key['status']})")
        expires_at = key.get("expires_at")
        if expires_at is not None and current >= expires_at:
            service.store.update_key_conn(
                conn, key_id, status=STATUS_EXPIRED, status_reason="key_expired", updated_at=current
            )
            service.store.append_status_history_conn(
                conn, key_id=key_id, old_status=STATUS_SUSPENDED, new_status=STATUS_EXPIRED,
                reason_code="key_expired", actor_identity_id=actor, operation_ref=f"key:{key_id}", timestamp=current,
            )
            service._audit_conn(
                conn, EV_KEY_EXPIRED, now=current, key_id=key_id, identity_id=key["identity_id"], actor=actor,
                reason_code="key_expired", operation_ref=f"key:{key_id}",
            )
            expired_error = KeyManagementError("key_expired", "suspended key has expired and cannot be resumed")
        else:
            identity = service.store.get_identity_conn(conn, key["identity_id"])
            if identity is None or identity["status"] != "ACTIVE":
                raise KeyManagementError("identity_not_active", "key identity is not active")
            result = service.store.update_key_conn(
                conn, key_id, status=STATUS_ACTIVE, status_reason=reason or "resumed", updated_at=current
            )
            service.store.append_status_history_conn(
                conn, key_id=key_id, old_status=STATUS_SUSPENDED, new_status=STATUS_ACTIVE,
                reason_code=reason or "key_resumed", actor_identity_id=actor, operation_ref=f"key:{key_id}", timestamp=current,
            )
            service._audit_conn(
                conn, EV_KEY_RESUMED, now=current, key_id=key_id, identity_id=key["identity_id"], actor=actor,
                reason_code=reason or "key_resumed", operation_ref=f"key:{key_id}",
            )
    if expired_error is not None:
        raise expired_error
    assert result is not None
    return result


def revoke_key(
    service: KeyManagementService,
    actor: str,
    key_id: str,
    *,
    reason: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Permanently revoke a key. Idempotent for an already REVOKED key."""
    reason = _require_reason(reason)
    current = service._now(now)
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        key = service.store.get_key_conn(conn, key_id)
        if key is None:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        if key["status"] == STATUS_REVOKED:
            return key  # idempotent; keep original revocation timestamp/reason and no duplicate event
        old_status = effective_key_status(key, current)
        updated = service.store.update_key_conn(
            conn, key_id, status=STATUS_REVOKED, revoked_at=current, revocation_reason=reason,
            status_reason=reason, updated_at=current,
        )
        service.store.append_status_history_conn(
            conn, key_id=key_id, old_status=old_status, new_status=STATUS_REVOKED,
            reason_code=reason, actor_identity_id=actor, operation_ref=f"key:{key_id}", timestamp=current,
        )
        service._audit_conn(
            conn, EV_KEY_REVOKED, now=current, key_id=key_id, identity_id=key["identity_id"], actor=actor,
            reason_code=reason, operation_ref=f"key:{key_id}",
        )
        return updated


def expire_due_keys(service: KeyManagementService, *, now: int | None = None, actor: str = "system:scheduler") -> list[dict[str, Any]]:
    return service.expire_due_keys(now=now, actor=actor)


def delete_key_material(
    service: KeyManagementService,
    actor: str,
    key_id: str,
    *,
    confirm: bool = False,
    now: int | None = None,
) -> dict[str, Any]:
    """Delete private key material for an already inactive key (public metadata is kept)."""
    if confirm is not True:
        raise KeyManagementError("confirmation_required", "deleting key material requires explicit confirmation")
    current = service._now(now)
    with service.store.atomic() as conn:
        service._require_admin_conn(conn, actor, current)
        key = service.store.get_key_conn(conn, key_id)
        if key is None:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        services_caps = service.capabilities
        services_caps.require("supports_delete")
        status = effective_key_status(key, current)
        if key["material_deleted"]:
            return key
        if status not in (STATUS_PENDING, STATUS_REVOKED, STATUS_RETIRED, STATUS_EXPIRED):
            raise KeyManagementError(
                "invalid_key_state",
                f"key material can only be deleted for PENDING/REVOKED/RETIRED/EXPIRED keys (status {status})",
            )
        handle = service._provider_handle(key)
        try:
            removed = service.provider.delete_key(handle, confirm=True)
        except KeyProviderError:
            raise
        updated = service.store.update_key_conn(conn, key_id, material_deleted=1, updated_at=current)
        service._audit_conn(
            conn, EV_KEY_DELETED, now=current, key_id=key_id, identity_id=key["identity_id"], actor=actor,
            reason_code="key_material_deleted" if removed else "key_material_already_missing",
            operation_ref=f"key:{key_id}", details={"material_removed": bool(removed), "old_status": status},
        )
        return updated
