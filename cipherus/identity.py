"""Organizational identities and role binding for CIPHERUS KMS.

Three concepts are deliberately kept separate:

* **Cryptographic identity** — possession of the private key; proven only by a
  valid Ed25519 signature.
* **Organizational identity** — the named entity in this registry (e.g.
  ``treasury-primary``) that is bound to one or more public keys.
* **Authorization** — the roles actively granted to that identity by an
  authorized administrator. A signature alone never grants a role, and a role
  string supplied by a caller (e.g. ``"treasury"``) is never trusted without a
  matching active role assignment in this registry.

The initial registry is locally administered: the first administrator is
created by an explicit one-time local bootstrap; every later administrative
mutation requires an active administrator identity with an active key. The
administrator's identity is recorded in the audit trail, but local
administrative commands are not themselves Ed25519-signed (documented
limitation for this milestone).
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .key_provider import (
    APPROVAL_ROLES,
    IDENTITY_STATUS_ACTIVE,
    IDENTITY_STATUS_REVOKED,
    IDENTITY_STATUS_SUSPENDED,
    ORGANIZATIONAL_ROLES,
    ROLE_ADMINISTRATOR,
    ROLE_AUDITOR,
    ROLE_COMPLIANCE,
    ROLE_ISSUER,
    ROLE_RISK,
    ROLE_TREASURY,
    STATUS_ACTIVE,
    KeyManagementError,
)

IDENTITY_ID_RE = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")

__all__ = [
    "ROLE_TREASURY",
    "ROLE_COMPLIANCE",
    "ROLE_RISK",
    "ROLE_ISSUER",
    "ROLE_ADMINISTRATOR",
    "ROLE_AUDITOR",
    "ORGANIZATIONAL_ROLES",
    "APPROVAL_ROLES",
    "IDENTITY_ID_RE",
    "validate_identity_id",
    "validate_display_name",
    "validate_role",
    "validate_purpose",
    "effective_key_status",
    "identity_has_active_key",
    "role_assignments_at",
    "role_authorized_at",
    "require_role_conn",
    "is_administrator_conn",
    "require_administrator_conn",
    "active_roles_conn",
]

PURPOSE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")


def validate_identity_id(identity_id: Any) -> str:
    if not isinstance(identity_id, str) or not IDENTITY_ID_RE.fullmatch(identity_id):
        raise KeyManagementError(
            "invalid_identity_id",
            "identity_id must match [a-z][a-z0-9._-]{1,63}",
        )
    return identity_id


def validate_display_name(display_name: Any) -> str:
    if not isinstance(display_name, str):
        raise KeyManagementError("invalid_display_name", "display_name must be a string")
    cleaned = " ".join(display_name.split())
    if not cleaned or len(cleaned) > 200 or any(ord(ch) < 32 for ch in cleaned):
        raise KeyManagementError("invalid_display_name", "display_name must be 1..200 printable characters")
    return cleaned


def validate_role(role: Any) -> str:
    if not isinstance(role, str) or role not in ORGANIZATIONAL_ROLES:
        raise KeyManagementError("invalid_role", f"role must be one of {sorted(ORGANIZATIONAL_ROLES)}")
    return role


def validate_purpose(purpose: Any) -> str:
    if not isinstance(purpose, str) or not PURPOSE_RE.fullmatch(purpose):
        raise KeyManagementError("invalid_purpose", "purpose must match [a-z][a-z0-9_-]{1,31}")
    return purpose


def effective_key_status(key: dict[str, Any], now: int) -> str:
    """Return registry lifecycle state, applying expiry to an ACTIVE key."""
    status = key["status"]
    expires_at = key.get("expires_at")
    if status == STATUS_ACTIVE and expires_at is not None and now >= expires_at:
        return "EXPIRED"
    return status


def identity_has_active_key_conn(conn: sqlite3.Connection, identity_id: str, now: int, purpose: str | None = None) -> bool:
    sql = "SELECT status, expires_at FROM keys WHERE identity_id = ? AND status = 'ACTIVE' AND material_deleted = 0"
    params: list[Any] = [identity_id]
    if purpose is not None:
        sql += " AND purpose = ?"
        params.append(purpose)
    for row in conn.execute(sql, params).fetchall():
        if row["expires_at"] is None or now < row["expires_at"]:
            return True
    return False


def role_assignments_at(conn: sqlite3.Connection, identity_id: str, role: str | None, at_time: int) -> list[dict[str, Any]]:
    """Role assignments active at ``at_time`` (assigned_at <= t < revoked_at or unrevoked)."""
    sql = "SELECT * FROM role_assignments WHERE identity_id = ? AND assigned_at <= ?"
    params: list[Any] = [identity_id, at_time]
    if role is not None:
        sql += " AND role = ?"
        params.append(role)
    sql += " ORDER BY assigned_at ASC, assignment_id ASC"
    rows = conn.execute(sql, params).fetchall()
    result = []
    for row in rows:
        revoked_at = row["revoked_at"]
        if revoked_at is None or revoked_at > at_time:
            result.append(dict(row))
    return result


def role_authorized_at(conn: sqlite3.Connection, identity_id: str, role: str, at_time: int) -> bool:
    return bool(role_assignments_at(conn, identity_id, role, at_time))


def require_role_conn(conn: sqlite3.Connection, identity_id: str, role: str, at_time: int) -> dict[str, Any]:
    assignments = role_assignments_at(conn, identity_id, role, at_time)
    if not assignments:
        raise KeyManagementError(
            "role_not_authorized",
            f"identity {identity_id!r} holds no active authorization for role {role!r}",
        )
    return assignments[0]


def active_roles_conn(conn: sqlite3.Connection, identity_id: str) -> tuple[str, ...]:
    rows = conn.execute(
        "SELECT role FROM role_assignments WHERE identity_id = ? AND revoked_at IS NULL ORDER BY role ASC",
        (identity_id,),
    ).fetchall()
    return tuple(str(row["role"]) for row in rows)


def is_administrator_conn(conn: sqlite3.Connection, identity_id: str, now: int) -> bool:
    identity_row = conn.execute("SELECT status FROM identities WHERE identity_id = ?", (identity_id,)).fetchone()
    if identity_row is None or identity_row["status"] != IDENTITY_STATUS_ACTIVE:
        return False
    if not role_authorized_at(conn, identity_id, ROLE_ADMINISTRATOR, now):
        return False
    return identity_has_active_key_conn(conn, identity_id, now)


def require_administrator_conn(conn: sqlite3.Connection, actor: Any, now: int) -> dict[str, Any]:
    """Authorize an administrative action through the local identity registry.

    ``actor`` must be an ACTIVE identity holding an active ``administrator``
    role and at least one ACTIVE, non-expired key. There is no implicit trust in
    a caller-supplied role string or arbitrary actor name.
    """
    if not isinstance(actor, str) or not actor:
        raise KeyManagementError("invalid_actor", "actor identity is required for administrative actions")
    row = conn.execute("SELECT * FROM identities WHERE identity_id = ?", (actor,)).fetchone()
    if row is None:
        raise KeyManagementError("actor_unknown", f"actor identity {actor!r} is not registered")
    status = row["status"]
    if status == IDENTITY_STATUS_REVOKED:
        raise KeyManagementError("actor_revoked", f"actor identity {actor!r} is revoked")
    if status == IDENTITY_STATUS_SUSPENDED:
        raise KeyManagementError("actor_suspended", f"actor identity {actor!r} is suspended")
    if not role_authorized_at(conn, actor, ROLE_ADMINISTRATOR, now):
        raise KeyManagementError("actor_not_authorized", f"actor identity {actor!r} is not an active administrator")
    if not identity_has_active_key_conn(conn, actor, now):
        raise KeyManagementError("actor_has_no_active_key", f"actor identity {actor!r} has no active key")
    return dict(row)
