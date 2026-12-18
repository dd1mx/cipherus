"""SQLite persistence for CIPHERUS Key Management (Milestone 006).

Stores only key **metadata**, organizational identities, role assignments,
provider metadata, rotation history, key status history and the append-only
hash-chained audit log. Private key material lives exclusively in the key
provider's protected storage (for the local provider: encrypted files outside
this database).

Audit log design
----------------
Every audit event stores ``previous_event_hash`` and ``event_hash`` where
``event_hash = SHA-256("CIPHERUS-KEY-AUDIT-V1\\n" || canonical_json(event_fields))``
including its contiguous ``seq``. SQLite triggers reject UPDATE/DELETE, and all
appends happen inside ``BEGIN IMMEDIATE`` transactions so concurrent writers
form a single chain without forks. A local hash chain cannot prevent complete
database replacement or truncation by an attacker who controls the file; use
:meth:`KeyStore.audit_checkpoint` to anchor ``(event_count, head_hash)`` in an
external trusted location and pass it to :meth:`KeyStore.verify_audit_chain`.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

from .key_provider import (
    IDENTITY_STATUSES,
    KEY_STATUSES,
    ROTATION_STATUSES,
    KeyStoreError,
)
from .schema_integrity import verify_schema_objects
from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    IntegrityReport,
    append_record_version,
    inspect_record,
    journal_head,
    verify_journal,
)

# The audit hash domain separator is versioned and never reused elsewhere.
AUDIT_HASH_DOMAIN = b"CIPHERUS-KEY-AUDIT-V1\n"
ZERO_HASH = "0" * 64
MAX_AUDIT_DETAILS_BYTES = 8192
_EVENT_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS key_providers (
    provider_id      TEXT PRIMARY KEY,
    provider_type    TEXT NOT NULL,
    security_level   TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    first_seen_at    INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS identities (
    identity_id      TEXT PRIMARY KEY,
    display_name     TEXT NOT NULL,
    status           TEXT NOT NULL,
    notes            TEXT,
    created_by       TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS keys (
    key_id           TEXT PRIMARY KEY,
    identity_id      TEXT NOT NULL,
    provider_id      TEXT NOT NULL,
    provider_type    TEXT NOT NULL,
    security_level   TEXT NOT NULL,
    algorithm        TEXT NOT NULL,
    public_key       TEXT NOT NULL UNIQUE,
    purpose          TEXT NOT NULL DEFAULT 'approval',
    status           TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    activated_at     INTEGER,
    expires_at       INTEGER,
    retired_at       INTEGER,
    revoked_at       INTEGER,
    revocation_reason TEXT,
    status_reason    TEXT,
    updated_at       INTEGER NOT NULL,
    material_deleted INTEGER NOT NULL DEFAULT 0 CHECK (material_deleted IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_keys_identity ON keys (identity_id, purpose, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_keys_one_active
    ON keys (identity_id, purpose) WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS role_assignments (
    assignment_id    TEXT PRIMARY KEY,
    identity_id      TEXT NOT NULL,
    role             TEXT NOT NULL,
    granted_by       TEXT NOT NULL,
    reason           TEXT,
    assigned_at      INTEGER NOT NULL,
    revoked_at       INTEGER,
    revoked_by       TEXT,
    revoke_reason    TEXT
);

CREATE INDEX IF NOT EXISTS idx_roles_identity ON role_assignments (identity_id, role);
CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_one_active
    ON role_assignments (identity_id, role) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS key_rotations (
    rotation_id      TEXT PRIMARY KEY,
    identity_id      TEXT NOT NULL,
    old_key_id       TEXT NOT NULL,
    new_key_id       TEXT NOT NULL UNIQUE,
    purpose          TEXT NOT NULL,
    status           TEXT NOT NULL,
    requested_by     TEXT NOT NULL,
    requested_at     INTEGER NOT NULL,
    authorized_by    TEXT,
    authorized_at    INTEGER,
    activated_at     INTEGER,
    retired_at       INTEGER,
    failed_at        INTEGER,
    reason           TEXT,
    failure_reason   TEXT
);

CREATE INDEX IF NOT EXISTS idx_rotations_identity ON key_rotations (identity_id, purpose, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rotations_one_open
    ON key_rotations (identity_id, purpose) WHERE status = 'PENDING' OR status = 'AUTHORIZED';

CREATE TABLE IF NOT EXISTS key_status_history (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id           TEXT NOT NULL,
    old_status       TEXT,
    new_status       TEXT NOT NULL,
    reason_code      TEXT,
    actor_identity_id TEXT,
    operation_ref    TEXT,
    timestamp        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_key_status_history_key ON key_status_history (key_id, seq);

CREATE TRIGGER IF NOT EXISTS key_status_history_no_update
BEFORE UPDATE ON key_status_history
BEGIN
    SELECT RAISE(ABORT, 'key status history is append-only');
END;

CREATE TRIGGER IF NOT EXISTS key_status_history_no_delete
BEFORE DELETE ON key_status_history
BEGIN
    SELECT RAISE(ABORT, 'key status history is append-only');
END;

CREATE TABLE IF NOT EXISTS key_audit_events (
    seq                INTEGER PRIMARY KEY,
    event_id           TEXT NOT NULL UNIQUE,
    event_type         TEXT NOT NULL,
    key_id             TEXT,
    identity_id        TEXT,
    actor_identity_id  TEXT,
    timestamp          INTEGER NOT NULL,
    reason_code        TEXT,
    operation_ref      TEXT,
    details_json       TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    event_hash         TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_key_audit_key ON key_audit_events (key_id, seq);
CREATE INDEX IF NOT EXISTS idx_key_audit_identity ON key_audit_events (identity_id, seq);
CREATE INDEX IF NOT EXISTS idx_key_audit_type ON key_audit_events (event_type, seq);

CREATE TRIGGER IF NOT EXISTS key_audit_events_no_update
BEFORE UPDATE ON key_audit_events
BEGIN
    SELECT RAISE(ABORT, 'key audit events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS key_audit_events_no_delete
BEFORE DELETE ON key_audit_events
BEGIN
    SELECT RAISE(ABORT, 'key audit events are append-only');
END;
"""


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def compute_audit_hash(event: Mapping[str, Any]) -> str:
    payload = {
        "seq": event["seq"],
        "event_id": event["event_id"],
        "event_type": event["event_type"],
        "key_id": event["key_id"],
        "identity_id": event["identity_id"],
        "actor_identity_id": event["actor_identity_id"],
        "timestamp": event["timestamp"],
        "reason_code": event["reason_code"],
        "operation_ref": event["operation_ref"],
        "details": event["details"],
        "previous_event_hash": event["previous_event_hash"],
    }
    return hashlib.sha256(AUDIT_HASH_DOMAIN + canonical_json(payload).encode("utf-8")).hexdigest()


def _safe_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    if details is None:
        return {}
    if not isinstance(details, Mapping):
        raise KeyStoreError("invalid_audit_details", "audit details must be a mapping or None")
    result: dict[str, Any] = {}
    for key, value in details.items():
        if not isinstance(key, str) or not key:
            raise KeyStoreError("invalid_audit_details", "audit detail keys must be non-empty strings")
        if value is None or isinstance(value, (str, bool, int)):
            result[key] = value
        elif isinstance(value, (list, tuple)) and all(item is None or isinstance(item, (str, bool, int)) for item in value):
            result[key] = list(value)
        else:
            raise KeyStoreError("invalid_audit_details", f"audit detail {key!r} must be a primitive, list of primitives or None")
    encoded = canonical_json(result)
    if len(encoded.encode("utf-8")) > MAX_AUDIT_DETAILS_BYTES:
        raise KeyStoreError("audit_details_too_large", "audit details exceed the size limit")
    return result


@dataclass(frozen=True)
class AuditVerification:
    valid: bool
    event_count: int
    head_hash: str
    expected_count: int | None
    expected_head: str | None
    errors: tuple[dict[str, Any], ...] = ()

    @property
    def code(self) -> str:
        return "ok" if self.valid else (self.errors[0]["code"] if self.errors else "audit_invalid")

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "code": self.code,
            "event_count": self.event_count,
            "head_hash": self.head_hash,
            "expected_count": self.expected_count,
            "expected_head": self.expected_head,
            "errors": list(self.errors),
        }


_FULL_SCHEMA = _SCHEMA + RECORD_INTEGRITY_SCHEMA

class KeyStore:
    """SQLite metadata/identity/role/rotation/audit store (no private keys)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.executescript(_FULL_SCHEMA)
            # Triggers and partial unique indexes are security-critical (append-only audit,
            # one ACTIVE key per identity/purpose, one open rotation per identity/purpose).
            verify_schema_objects(conn, _FULL_SCHEMA, KeyStoreError)
        finally:
            conn.close()

    def verify_schema(self) -> None:
        """Re-verify append-only triggers and unique indexes (raises KeyStoreError)."""
        conn = self._connect()
        try:
            verify_schema_objects(conn, _FULL_SCHEMA, KeyStoreError)
        finally:
            conn.close()

    # -- M009 registry integrity journal ----------------------------------

    def _journal_row(self, conn: sqlite3.Connection, record_type: str, record_id: str, table: str, key_column: str, now: int) -> None:
        row = conn.execute(f'SELECT * FROM "{table}" WHERE "{key_column}" = ?', (record_id,)).fetchone()
        if row is None:
            raise KeyStoreError("registry_integrity_error", f"cannot journal missing {table} row")
        append_record_version(conn, record_type, record_id, dict(row), now=now)

    def journal_head(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return journal_head(conn)
        finally:
            conn.close()

    def verify_integrity(self) -> IntegrityReport:
        """Verify KMS registry DML integrity records (identities, roles, keys, rotations, providers)."""
        conn = self._connect()
        try:
            live = {
                "KMS_PROVIDER": {row["provider_id"]: dict(row) for row in conn.execute("SELECT * FROM key_providers").fetchall()},
                "KMS_IDENTITY": {row["identity_id"]: dict(row) for row in conn.execute("SELECT * FROM identities").fetchall()},
                "KMS_ROLE_ASSIGNMENT": {row["assignment_id"]: dict(row) for row in conn.execute("SELECT * FROM role_assignments").fetchall()},
                "KMS_KEY": {row["key_id"]: dict(row) for row in conn.execute("SELECT * FROM keys").fetchall()},
                "KMS_ROTATION": {row["rotation_id"]: dict(row) for row in conn.execute("SELECT * FROM key_rotations").fetchall()},
            }
            return verify_journal(
                conn,
                record_types=("KMS_PROVIDER", "KMS_IDENTITY", "KMS_ROLE_ASSIGNMENT", "KMS_KEY", "KMS_ROTATION"),
                live_records=live,
            )
        finally:
            conn.close()

    def inspect_integrity(self, record_type: str, record_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            return inspect_record(conn, record_type, record_id)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    @contextmanager
    def atomic(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    # -- audit -------------------------------------------------------------

    def _audit_row(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            details = json.loads(row["details_json"])
        except (json.JSONDecodeError, TypeError) as exc:
            raise KeyStoreError("audit_integrity_error", "stored audit details JSON is invalid") from exc
        return {
            "seq": row["seq"],
            "event_id": row["event_id"],
            "event_type": row["event_type"],
            "key_id": row["key_id"],
            "identity_id": row["identity_id"],
            "actor_identity_id": row["actor_identity_id"],
            "timestamp": row["timestamp"],
            "reason_code": row["reason_code"],
            "operation_ref": row["operation_ref"],
            "details": details,
            "previous_event_hash": row["previous_event_hash"],
            "event_hash": row["event_hash"],
        }

    def append_audit_conn(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        *,
        timestamp: int,
        key_id: str | None = None,
        identity_id: str | None = None,
        actor_identity_id: str | None = None,
        reason_code: str | None = None,
        operation_ref: str | None = None,
        details: Mapping[str, Any] | None = None,
        event_id: str | None = None,
    ) -> dict[str, Any]:
        """Append one hash-chained audit event inside the caller's transaction."""
        if not isinstance(event_type, str) or not _EVENT_TYPE_RE.fullmatch(event_type):
            raise KeyStoreError("invalid_audit_event", "event_type must match [A-Z][A-Z0-9_]{1,63}")
        if type(timestamp) is not int or timestamp < 0:
            raise KeyStoreError("invalid_audit_event", "timestamp must be a non-negative integer")
        for name, value in (
            ("key_id", key_id), ("identity_id", identity_id), ("actor_identity_id", actor_identity_id),
            ("reason_code", reason_code), ("operation_ref", operation_ref),
        ):
            if value is not None and (not isinstance(value, str) or not value):
                raise KeyStoreError("invalid_audit_event", f"{name} must be a non-empty string or None")
        clean_details = _safe_details(details)
        last = conn.execute("SELECT seq, event_hash FROM key_audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        if last is None:
            seq = 1
            previous = ZERO_HASH
        else:
            seq = int(last["seq"]) + 1
            previous = str(last["event_hash"])
        event_identifier = event_id or f"kevt_{uuid.uuid4().hex}"
        if not isinstance(event_identifier, str) or len(event_identifier) > 128:
            raise KeyStoreError("invalid_audit_event", "event_id is malformed")
        event = {
            "seq": seq,
            "event_id": event_identifier,
            "event_type": event_type,
            "key_id": key_id,
            "identity_id": identity_id,
            "actor_identity_id": actor_identity_id,
            "timestamp": timestamp,
            "reason_code": reason_code,
            "operation_ref": operation_ref,
            "details": clean_details,
            "previous_event_hash": previous,
        }
        event["event_hash"] = compute_audit_hash(event)
        try:
            conn.execute(
                """
                INSERT INTO key_audit_events (
                    seq, event_id, event_type, key_id, identity_id, actor_identity_id, timestamp,
                    reason_code, operation_ref, details_json, previous_event_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["seq"], event["event_id"], event["event_type"], key_id, identity_id, actor_identity_id,
                    timestamp, reason_code, operation_ref, canonical_json(clean_details), previous, event["event_hash"],
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise KeyStoreError("audit_append_conflict", "audit chain append conflicted with a concurrent writer") from exc
        return event

    def append_audit(
        self,
        event_type: str,
        *,
        timestamp: int | None = None,
        key_id: str | None = None,
        identity_id: str | None = None,
        actor_identity_id: str | None = None,
        reason_code: str | None = None,
        operation_ref: str | None = None,
        details: Mapping[str, Any] | None = None,
        event_id: str | None = None,
    ) -> dict[str, Any]:
        current = int(time.time()) if timestamp is None else timestamp
        with self.atomic() as conn:
            return self.append_audit_conn(
                conn, event_type, timestamp=current, key_id=key_id, identity_id=identity_id,
                actor_identity_id=actor_identity_id, reason_code=reason_code, operation_ref=operation_ref,
                details=details, event_id=event_id,
            )

    def get_audit_events(
        self,
        *,
        limit: int | None = None,
        key_id: str | None = None,
        identity_id: str | None = None,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        if limit is not None and (type(limit) is not int or limit < 1):
            raise KeyStoreError("invalid_limit", "limit must be a positive integer or None")
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (("key_id", key_id), ("identity_id", identity_id), ("event_type", event_type)):
            if value is not None:
                if not isinstance(value, str) or not value:
                    raise KeyStoreError("invalid_query", f"{column} must be a non-empty string or None")
                clauses.append(f"{column} = ?")
                params.append(value)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM key_audit_events{where} ORDER BY seq ASC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        conn = self._connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [self._audit_row(row) for row in rows]
        finally:
            conn.close()

    def last_audit_event(self) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM key_audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            return self._audit_row(row) if row is not None else None
        finally:
            conn.close()

    def audit_checkpoint(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS n FROM key_audit_events").fetchone()
            count = int(row["n"]) if row is not None else 0
            last = conn.execute("SELECT event_hash FROM key_audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            head = str(last["event_hash"]) if last is not None else ZERO_HASH
            return {"event_count": count, "head_hash": head}
        finally:
            conn.close()

    def verify_audit_chain(
        self,
        *,
        expected_head: str | None = None,
        expected_count: int | None = None,
    ) -> AuditVerification:
        if expected_head is not None and (not isinstance(expected_head, str) or len(expected_head) != 64 or any(ch not in "0123456789abcdef" for ch in expected_head)):
            raise KeyStoreError("invalid_checkpoint", "expected_head must be 64 lowercase hex characters or None")
        if expected_count is not None and (type(expected_count) is not int or expected_count < 0):
            raise KeyStoreError("invalid_checkpoint", "expected_count must be a non-negative integer or None")
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM key_audit_events ORDER BY seq ASC").fetchall()
        finally:
            conn.close()
        errors: list[dict[str, Any]] = []
        previous = ZERO_HASH
        expected_seq = 1
        count = 0
        last_hash = ZERO_HASH
        for row in rows:
            count += 1
            try:
                event = self._audit_row(row)
            except KeyStoreError as exc:
                errors.append({"seq": row["seq"], "code": "audit_integrity_error", "message": exc.message})
                continue
            if event["seq"] != expected_seq:
                errors.append({"seq": event["seq"], "code": "sequence_gap", "message": f"expected seq {expected_seq}, found {event['seq']}"})
            if event["previous_event_hash"] != previous:
                errors.append({"seq": event["seq"], "code": "previous_hash_mismatch", "message": "previous_event_hash does not link to the prior event"})
            recomputed = compute_audit_hash(event)
            if event["event_hash"] != recomputed:
                errors.append({"seq": event["seq"], "code": "event_hash_mismatch", "message": "event content does not match event_hash"})
            previous = event["event_hash"]
            last_hash = event["event_hash"]
            expected_seq = event["seq"] + 1
        if expected_count is not None and count != expected_count:
            errors.append({
                "seq": count,
                "code": "checkpoint_event_count_mismatch",
                "message": f"audit has {count} events but trusted checkpoint expected {expected_count}",
            })
            if count < expected_count:
                errors.append({"seq": count, "code": "chain_truncated", "message": "audit chain is shorter than the trusted checkpoint"})
        if expected_head is not None and last_hash != expected_head:
            errors.append({
                "seq": count,
                "code": "checkpoint_head_mismatch",
                "message": "audit chain head does not match the trusted checkpoint",
            })
        return AuditVerification(
            valid=not errors,
            event_count=count,
            head_hash=last_hash,
            expected_count=expected_count,
            expected_head=expected_head,
            errors=tuple(errors),
        )

    # -- providers ---------------------------------------------------------

    def ensure_provider(
        self,
        provider_id: str,
        provider_type: str,
        security_level: str,
        capabilities: Mapping[str, Any],
        *,
        now: int,
    ) -> bool:
        """Register or refresh provider metadata; returns True if newly registered."""
        if not isinstance(provider_id, str) or not provider_id:
            raise KeyStoreError("invalid_provider", "provider_id must be a non-empty string")
        caps = canonical_json(dict(capabilities))
        with self.atomic() as conn:
            existing = conn.execute("SELECT provider_id FROM key_providers WHERE provider_id = ?", (provider_id,)).fetchone()
            if existing is not None:
                conn.execute(
                    "UPDATE key_providers SET provider_type = ?, security_level = ?, capabilities_json = ?, last_seen_at = ? WHERE provider_id = ?",
                    (provider_type, security_level, caps, now, provider_id),
                )
                self._journal_row(conn, "KMS_PROVIDER", provider_id, "key_providers", "provider_id", now)
                return False
            conn.execute(
                "INSERT INTO key_providers (provider_id, provider_type, security_level, capabilities_json, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)",
                (provider_id, provider_type, security_level, caps, now, now),
            )
            self._journal_row(conn, "KMS_PROVIDER", provider_id, "key_providers", "provider_id", now)
            return True

    def get_provider(self, provider_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM key_providers WHERE provider_id = ?", (provider_id,)).fetchone()
            if row is None:
                return None
            return {
                "provider_id": row["provider_id"],
                "provider_type": row["provider_type"],
                "security_level": row["security_level"],
                "capabilities": json.loads(row["capabilities_json"]),
                "first_seen_at": row["first_seen_at"],
                "last_seen_at": row["last_seen_at"],
            }
        finally:
            conn.close()

    # -- identities --------------------------------------------------------

    def _identity_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "identity_id": row["identity_id"],
            "display_name": row["display_name"],
            "status": row["status"],
            "notes": row["notes"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def insert_identity_conn(
        self, conn: sqlite3.Connection, *, identity_id: str, display_name: str, status: str,
        notes: str | None, created_by: str, created_at: int,
    ) -> dict[str, Any]:
        if status not in IDENTITY_STATUSES:
            raise KeyStoreError("invalid_identity_status", "invalid identity status")
        existing = conn.execute("SELECT 1 FROM identities WHERE identity_id = ?", (identity_id,)).fetchone()
        if existing is not None:
            raise KeyStoreError("identity_exists", f"identity already exists: {identity_id}")
        conn.execute(
            "INSERT INTO identities (identity_id, display_name, status, notes, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (identity_id, display_name, status, notes, created_by, created_at, created_at),
        )
        self._journal_row(conn, "KMS_IDENTITY", identity_id, "identities", "identity_id", created_at)
        row = conn.execute("SELECT * FROM identities WHERE identity_id = ?", (identity_id,)).fetchone()
        return self._identity_row(row)

    def get_identity_conn(self, conn: sqlite3.Connection, identity_id: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM identities WHERE identity_id = ?", (identity_id,)).fetchone()
        return self._identity_row(row) if row is not None else None

    def get_identity(self, identity_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            return self.get_identity_conn(conn, identity_id)
        finally:
            conn.close()

    def require_identity(self, identity_id: str) -> dict[str, Any]:
        identity = self.get_identity(identity_id)
        if identity is None:
            raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
        return identity

    def list_identities(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM identities ORDER BY created_at ASC, identity_id ASC").fetchall()
            return [self._identity_row(row) for row in rows]
        finally:
            conn.close()

    def count_identities(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS n FROM identities").fetchone()
            return int(row["n"]) if row is not None else 0
        finally:
            conn.close()

    def update_identity_status_conn(
        self, conn: sqlite3.Connection, identity_id: str, *, status: str, updated_at: int, notes: str | None = None,
    ) -> None:
        if status not in IDENTITY_STATUSES:
            raise KeyStoreError("invalid_identity_status", "invalid identity status")
        cursor = conn.execute(
            "UPDATE identities SET status = ?, updated_at = ?, notes = COALESCE(?, notes) WHERE identity_id = ?",
            (status, updated_at, notes, identity_id),
        )
        if cursor.rowcount != 1:
            raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
        self._journal_row(conn, "KMS_IDENTITY", identity_id, "identities", "identity_id", updated_at)

    # -- roles -------------------------------------------------------------

    def _role_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "assignment_id": row["assignment_id"],
            "identity_id": row["identity_id"],
            "role": row["role"],
            "granted_by": row["granted_by"],
            "reason": row["reason"],
            "assigned_at": row["assigned_at"],
            "revoked_at": row["revoked_at"],
            "revoked_by": row["revoked_by"],
            "revoke_reason": row["revoke_reason"],
        }

    def insert_role_assignment_conn(
        self, conn: sqlite3.Connection, *, identity_id: str, role: str, granted_by: str,
        reason: str | None, assigned_at: int,
    ) -> dict[str, Any]:
        existing = conn.execute(
            "SELECT 1 FROM role_assignments WHERE identity_id = ? AND role = ? AND revoked_at IS NULL",
            (identity_id, role),
        ).fetchone()
        if existing is not None:
            raise KeyStoreError("role_already_assigned", f"identity {identity_id} already holds active role {role}")
        assignment_id = f"ra_{uuid.uuid4().hex}"
        try:
            conn.execute(
                "INSERT INTO role_assignments (assignment_id, identity_id, role, granted_by, reason, assigned_at) VALUES (?, ?, ?, ?, ?, ?)",
                (assignment_id, identity_id, role, granted_by, reason, assigned_at),
            )
        except sqlite3.IntegrityError as exc:
            raise KeyStoreError("role_already_assigned", f"identity {identity_id} already holds active role {role}") from exc
        self._journal_row(conn, "KMS_ROLE_ASSIGNMENT", assignment_id, "role_assignments", "assignment_id", assigned_at)
        row = conn.execute("SELECT * FROM role_assignments WHERE assignment_id = ?", (assignment_id,)).fetchone()
        return self._role_row(row)

    def get_active_role_conn(self, conn: sqlite3.Connection, identity_id: str, role: str) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT * FROM role_assignments WHERE identity_id = ? AND role = ? AND revoked_at IS NULL ORDER BY assigned_at ASC LIMIT 1",
            (identity_id, role),
        ).fetchone()
        return self._role_row(row) if row is not None else None

    def find_role_assignments_conn(
        self, conn: sqlite3.Connection, identity_id: str, role: str | None = None, *, active_only: bool = False,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM role_assignments WHERE identity_id = ?"
        params: list[Any] = [identity_id]
        if role is not None:
            sql += " AND role = ?"
            params.append(role)
        if active_only:
            sql += " AND revoked_at IS NULL"
        sql += " ORDER BY assigned_at ASC, assignment_id ASC"
        rows = conn.execute(sql, params).fetchall()
        return [self._role_row(row) for row in rows]

    def list_role_assignments(self, identity_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if identity_id is None:
                rows = conn.execute("SELECT * FROM role_assignments ORDER BY assigned_at ASC, assignment_id ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM role_assignments WHERE identity_id = ? ORDER BY assigned_at ASC, assignment_id ASC",
                    (identity_id,),
                ).fetchall()
            return [self._role_row(row) for row in rows]
        finally:
            conn.close()

    def revoke_role_assignment_conn(
        self, conn: sqlite3.Connection, assignment_id: str, *, revoked_by: str, revoke_reason: str | None, revoked_at: int,
    ) -> None:
        cursor = conn.execute(
            "UPDATE role_assignments SET revoked_at = ?, revoked_by = ?, revoke_reason = ? WHERE assignment_id = ? AND revoked_at IS NULL",
            (revoked_at, revoked_by, revoke_reason, assignment_id),
        )
        if cursor.rowcount != 1:
            raise KeyStoreError("role_assignment_not_found", "active role assignment not found")
        self._journal_row(conn, "KMS_ROLE_ASSIGNMENT", assignment_id, "role_assignments", "assignment_id", revoked_at)

    # -- keys --------------------------------------------------------------

    def _key_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "key_id": row["key_id"],
            "identity_id": row["identity_id"],
            "provider_id": row["provider_id"],
            "provider_type": row["provider_type"],
            "security_level": row["security_level"],
            "algorithm": row["algorithm"],
            "public_key": row["public_key"],
            "purpose": row["purpose"],
            "status": row["status"],
            "created_at": row["created_at"],
            "activated_at": row["activated_at"],
            "expires_at": row["expires_at"],
            "retired_at": row["retired_at"],
            "revoked_at": row["revoked_at"],
            "revocation_reason": row["revocation_reason"],
            "status_reason": row["status_reason"],
            "updated_at": row["updated_at"],
            "material_deleted": bool(row["material_deleted"]),
        }

    def insert_key_conn(
        self, conn: sqlite3.Connection, *, key_id: str, identity_id: str, provider_id: str,
        provider_type: str, security_level: str, algorithm: str, public_key: str, purpose: str,
        status: str, created_at: int, expires_at: int | None = None, activated_at: int | None = None,
    ) -> dict[str, Any]:
        if status not in KEY_STATUSES:
            raise KeyStoreError("invalid_key_status", "invalid key status")
        if conn.execute("SELECT 1 FROM keys WHERE key_id = ?", (key_id,)).fetchone() is not None:
            raise KeyStoreError("duplicate_key_id", f"key_id already registered: {key_id}")
        if conn.execute("SELECT 1 FROM keys WHERE public_key = ?", (public_key,)).fetchone() is not None:
            raise KeyStoreError("duplicate_public_key", "public key is already registered to another key record")
        if conn.execute("SELECT 1 FROM identities WHERE identity_id = ?", (identity_id,)).fetchone() is None:
            raise KeyStoreError("identity_not_found", f"identity not found: {identity_id}")
        try:
            conn.execute(
                """
                INSERT INTO keys (
                    key_id, identity_id, provider_id, provider_type, security_level, algorithm, public_key,
                    purpose, status, created_at, activated_at, expires_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key_id, identity_id, provider_id, provider_type, security_level, algorithm, public_key,
                    purpose, status, created_at, activated_at, expires_at, created_at,
                ),
            )
        except sqlite3.IntegrityError as exc:
            message = str(exc).lower()
            if "unique" in message and "public_key" in message:
                raise KeyStoreError("duplicate_public_key", "public key is already registered to another key record") from exc
            if "idx_keys_one_active" in message or ("unique" in message and "identity_id" in message):
                raise KeyStoreError("active_key_exists", f"identity {identity_id} already has an active key for purpose {purpose}") from exc
            raise KeyStoreError("key_store_integrity_error", "key registration conflicted with existing records") from exc
        self._journal_row(conn, "KMS_KEY", key_id, "keys", "key_id", created_at)
        row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._key_row(row)

    def get_key_conn(self, conn: sqlite3.Connection, key_id: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._key_row(row) if row is not None else None

    def get_key(self, key_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            return self.get_key_conn(conn, key_id)
        finally:
            conn.close()

    def require_key(self, key_id: str) -> dict[str, Any]:
        key = self.get_key(key_id)
        if key is None:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        return key

    def find_key_by_public_key_conn(self, conn: sqlite3.Connection, public_key: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM keys WHERE public_key = ?", (public_key,)).fetchone()
        return self._key_row(row) if row is not None else None

    def find_key_by_public_key(self, public_key: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            return self.find_key_by_public_key_conn(conn, public_key)
        finally:
            conn.close()

    def list_keys(self, *, identity_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if identity_id is not None:
            clauses.append("identity_id = ?")
            params.append(identity_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(f"SELECT * FROM keys{where} ORDER BY created_at ASC, key_id ASC", params).fetchall()
            return [self._key_row(row) for row in rows]
        finally:
            conn.close()

    def update_key_conn(self, conn: sqlite3.Connection, key_id: str, **fields: Any) -> dict[str, Any]:
        allowed = {
            "status", "activated_at", "expires_at", "retired_at", "revoked_at", "revocation_reason",
            "status_reason", "updated_at", "material_deleted",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise KeyStoreError("invalid_key_update", f"unsupported key field(s): {', '.join(sorted(unknown))}")
        if "status" in fields and fields["status"] not in KEY_STATUSES:
            raise KeyStoreError("invalid_key_status", "invalid key status")
        if "material_deleted" in fields and fields["material_deleted"] not in (0, 1, True, False):
            raise KeyStoreError("invalid_key_update", "material_deleted must be boolean")
        if not fields:
            return self.require_key(key_id)
        assignments = ", ".join(f"{name} = ?" for name in fields)
        params = list(fields.values()) + [key_id]
        try:
            cursor = conn.execute(f"UPDATE keys SET {assignments} WHERE key_id = ?", params)
        except sqlite3.IntegrityError as exc:
            raise KeyStoreError("active_key_exists", "operation would create two active keys for the same identity and purpose") from exc
        if cursor.rowcount != 1:
            raise KeyStoreError("key_not_found", f"key not found in registry: {key_id}")
        journal_time = fields.get("updated_at") if type(fields.get("updated_at")) is int else int(time.time())
        self._journal_row(conn, "KMS_KEY", key_id, "keys", "key_id", journal_time)
        row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._key_row(row)

    def append_status_history_conn(
        self, conn: sqlite3.Connection, *, key_id: str, old_status: str | None, new_status: str,
        reason_code: str | None, actor_identity_id: str | None, operation_ref: str | None, timestamp: int,
    ) -> None:
        conn.execute(
            "INSERT INTO key_status_history (key_id, old_status, new_status, reason_code, actor_identity_id, operation_ref, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (key_id, old_status, new_status, reason_code, actor_identity_id, operation_ref, timestamp),
        )

    def list_status_history(self, key_id: str) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM key_status_history WHERE key_id = ? ORDER BY seq ASC", (key_id,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    # -- rotations ---------------------------------------------------------

    def _rotation_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "rotation_id": row["rotation_id"],
            "identity_id": row["identity_id"],
            "old_key_id": row["old_key_id"],
            "new_key_id": row["new_key_id"],
            "purpose": row["purpose"],
            "status": row["status"],
            "requested_by": row["requested_by"],
            "requested_at": row["requested_at"],
            "authorized_by": row["authorized_by"],
            "authorized_at": row["authorized_at"],
            "activated_at": row["activated_at"],
            "retired_at": row["retired_at"],
            "failed_at": row["failed_at"],
            "reason": row["reason"],
            "failure_reason": row["failure_reason"],
        }

    def insert_rotation_conn(
        self, conn: sqlite3.Connection, *, rotation_id: str, identity_id: str, old_key_id: str,
        new_key_id: str, purpose: str, requested_by: str, requested_at: int, reason: str | None,
    ) -> dict[str, Any]:
        if conn.execute("SELECT 1 FROM key_rotations WHERE rotation_id = ?", (rotation_id,)).fetchone() is not None:
            raise KeyStoreError("rotation_exists", f"rotation already exists: {rotation_id}")
        if conn.execute(
            "SELECT 1 FROM key_rotations WHERE identity_id = ? AND purpose = ? AND (status = 'PENDING' OR status = 'AUTHORIZED')",
            (identity_id, purpose),
        ).fetchone() is not None:
            raise KeyStoreError("rotation_in_progress", f"an open rotation already exists for identity {identity_id} purpose {purpose}")
        try:
            conn.execute(
                """
                INSERT INTO key_rotations (
                    rotation_id, identity_id, old_key_id, new_key_id, purpose, status, requested_by, requested_at, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rotation_id, identity_id, old_key_id, new_key_id, purpose, "PENDING", requested_by, requested_at, reason),
            )
        except sqlite3.IntegrityError as exc:
            raise KeyStoreError("rotation_in_progress", "an open rotation or duplicate replacement key already exists") from exc
        self._journal_row(conn, "KMS_ROTATION", rotation_id, "key_rotations", "rotation_id", requested_at)
        row = conn.execute("SELECT * FROM key_rotations WHERE rotation_id = ?", (rotation_id,)).fetchone()
        return self._rotation_row(row)

    def get_rotation_conn(self, conn: sqlite3.Connection, rotation_id: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM key_rotations WHERE rotation_id = ?", (rotation_id,)).fetchone()
        return self._rotation_row(row) if row is not None else None

    def get_rotation(self, rotation_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            return self.get_rotation_conn(conn, rotation_id)
        finally:
            conn.close()

    def require_rotation(self, rotation_id: str) -> dict[str, Any]:
        rotation = self.get_rotation(rotation_id)
        if rotation is None:
            raise KeyStoreError("rotation_not_found", f"rotation not found: {rotation_id}")
        return rotation

    def update_rotation_conn(self, conn: sqlite3.Connection, rotation_id: str, **fields: Any) -> dict[str, Any]:
        allowed = {"status", "authorized_by", "authorized_at", "activated_at", "retired_at", "failed_at", "failure_reason"}
        unknown = set(fields) - allowed
        if unknown:
            raise KeyStoreError("invalid_rotation_update", f"unsupported rotation field(s): {', '.join(sorted(unknown))}")
        if "status" in fields and fields["status"] not in ROTATION_STATUSES:
            raise KeyStoreError("invalid_rotation_status", "invalid rotation status")
        if not fields:
            return self.require_rotation(rotation_id)
        assignments = ", ".join(f"{name} = ?" for name in fields)
        params = list(fields.values()) + [rotation_id]
        try:
            cursor = conn.execute(f"UPDATE key_rotations SET {assignments} WHERE rotation_id = ?", params)
        except sqlite3.IntegrityError as exc:
            raise KeyStoreError("rotation_in_progress", "rotation update conflicts with an open rotation constraint") from exc
        if cursor.rowcount != 1:
            raise KeyStoreError("rotation_not_found", f"rotation not found: {rotation_id}")
        journal_time = next((fields[name] for name in ("activated_at", "retired_at", "failed_at", "authorized_at") if type(fields.get(name)) is int), int(time.time()))
        self._journal_row(conn, "KMS_ROTATION", rotation_id, "key_rotations", "rotation_id", journal_time)
        row = conn.execute("SELECT * FROM key_rotations WHERE rotation_id = ?", (rotation_id,)).fetchone()
        return self._rotation_row(row)

    def list_rotations(self, *, identity_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if identity_id is None:
                rows = conn.execute("SELECT * FROM key_rotations ORDER BY requested_at ASC, rotation_id ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM key_rotations WHERE identity_id = ? ORDER BY requested_at ASC, rotation_id ASC",
                    (identity_id,),
                ).fetchall()
            return [self._rotation_row(row) for row in rows]
        finally:
            conn.close()
