"""Tamper-evident financial record integrity journal (Milestone 008).

A shared mechanism used by payment, policy/reservation, invoice and fraud
stores. Every security-critical record creation or state transition appends a
canonical integrity envelope inside the same SQLite transaction as the business
write. Envelopes form a per-record version chain (``previous_version_hash``)
and a per-database append-only journal chain (``previous_journal_hash``).

This is *local* hash integrity plus append-only SQLite storage. It detects
in-place row modification, missing/duplicate/reordered journal events and
partial rewrites. It does **not** protect against an attacker who can rewrite
the database together with a fully recomputed journal chain: that requires the
External Trust Anchor checkpoint (see ``trust_anchor.py``) stored outside the
database trust domain.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

RECORD_INTEGRITY_ALGORITHM = "sha256-canonical-json-v1"
RECORD_INTEGRITY_SCHEMA_VERSION = "1"
RECORD_ENVELOPE_DOMAIN = "CIPHERUS-RECORD-INTEGRITY-V1\n"
RECORD_CONTENT_DOMAIN = "CIPHERUS-RECORD-CONTENT-V1\n"
RECORD_JOURNAL_DOMAIN = "CIPHERUS-RECORD-JOURNAL-V1\n"
ZERO_HASH = "0" * 64
_RECORD_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")

RECORD_TYPES = (
    "PAYMENT",
    "TREASURY_POLICY",
    "POLICY_DECISION",
    "BUDGET_RESERVATION",
    "INVOICE_RECORD",
    "INVOICE_DUPLICATE_LINK",
    "FRAUD_ASSESSMENT",
    "FRAUD_MODEL",
    "KMS_PROVIDER",
    "KMS_IDENTITY",
    "KMS_ROLE_ASSIGNMENT",
    "KMS_KEY",
    "KMS_ROTATION",
    "TRUST_CONFIG",
    "RECOVERY_AUTH_REQUEST",
)

RECORD_INTEGRITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS record_integrity_journal (
    seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
    record_type          TEXT NOT NULL,
    record_id            TEXT NOT NULL,
    schema_version       TEXT NOT NULL,
    record_version       INTEGER NOT NULL,
    content_hash         TEXT NOT NULL,
    previous_version_hash TEXT NOT NULL,
    envelope_hash        TEXT NOT NULL,
    integrity_algorithm  TEXT NOT NULL,
    deleted              INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    timestamp            INTEGER NOT NULL,
    previous_journal_hash TEXT NOT NULL,
    journal_hash         TEXT NOT NULL,
    UNIQUE (record_type, record_id, record_version)
);
CREATE INDEX IF NOT EXISTS idx_record_integrity_record
    ON record_integrity_journal (record_type, record_id, record_version);
CREATE INDEX IF NOT EXISTS idx_record_integrity_type
    ON record_integrity_journal (record_type, seq);

CREATE TRIGGER IF NOT EXISTS record_integrity_journal_no_update
BEFORE UPDATE ON record_integrity_journal
BEGIN
    SELECT RAISE(ABORT, 'record integrity journal is append-only');
END;

CREATE TRIGGER IF NOT EXISTS record_integrity_journal_no_delete
BEFORE DELETE ON record_integrity_journal
BEGIN
    SELECT RAISE(ABORT, 'record integrity journal is append-only');
END;
"""


class RecordIntegrityError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class IntegrityReport:
    valid: bool
    checked_types: tuple[str, ...]
    journal_entries: int
    records_checked: int
    head_hash: str
    errors: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_types": list(self.checked_types),
            "journal_entries": self.journal_entries,
            "records_checked": self.records_checked,
            "head_hash": self.head_hash,
            "errors": [dict(error) for error in self.errors],
        }

    def require_valid(self) -> "IntegrityReport":
        if not self.valid:
            first = self.errors[0]["code"] if self.errors else "record_integrity_error"
            raise RecordIntegrityError(first, "record integrity verification failed: " + "; ".join(str(e.get("message", "")) for e in self.errors[:5]))
        return self


def _sanitize_value(value: Any, path: str = "$") -> Any:
    """Convert values to deterministic JSON-safe data without raw floats.

    Monetary amounts must already be integer zatoshis. Non-monetary REAL
    columns (for example fraud feature coverage) are represented as a tagged
    decimal string so canonical serialization never depends on float JSON
    formatting and never stores a floating-point monetary representation.
    """
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise RecordIntegrityError("invalid_content", f"non-finite float at {path}")
        return {"__cipherus_float__": repr(value)}
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise RecordIntegrityError("invalid_content", f"non-string key at {path}")
            result[key] = _sanitize_value(item, f"{path}.{key}")
        return result
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, f"{path}[{index}]") for index, item in enumerate(value)]
    if value is not None and not isinstance(value, (str, int, bool)):
        raise RecordIntegrityError("invalid_content", f"unsupported value type at {path}: {type(value).__name__}")
    return value


def canonical_json(value: Any) -> str:
    sanitized = _sanitize_value(value)
    try:
        return json.dumps(sanitized, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise RecordIntegrityError("invalid_content", f"content is not canonical JSON compatible: {exc}") from exc


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_type_and_id(record_type: str, record_id: str) -> None:
    if not isinstance(record_type, str) or not _RECORD_TYPE_RE.fullmatch(record_type):
        raise RecordIntegrityError("invalid_record_type", "record_type must be uppercase identifier text")
    if not isinstance(record_id, str) or not record_id or len(record_id) > 512:
        raise RecordIntegrityError("invalid_record_id", "record_id must be a non-empty string (max 512 chars)")


def content_hash(record_type: str, content: Mapping[str, Any]) -> str:
    _validate_type_and_id(record_type, "record")
    return _sha256(RECORD_CONTENT_DOMAIN + record_type + "\n" + canonical_json(dict(content)))


def compute_envelope_hash(envelope: Mapping[str, Any]) -> str:
    fields = {
        "record_type": envelope["record_type"],
        "record_id": envelope["record_id"],
        "schema_version": envelope["schema_version"],
        "record_version": envelope["record_version"],
        "content_hash": envelope["content_hash"],
        "previous_version_hash": envelope["previous_version_hash"],
        "integrity_algorithm": envelope["integrity_algorithm"],
        "deleted": int(envelope["deleted"]),
        "created_at": envelope["created_at"],
        "updated_at": envelope["updated_at"],
    }
    return _sha256(RECORD_ENVELOPE_DOMAIN + canonical_json(fields))


def compute_journal_hash(
    *,
    previous_journal_hash: str,
    record_type: str,
    record_id: str,
    record_version: int,
    envelope_hash: str,
    timestamp: int,
) -> str:
    payload = {
        "previous_journal_hash": previous_journal_hash,
        "record_type": record_type,
        "record_id": record_id,
        "record_version": record_version,
        "envelope_hash": envelope_hash,
        "timestamp": timestamp,
    }
    return _sha256(RECORD_JOURNAL_DOMAIN + canonical_json(payload))


def _row_to_dict(row: sqlite3.Row | Sequence[Any], columns: Sequence[str] | None = None) -> dict[str, Any]:
    if isinstance(row, sqlite3.Row):
        return dict(row)
    if columns is None:
        raise RecordIntegrityError("invalid_row", "columns are required for tuple rows")
    return dict(zip(columns, row))


def _journal_schema_present(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'record_integrity_journal'"
    ).fetchone()
    return row is not None


def append_record_version(
    conn: sqlite3.Connection,
    record_type: str,
    record_id: str,
    content: Mapping[str, Any] | None,
    *,
    now: int,
    schema_version: str = RECORD_INTEGRITY_SCHEMA_VERSION,
    deleted: bool = False,
    integrity_algorithm: str = RECORD_INTEGRITY_ALGORITHM,
) -> dict[str, Any]:
    """Append a new integrity version in the caller's open transaction.

    Idempotent for an unchanged content hash: returns the existing latest entry
    without appending. If ``deleted`` is true, ``content`` must be ``None`` and
    the tombstone version records that the business row no longer exists.
    """
    _validate_type_and_id(record_type, record_id)
    if type(now) is not int or now < 0:
        raise RecordIntegrityError("invalid_timestamp", "now must be a non-negative integer")
    if type(deleted) is not bool:
        raise RecordIntegrityError("invalid_deleted_flag", "deleted must be boolean")
    if deleted:
        if content is not None:
            raise RecordIntegrityError("invalid_tombstone", "deleted versions must not carry content")
        record_content_hash = content_hash_for_deleted(record_type, record_id)
    else:
        if not isinstance(content, Mapping):
            raise RecordIntegrityError("invalid_content", "content must be a mapping for a live record")
        record_content_hash = content_hash(record_type, content)

    last = conn.execute(
        "SELECT * FROM record_integrity_journal WHERE record_type = ? AND record_id = ? ORDER BY record_version DESC LIMIT 1",
        (record_type, record_id),
    ).fetchone()
    if last is not None:
        last_dict = _row_to_dict(last)
        if (
            not deleted
            and int(last_dict["deleted"]) == 0
            and last_dict["content_hash"] == record_content_hash
            and last_dict["schema_version"] == schema_version
            and last_dict["integrity_algorithm"] == integrity_algorithm
        ):
            return last_dict
        if deleted and int(last_dict["deleted"]) == 1:
            return last_dict
        record_version = int(last_dict["record_version"]) + 1
        previous_version_hash = last_dict["envelope_hash"]
        created_at = int(last_dict["created_at"])
    else:
        record_version = 1
        previous_version_hash = ZERO_HASH
        created_at = now

    envelope = {
        "record_type": record_type,
        "record_id": record_id,
        "schema_version": schema_version,
        "record_version": record_version,
        "content_hash": record_content_hash,
        "previous_version_hash": previous_version_hash,
        "integrity_algorithm": integrity_algorithm,
        "deleted": 1 if deleted else 0,
        "created_at": created_at,
        "updated_at": now,
    }
    envelope_hash = compute_envelope_hash(envelope)
    last_journal = conn.execute("SELECT journal_hash FROM record_integrity_journal ORDER BY seq DESC LIMIT 1").fetchone()
    previous_journal_hash = last_journal[0] if last_journal is not None else ZERO_HASH
    timestamp = now
    journal_hash = compute_journal_hash(
        previous_journal_hash=previous_journal_hash,
        record_type=record_type,
        record_id=record_id,
        record_version=record_version,
        envelope_hash=envelope_hash,
        timestamp=timestamp,
    )
    conn.execute(
        """
        INSERT INTO record_integrity_journal (
            record_type, record_id, schema_version, record_version, content_hash,
            previous_version_hash, envelope_hash, integrity_algorithm, deleted,
            created_at, updated_at, timestamp, previous_journal_hash, journal_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_type, record_id, schema_version, record_version, record_content_hash,
            previous_version_hash, envelope_hash, integrity_algorithm, 1 if deleted else 0,
            created_at, now, timestamp, previous_journal_hash, journal_hash,
        ),
    )
    seq = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    return {
        "seq": int(seq),
        **envelope,
        "envelope_hash": envelope_hash,
        "timestamp": timestamp,
        "previous_journal_hash": previous_journal_hash,
        "journal_hash": journal_hash,
    }


def content_hash_for_deleted(record_type: str, record_id: str) -> str:
    return _sha256(RECORD_CONTENT_DOMAIN + record_type + "\n" + canonical_json({"record_id": record_id, "deleted": True}))


def append_tombstone(conn: sqlite3.Connection, record_type: str, record_id: str, *, now: int) -> dict[str, Any]:
    return append_record_version(conn, record_type, record_id, None, now=now, deleted=True)


def journal_head(conn: sqlite3.Connection, *, record_type: str | None = None) -> dict[str, Any]:
    if not _journal_schema_present(conn):
        return {"count": 0, "head_hash": ZERO_HASH}
    if record_type is None:
        count_row = conn.execute("SELECT COUNT(*) AS n FROM record_integrity_journal").fetchone()
        last_row = conn.execute("SELECT journal_hash FROM record_integrity_journal ORDER BY seq DESC LIMIT 1").fetchone()
    else:
        count_row = conn.execute(
            "SELECT COUNT(*) AS n FROM record_integrity_journal WHERE record_type = ?", (record_type,)
        ).fetchone()
        last_row = conn.execute(
            "SELECT journal_hash FROM record_integrity_journal WHERE record_type = ? ORDER BY seq DESC LIMIT 1",
            (record_type,),
        ).fetchone()
    return {
        "count": int(count_row[0]) if count_row is not None else 0,
        "head_hash": str(last_row[0]) if last_row is not None else ZERO_HASH,
    }


def journal_hash_at_seq(conn: sqlite3.Connection, seq: int) -> str | None:
    if not _journal_schema_present(conn):
        return None
    if seq == 0:
        return ZERO_HASH
    row = conn.execute("SELECT journal_hash FROM record_integrity_journal WHERE seq = ?", (seq,)).fetchone()
    return str(row[0]) if row is not None else None


def inspect_record(conn: sqlite3.Connection, record_type: str, record_id: str) -> dict[str, Any]:
    _validate_type_and_id(record_type, record_id)
    if not _journal_schema_present(conn):
        return {"record_type": record_type, "record_id": record_id, "found": False, "versions": [], "errors": [{"code": "journal_missing"}]}
    rows = conn.execute(
        "SELECT * FROM record_integrity_journal WHERE record_type = ? AND record_id = ? ORDER BY record_version ASC",
        (record_type, record_id),
    ).fetchall()
    versions = [dict(row) for row in rows]
    errors: list[dict[str, Any]] = []
    previous = ZERO_HASH
    expected_version = 1
    for row in versions:
        if row["record_version"] != expected_version:
            errors.append({"code": "version_gap", "message": f"expected version {expected_version}, found {row['record_version']}"})
        if row["previous_version_hash"] != previous:
            errors.append({"code": "previous_version_mismatch", "message": f"version {row['record_version']} does not link to prior version"})
        if compute_envelope_hash(row) != row["envelope_hash"]:
            errors.append({"code": "envelope_hash_mismatch", "message": f"version {row['record_version']} envelope hash does not match fields"})
        previous = row["envelope_hash"]
        expected_version = row["record_version"] + 1
    return {
        "record_type": record_type,
        "record_id": record_id,
        "found": bool(versions),
        "versions": versions,
        "latest": versions[-1] if versions else None,
        "errors": errors,
        "valid_chain_locally": bool(versions) and not errors,
    }


def current_rows(conn: sqlite3.Connection, table: str) -> dict[str, dict[str, Any]]:
    """Read all rows from ``table`` keyed by its first column (row id)."""
    rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        data = _row_to_dict(row)
        if not data:
            continue
        record_id = str(next(iter(data.values())))
        result[record_id] = data
    return result


def verify_journal(
    conn: sqlite3.Connection,
    *,
    record_types: Sequence[str] | None = None,
    live_records: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
) -> IntegrityReport:
    """Verify the local journal chain and (optionally) current business rows.

    ``live_records`` maps record type -> record id -> canonical content mapping.
    When provided, latest journal entries must match those rows (content hash),
    deleted tombstones must be absent, and every live row must have a journal.
    """
    checked_types = tuple(record_types) if record_types is not None else RECORD_TYPES
    errors: list[dict[str, Any]] = []
    if not _journal_schema_present(conn):
        return IntegrityReport(
            valid=False, checked_types=checked_types, journal_entries=0, records_checked=0, head_hash=ZERO_HASH,
            errors=({"code": "journal_missing", "message": "record_integrity_journal table is missing"},),
        )
    rows = [dict(row) for row in conn.execute("SELECT * FROM record_integrity_journal ORDER BY seq ASC").fetchall()]
    expected_seq = 1
    previous_journal = ZERO_HASH
    last_by_record: dict[tuple[str, str], dict[str, Any]] = {}
    expected_checks = {
        ("schema_version", RECORD_INTEGRITY_SCHEMA_VERSION),
    }
    for row in rows:
        seq = row["seq"]
        if seq != expected_seq:
            errors.append({"code": "journal_sequence_gap", "seq": seq, "message": f"expected journal seq {expected_seq}, found {seq}"})
        if row["previous_journal_hash"] != previous_journal:
            errors.append({"code": "journal_link_mismatch", "seq": seq, "message": "previous_journal_hash does not match prior entry"})
        expected_hash = compute_journal_hash(
            previous_journal_hash=row["previous_journal_hash"],
            record_type=row["record_type"],
            record_id=row["record_id"],
            record_version=row["record_version"],
            envelope_hash=row["envelope_hash"],
            timestamp=row["timestamp"],
        )
        if row["journal_hash"] != expected_hash:
            errors.append({"code": "journal_hash_mismatch", "seq": seq, "message": "journal entry hash does not match content"})
        if compute_envelope_hash(row) != row["envelope_hash"]:
            errors.append({"code": "envelope_hash_mismatch", "seq": seq, "message": "envelope hash does not match envelope fields"})
        if row["integrity_algorithm"] != RECORD_INTEGRITY_ALGORITHM:
            errors.append({"code": "unsupported_algorithm", "seq": seq, "message": "unknown integrity algorithm"})
        if len(row["content_hash"]) != 64 or any(ch not in "0123456789abcdef" for ch in row["content_hash"]):
            errors.append({"code": "malformed_content_hash", "seq": seq, "message": "content hash is not canonical sha256 hex"})
        key = (row["record_type"], row["record_id"])
        previous_entry = last_by_record.get(key)
        if previous_entry is None:
            if row["record_version"] != 1:
                errors.append({"code": "missing_record_version", "record_type": key[0], "record_id": key[1], "seq": seq, "message": "first journal version must be 1"})
            if row["previous_version_hash"] != ZERO_HASH:
                errors.append({"code": "record_chain_start_mismatch", "record_type": key[0], "record_id": key[1], "seq": seq, "message": "first version must link to genesis"})
        else:
            if row["record_version"] != previous_entry["record_version"] + 1:
                errors.append({"code": "record_version_gap", "record_type": key[0], "record_id": key[1], "seq": seq, "message": "record versions must increment by one"})
            if row["previous_version_hash"] != previous_entry["envelope_hash"]:
                errors.append({"code": "record_previous_hash_mismatch", "record_type": key[0], "record_id": key[1], "seq": seq, "message": "previous_version_hash does not match prior envelope"})
        if row["created_at"] > row["updated_at"]:
            errors.append({"code": "invalid_timestamps", "seq": seq, "message": "created_at is after updated_at"})
        previous_journal = row["journal_hash"]
        last_by_record[key] = row
        expected_seq = seq + 1

    records_checked = 0
    if live_records is not None:
        for record_type in checked_types:
            live = live_records.get(record_type, {})
            for record_id, content in live.items():
                records_checked += 1
                latest = last_by_record.get((record_type, record_id))
                if latest is None:
                    errors.append({"code": "missing_integrity_evidence", "record_type": record_type, "record_id": record_id, "message": "live record has no integrity journal entry"})
                    continue
                if int(latest["deleted"]) == 1:
                    errors.append({"code": "deleted_record_present", "record_type": record_type, "record_id": record_id, "message": "tombstoned record is present in live table"})
                    continue
                try:
                    expected_content = content_hash(record_type, content)
                except RecordIntegrityError as exc:
                    errors.append({"code": exc.code, "record_type": record_type, "record_id": record_id, "message": exc.message})
                    continue
                if latest["content_hash"] != expected_content:
                    errors.append({"code": "record_content_mismatch", "record_type": record_type, "record_id": record_id, "message": "live record content does not match its latest integrity version"})
            for (stored_type, stored_id), latest in last_by_record.items():
                if stored_type != record_type:
                    continue
                if stored_id not in live and int(latest["deleted"]) == 0:
                    errors.append({"code": "missing_live_record", "record_type": record_type, "record_id": stored_id, "message": "latest integrity version has no live record"})

    head = rows[-1]["journal_hash"] if rows else ZERO_HASH
    return IntegrityReport(
        valid=not errors,
        checked_types=checked_types,
        journal_entries=len(rows),
        records_checked=records_checked,
        head_hash=head,
        errors=tuple(errors),
    )
