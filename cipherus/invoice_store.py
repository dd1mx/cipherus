"""SQLite persistence for the Invoice Intelligence Layer.

Design notes
------------

* Only derived data is stored: document SHA-256, sanitized metadata, the
  normalized invoice with provenance, verification findings, duplicate matches,
  risk assessment and intent association. Original document bytes and
  extracted full text are **not** stored by default.
* Raw per-field source snippets (``source_text``) are stripped from the
  persisted normalized invoice unless ``store_source_text=True`` is requested.
* ``BEGIN IMMEDIATE`` serializes duplicate-check + insert so two concurrent
  ingestions of the same invoice cannot both be recorded as first occurrences;
  the second one observes the first and is classified as a duplicate.
* Records may carry ``retain_until``; :meth:`InvoiceStore.purge_expired`
  removes expired records and their duplicate links.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .invoice_duplicates import InvoiceCandidate
from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    IntegrityReport,
    append_record_version,
    append_tombstone,
    inspect_record,
    journal_head,
    verify_journal,
)
from .invoice_parser import (
    STATUS_VALID,
    build_invoice_fingerprint,
    invoice_id_key,
    issuer_key,
)

PROCESSING_VERSION = "invoice-intelligence-1.0"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS invoice_records (
    record_id        TEXT PRIMARY KEY,
    document_sha256  TEXT NOT NULL,
    source_format    TEXT NOT NULL,
    filename         TEXT,
    size_bytes       INTEGER,
    page_count       INTEGER,
    metadata_json    TEXT NOT NULL,
    normalized_json  TEXT NOT NULL,
    verification_json TEXT NOT NULL,
    duplicate_json   TEXT NOT NULL,
    risk_json        TEXT NOT NULL,
    match_json       TEXT,
    intent_id        TEXT,
    intent_hash      TEXT,
    parser_version   TEXT NOT NULL,
    processing_version TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    retain_until     INTEGER,
    source_text_stored INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_invoice_records_doc_hash
    ON invoice_records (document_sha256, created_at);
CREATE INDEX IF NOT EXISTS idx_invoice_records_created
    ON invoice_records (created_at, record_id);
CREATE INDEX IF NOT EXISTS idx_invoice_records_intent
    ON invoice_records (intent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_invoice_records_retention
    ON invoice_records (retain_until, created_at);

CREATE TABLE IF NOT EXISTS invoice_duplicate_matches (
    record_id             TEXT NOT NULL,
    reference_record_id   TEXT NOT NULL,
    outcome               TEXT NOT NULL,
    detection_method      TEXT NOT NULL,
    similarity_score      INTEGER NOT NULL,
    matched_fields_json   TEXT NOT NULL,
    explanation           TEXT NOT NULL,
    created_at            INTEGER NOT NULL,
    PRIMARY KEY (record_id, reference_record_id, detection_method)
);

CREATE INDEX IF NOT EXISTS idx_invoice_duplicates_reference
    ON invoice_duplicate_matches (reference_record_id, created_at);
"""


class InvoiceStoreError(ValueError):
    """Structured persistence failure with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _loads(text: str | None) -> Any:
    if text is None:
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise InvoiceStoreError("invoice_integrity_error", "stored invoice JSON is invalid") from exc


def strip_source_text(normalized: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of normalized invoice data without raw text snippets."""
    result = copy.deepcopy(normalized)
    for key, value in result.items():
        if isinstance(value, dict) and "source_text" in value:
            value["source_text"] = None
        if key == "line_items" and isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and "source_text" in item:
                    item["source_text"] = None
        if key == "parse_issues" and isinstance(value, list):
            for issue in value:
                if isinstance(issue, dict):
                    issue.pop("message", None)
    return result


def _valid_stored_value(normalized: dict[str, Any], name: str) -> Any:
    field = normalized.get(name)
    if not isinstance(field, dict):
        return None
    if field.get("validation_status") != STATUS_VALID:
        return None
    return field.get("value")


def candidate_from_stored(record: dict[str, Any]) -> InvoiceCandidate:
    """Rebuild a duplicate-detection candidate from a stored record."""
    normalized = record.get("normalized")
    if not isinstance(normalized, dict):
        raise InvoiceStoreError("invoice_integrity_error", "stored normalized invoice is missing")
    invoice_id = _valid_stored_value(normalized, "invoice_id")
    issuer_name = _valid_stored_value(normalized, "issuer_name")
    currency = _valid_stored_value(normalized, "currency")
    amount_minor = _valid_stored_value(normalized, "amount_minor")
    issue_date = _valid_stored_value(normalized, "issue_date")
    description = _valid_stored_value(normalized, "description")

    class _Stub:
        pass

    stub = _Stub()
    stub.issuer_name_value = issuer_name
    stub.invoice_id_value = invoice_id
    stub.currency_value = currency
    stub.amount_minor_value = amount_minor
    stub.issue_date_value = issue_date
    stub.description_value = description
    return InvoiceCandidate(
        record_id=str(record["record_id"]),
        document_sha256=str(record["document_sha256"]),
        invoice_id=invoice_id,
        invoice_id_key=invoice_id_key(invoice_id),
        issuer_name=issuer_name,
        issuer_key=issuer_key(issuer_name),
        currency=currency,
        amount_minor=amount_minor,
        issue_date=issue_date,
        fingerprint=build_invoice_fingerprint(stub),  # type: ignore[arg-type]
    )


class InvoiceStore:
    """SQLite persistence for invoice intelligence assessments."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA + RECORD_INTEGRITY_SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    @contextmanager
    def atomic(self) -> Iterator[sqlite3.Connection]:
        """Serialize a read-modify-write operation across connections/processes."""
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

    @staticmethod
    def new_record_id() -> str:
        return f"inv_{uuid.uuid4().hex}"

    def _journal(self, conn: sqlite3.Connection, record_id: str, now: int) -> None:
        row = conn.execute("SELECT * FROM invoice_records WHERE record_id = ?", (record_id,)).fetchone()
        if row is None:
            raise InvoiceStoreError("record_not_found", f"invoice record {record_id!r} not found")
        append_record_version(conn, "INVOICE_RECORD", record_id, dict(row), now=now)

    def journal_head(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return journal_head(conn)
        finally:
            conn.close()

    def verify_integrity(self) -> IntegrityReport:
        conn = self._connect()
        try:
            rows = {row["record_id"]: dict(row) for row in conn.execute("SELECT * FROM invoice_records").fetchall()}
            links = {
                f"{row['record_id']}|{row['reference_record_id']}|{row['detection_method']}": dict(row)
                for row in conn.execute("SELECT * FROM invoice_duplicate_matches").fetchall()
            }
            return verify_journal(
                conn,
                record_types=("INVOICE_RECORD", "INVOICE_DUPLICATE_LINK"),
                live_records={"INVOICE_RECORD": rows, "INVOICE_DUPLICATE_LINK": links},
            )
        finally:
            conn.close()

    def inspect_integrity(self, record_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            info = inspect_record(conn, "INVOICE_RECORD", record_id)
            row = conn.execute("SELECT * FROM invoice_records WHERE record_id = ?", (record_id,)).fetchone()
            info["live_record_present"] = row is not None
            return info
        finally:
            conn.close()

    # -- row conversion ---------------------------------------------------

    def _row_to_record(self, conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
        duplicate_rows = conn.execute(
            "SELECT * FROM invoice_duplicate_matches WHERE record_id = ? ORDER BY outcome, reference_record_id",
            (row["record_id"],),
        ).fetchall()
        duplicate_links = [
            {
                "reference_record_id": dup["reference_record_id"],
                "outcome": dup["outcome"],
                "detection_method": dup["detection_method"],
                "similarity_score": dup["similarity_score"],
                "matched_fields": _loads(dup["matched_fields_json"]),
                "explanation": dup["explanation"],
                "created_at": dup["created_at"],
            }
            for dup in duplicate_rows
        ]
        return {
            "record_id": row["record_id"],
            "document_sha256": row["document_sha256"],
            "source_format": row["source_format"],
            "filename": row["filename"],
            "size_bytes": row["size_bytes"],
            "page_count": row["page_count"],
            "metadata": _loads(row["metadata_json"]),
            "normalized": _loads(row["normalized_json"]),
            "verification": _loads(row["verification_json"]),
            "duplicates": _loads(row["duplicate_json"]),
            "duplicate_links": duplicate_links,
            "risk": _loads(row["risk_json"]),
            "match": _loads(row["match_json"]),
            "intent_id": row["intent_id"],
            "intent_hash": row["intent_hash"],
            "parser_version": row["parser_version"],
            "processing_version": row["processing_version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "retain_until": row["retain_until"],
            "source_text_stored": bool(row["source_text_stored"]),
        }

    def get_record_conn(self, conn: sqlite3.Connection, record_id: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM invoice_records WHERE record_id = ?", (record_id,)).fetchone()
        return self._row_to_record(conn, row) if row is not None else None

    def get_record(self, record_id: str) -> dict[str, Any] | None:
        if not isinstance(record_id, str) or not record_id:
            raise InvoiceStoreError("invalid_record_id", "record_id must be a non-empty string")
        conn = self._connect()
        try:
            return self.get_record_conn(conn, record_id)
        finally:
            conn.close()

    def require_record(self, record_id: str) -> dict[str, Any]:
        record = self.get_record(record_id)
        if record is None:
            raise InvoiceStoreError("record_not_found", f"invoice record {record_id!r} not found")
        return record

    def list_records(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or limit < 1:
            raise InvoiceStoreError("invalid_limit", "limit must be a positive integer")
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM invoice_records ORDER BY created_at ASC, record_id ASC LIMIT ?", (limit,)
            ).fetchall()
            return [self._row_to_record(conn, row) for row in rows]
        finally:
            conn.close()

    def find_by_document_hash(self, document_sha256: str) -> list[dict[str, Any]]:
        if not isinstance(document_sha256, str) or not document_sha256:
            raise InvoiceStoreError("invalid_document_hash", "document_sha256 must be a non-empty string")
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT record_id FROM invoice_records WHERE document_sha256 = ? ORDER BY created_at ASC, record_id ASC",
                (document_sha256,),
            ).fetchall()
            records: list[dict[str, Any]] = []
            for row in rows:
                record = self.get_record_conn(conn, row["record_id"])
                if record is not None:
                    records.append(record)
            return records
        finally:
            conn.close()

    def find_by_invoice_id(self, invoice_id: str) -> list[dict[str, Any]]:
        """Find records whose normalized invoice ID matches (case-insensitive normalized key)."""
        target = invoice_id_key(invoice_id)
        if target is None:
            return []
        return [
            record
            for record in self.list_records(limit=100_000)
            if invoice_id_key(_valid_stored_value(record.get("normalized") or {}, "invoice_id")) == target
        ]

    def list_candidates_conn(
        self, conn: sqlite3.Connection, *, exclude_record_id: str | None = None
    ) -> list[InvoiceCandidate]:
        rows = conn.execute(
            "SELECT record_id, document_sha256, normalized_json FROM invoice_records "
            "WHERE (? IS NULL OR record_id != ?) ORDER BY created_at ASC, record_id ASC",
            (exclude_record_id, exclude_record_id),
        ).fetchall()
        candidates: list[InvoiceCandidate] = []
        for row in rows:
            normalized = _loads(row["normalized_json"])
            if not isinstance(normalized, dict):
                raise InvoiceStoreError("invoice_integrity_error", "stored normalized invoice is invalid")
            candidates.append(
                candidate_from_stored(
                    {
                        "record_id": row["record_id"],
                        "document_sha256": row["document_sha256"],
                        "normalized": normalized,
                    }
                )
            )
        return candidates

    # -- writes -----------------------------------------------------------

    def insert_assessment_conn(
        self,
        conn: sqlite3.Connection,
        *,
        record_id: str,
        document_sha256: str,
        source_format: str,
        filename: str | None,
        size_bytes: int | None,
        page_count: int | None,
        metadata: dict[str, Any],
        normalized: dict[str, Any],
        verification: dict[str, Any],
        duplicates: dict[str, Any],
        risk: dict[str, Any],
        match: dict[str, Any] | None,
        intent_id: str | None,
        intent_hash: str | None,
        parser_version: str,
        processing_version: str,
        created_at: int,
        retain_until: int | None,
        source_text_stored: bool,
    ) -> None:
        if not isinstance(record_id, str) or not record_id:
            raise InvoiceStoreError("invalid_record_id", "record_id must be a non-empty string")
        existing = conn.execute("SELECT 1 FROM invoice_records WHERE record_id = ?", (record_id,)).fetchone()
        if existing is not None:
            raise InvoiceStoreError("record_conflict", f"invoice record {record_id!r} already exists")
        conn.execute(
            """
            INSERT INTO invoice_records (
                record_id, document_sha256, source_format, filename, size_bytes, page_count,
                metadata_json, normalized_json, verification_json, duplicate_json, risk_json,
                match_json, intent_id, intent_hash, parser_version, processing_version,
                created_at, updated_at, retain_until, source_text_stored
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record_id,
                document_sha256,
                source_format,
                filename,
                size_bytes,
                page_count,
                _dumps(metadata),
                _dumps(normalized),
                _dumps(verification),
                _dumps(duplicates),
                _dumps(risk),
                _dumps(match) if match is not None else None,
                intent_id,
                intent_hash,
                parser_version,
                processing_version,
                created_at,
                created_at,
                retain_until,
                1 if source_text_stored else 0,
            ),
        )
        matches = duplicates.get("matches") if isinstance(duplicates, dict) else None
        if isinstance(matches, list):
            for item in matches:
                if not isinstance(item, dict):
                    continue
                conn.execute(
                    """
                    INSERT OR IGNORE INTO invoice_duplicate_matches (
                        record_id, reference_record_id, outcome, detection_method,
                        similarity_score, matched_fields_json, explanation, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record_id,
                        str(item.get("reference_record_id")),
                        str(item.get("outcome")),
                        str(item.get("detection_method")),
                        int(item.get("similarity_score", 0)),
                        _dumps(item.get("matched_fields", [])),
                        str(item.get("explanation", "")),
                        created_at,
                    ),
                )
                link_id = f"{record_id}|{str(item.get('reference_record_id'))}|{str(item.get('detection_method'))}"
                link_row = conn.execute(
                    "SELECT * FROM invoice_duplicate_matches WHERE record_id = ? AND reference_record_id = ? AND detection_method = ?",
                    (record_id, str(item.get("reference_record_id")), str(item.get("detection_method"))),
                ).fetchone()
                if link_row is not None:
                    append_record_version(conn, "INVOICE_DUPLICATE_LINK", link_id, dict(link_row), now=created_at)
        self._journal(conn, record_id, created_at)

    def update_assessment_conn(
        self,
        conn: sqlite3.Connection,
        record_id: str,
        *,
        risk: dict[str, Any],
        match: dict[str, Any] | None,
        intent_id: str | None,
        intent_hash: str | None,
        updated_at: int,
    ) -> None:
        cursor = conn.execute(
            "UPDATE invoice_records SET risk_json = ?, match_json = ?, intent_id = ?, intent_hash = ?, updated_at = ? "
            "WHERE record_id = ?",
            (
                _dumps(risk),
                _dumps(match) if match is not None else None,
                intent_id,
                intent_hash,
                updated_at,
                record_id,
            ),
        )
        if cursor.rowcount != 1:
            raise InvoiceStoreError("record_not_found", f"invoice record {record_id!r} not found")
        self._journal(conn, record_id, updated_at)

    def link_intent(
        self,
        record_id: str,
        *,
        intent_id: str | None,
        intent_hash: str | None,
        match_json: dict[str, Any] | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Attach (or detach) a Payment Intent association to a stored record."""
        current = int(time.time()) if now is None else now
        with self.atomic() as conn:
            record = self.get_record_conn(conn, record_id)
            if record is None:
                raise InvoiceStoreError("record_not_found", f"invoice record {record_id!r} not found")
            conn.execute(
                "UPDATE invoice_records SET intent_id = ?, intent_hash = ?, match_json = COALESCE(?, match_json), "
                "updated_at = ? WHERE record_id = ?",
                (
                    intent_id,
                    intent_hash,
                    _dumps(match_json) if match_json is not None else None,
                    current,
                    record_id,
                ),
            )
            self._journal(conn, record_id, current)
            return self.get_record_conn(conn, record_id)  # type: ignore[return-value]

    # -- retention --------------------------------------------------------

    def purge_expired(self, *, now: int | None = None, dry_run: bool = False) -> list[str]:
        """Delete records whose ``retain_until`` is at or before ``now``.

        Returns the list of removed record IDs. Duplicate links pointing at or
        from a removed record are removed as well. Retention is only enforced
        when explicitly requested (or when the record was stored with a
        retention deadline).
        """
        current = int(time.time()) if now is None else now
        if type(current) is not int or current < 0:
            raise InvoiceStoreError("invalid_timestamp", "now must be a non-negative integer")
        if not isinstance(dry_run, bool):
            raise InvoiceStoreError("invalid_arguments", "dry_run must be boolean")
        with self.atomic() as conn:
            rows = conn.execute(
                "SELECT record_id FROM invoice_records WHERE retain_until IS NOT NULL AND retain_until <= ? "
                "ORDER BY created_at ASC, record_id ASC",
                (current,),
            ).fetchall()
            ids = [str(row["record_id"]) for row in rows]
            if dry_run or not ids:
                return ids
            for record_id in ids:
                link_rows = conn.execute(
                    "SELECT * FROM invoice_duplicate_matches WHERE record_id = ? OR reference_record_id = ?",
                    (record_id, record_id),
                ).fetchall()
                for link in link_rows:
                    link_id = f"{link['record_id']}|{link['reference_record_id']}|{link['detection_method']}"
                    append_tombstone(conn, "INVOICE_DUPLICATE_LINK", link_id, now=current)
                conn.execute(
                    "DELETE FROM invoice_duplicate_matches WHERE record_id = ? OR reference_record_id = ?",
                    (record_id, record_id),
                )
                conn.execute("DELETE FROM invoice_records WHERE record_id = ?", (record_id,))
                append_tombstone(conn, "INVOICE_RECORD", record_id, now=current)
            return ids

    def count(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS n FROM invoice_records").fetchone()
            return int(row["n"]) if row is not None else 0
        finally:
            conn.close()
