"""Append-only Copilot audit store (M012).

Copilot audit records are operational AI-assistant audit events, never authoritative
financial transaction records. Raw prompts and full private financial context are not
stored by default (``store_prompt_text=False``); events store bounded metadata, IDs,
versions, validation outcomes and hashes. Configurable retention is implemented as
explicit prefix purge with a persisted chain-prefix hash so the retained suffix chain
remains verifiable.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from ..record_integrity import ZERO_HASH
from .schemas import AUDIT_EVENT_SCHEMA
from .security import redact_structure, redact_text

AUDIT_HASH_DOMAIN = b"CIPHERUS-COPILOT-AUDIT-V1\n"
AUDIT_EVENT_ID_DOMAIN = b"CIPHERUS-COPILOT-AUDIT-EVENT-ID-V1\n"
MAX_METADATA_BYTES = 8000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS copilot_sessions (
    session_id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    metadata_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS copilot_audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    session_id TEXT,
    request_id TEXT,
    event_type TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    task_category TEXT,
    provider_id TEXT,
    model_id TEXT,
    model_version TEXT,
    prompt_version TEXT,
    output_schema_version TEXT,
    result_classification TEXT,
    validation_outcome TEXT,
    context_source_ids_json TEXT NOT NULL,
    tool_calls_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS copilot_audit_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_copilot_events_session ON copilot_audit_events(session_id, seq);
CREATE INDEX IF NOT EXISTS idx_copilot_events_request ON copilot_audit_events(request_id, seq);
CREATE TRIGGER IF NOT EXISTS copilot_audit_events_no_update
BEFORE UPDATE ON copilot_audit_events
BEGIN
    SELECT RAISE(ABORT, 'copilot audit events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS copilot_audit_events_no_delete
BEFORE DELETE ON copilot_audit_events
WHEN COALESCE((SELECT value FROM copilot_audit_meta WHERE key = 'prefix_purge_in_progress'), '0') != '1'
BEGIN
    SELECT RAISE(ABORT, 'copilot audit events are append-only');
END;
"""

_EVENT_FIELDS = (
    "event_id", "session_id", "request_id", "event_type", "timestamp", "task_category",
    "provider_id", "model_id", "model_version", "prompt_version", "output_schema_version",
    "result_classification", "validation_outcome", "context_source_ids_json",
    "tool_calls_json", "metadata_json", "previous_event_hash",
)


class AuditError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _bounded_metadata(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:30]:
            if not isinstance(key, str):
                continue
            result[key] = _bounded_metadata(item, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_bounded_metadata(item, depth=depth + 1) for item in list(value)[:30]]
    if isinstance(value, str):
        return redact_text(value, max_length=600)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value), max_length=200)


def _canonical_event_hash(fields: Mapping[str, Any]) -> str:
    payload = {key: fields.get(key) for key in _EVENT_FIELDS}
    return hashlib.sha256(AUDIT_HASH_DOMAIN + _canonical_json(payload).encode("utf-8")).hexdigest()


class CopilotAuditStore:
    """SQLite operational audit for Copilot sessions/requests/tool calls with retention."""

    def __init__(
        self,
        path: str | Path,
        *,
        retention_days: int = 90,
        store_prompt_text: bool = False,
        clock: Callable[[], float] = time.time,
    ):
        if type(retention_days) is not int or not (1 <= retention_days <= 3650):
            raise AuditError("invalid_config", "retention_days must be an integer in 1..3650")
        if not isinstance(store_prompt_text, bool):
            raise AuditError("invalid_config", "store_prompt_text must be boolean")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self.store_prompt_text = store_prompt_text
        self._clock = clock
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise AuditError("invalid_timestamp", "now must be a non-negative integer Unix timestamp")
        return current

    def _prefix_head(self, conn: sqlite3.Connection) -> str:
        row = conn.execute("SELECT value FROM copilot_audit_meta WHERE key = 'prefix_head_hash'").fetchone()
        return str(row["value"]) if row is not None else ZERO_HASH

    @staticmethod
    def _last_event_hash(conn: sqlite3.Connection, prefix_head: str) -> str:
        row = conn.execute("SELECT event_hash FROM copilot_audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        return str(row["event_hash"]) if row is not None else prefix_head

    def _sanitize_json(self, value: Any, name: str) -> str:
        cleaned = redact_structure(_bounded_metadata(value))
        try:
            encoded = _canonical_json(cleaned)
        except (TypeError, ValueError) as exc:
            raise AuditError("invalid_metadata", f"{name} is not serializable") from exc
        if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
            raise AuditError("metadata_too_large", f"{name} exceeds maximum bounded size")
        return encoded

    def _append_event_conn(
        self, conn: sqlite3.Connection, *, event_type: str, session_id: str | None, request_id: str | None,
        timestamp: int, task_category: str | None, provider_id: str | None, model_id: str | None,
        model_version: str | None, prompt_version: str | None, output_schema_version: str | None,
        result_classification: str | None, validation_outcome: str | None,
        context_source_ids: Iterable[str], tool_calls: Iterable[Mapping[str, Any]], metadata: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        prefix_head = self._prefix_head(conn)
        previous = self._last_event_hash(conn, prefix_head)
        context_ids = [str(item)[:128] for item in list(context_source_ids)[:30]]
        calls = [
            {str(key): redact_text(value, max_length=200) if isinstance(value, str) else value
             for key, value in dict(call).items() if isinstance(key, str)}
            for call in list(tool_calls)[:20] if isinstance(call, Mapping)
        ]
        context_json = _canonical_json(context_ids)
        calls_json = _canonical_json(calls)
        metadata_json = self._sanitize_json(metadata or {}, "metadata")
        fields: dict[str, Any] = {
            "session_id": session_id, "request_id": request_id, "event_type": event_type,
            "timestamp": timestamp, "task_category": task_category, "provider_id": provider_id,
            "model_id": model_id, "model_version": model_version, "prompt_version": prompt_version,
            "output_schema_version": output_schema_version, "result_classification": result_classification,
            "validation_outcome": validation_outcome, "context_source_ids_json": context_json,
            "tool_calls_json": calls_json, "metadata_json": metadata_json, "previous_event_hash": previous,
        }
        seed = hashlib.sha256(AUDIT_EVENT_ID_DOMAIN + _canonical_json({
            **fields, "seq_seed": secrets.token_hex(8),
        }).encode("utf-8")).hexdigest()
        event_id = "cev_" + seed[:24]
        fields["event_id"] = event_id
        event_hash = _canonical_event_hash(fields)
        conn.execute(
            "INSERT INTO copilot_audit_events (event_id, session_id, request_id, event_type, timestamp, task_category, "
            "provider_id, model_id, model_version, prompt_version, output_schema_version, result_classification, "
            "validation_outcome, context_source_ids_json, tool_calls_json, metadata_json, previous_event_hash, event_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event_id, session_id, request_id, event_type, timestamp, task_category, provider_id, model_id,
                model_version, prompt_version, output_schema_version, result_classification, validation_outcome,
                context_json, calls_json, metadata_json, previous, event_hash,
            ),
        )
        if session_id is not None:
            conn.execute("UPDATE copilot_sessions SET updated_at = ? WHERE session_id = ?", (timestamp, session_id))
        return {
            "audit_event_schema": AUDIT_EVENT_SCHEMA,
            "event_id": event_id,
            "session_id": session_id,
            "request_id": request_id,
            "event_type": event_type,
            "timestamp": timestamp,
            "event_hash": event_hash,
            "previous_event_hash": previous,
        }

    def create_session(self, *, metadata: Mapping[str, Any] | None = None, now: int | None = None, session_id: str | None = None) -> dict[str, Any]:
        current = self._now(now)
        if session_id is None:
            session_id = "cs_" + secrets.token_hex(12)
        if not isinstance(session_id, str) or not session_id or len(session_id) > 128 or any(ord(ch) < 33 for ch in session_id):
            raise AuditError("invalid_session_id", "session_id must be a printable non-empty string up to 128 characters")
        metadata_json = self._sanitize_json(metadata or {}, "session metadata")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM copilot_sessions WHERE session_id = ?", (session_id,)).fetchone() is not None:
                conn.execute("ROLLBACK")
                raise AuditError("session_exists", f"session {session_id!r} already exists")
            conn.execute(
                "INSERT INTO copilot_sessions (session_id, created_at, updated_at, metadata_json) VALUES (?, ?, ?, ?)",
                (session_id, current, current, metadata_json),
            )
            event = self._append_event_conn(
                conn, event_type="session_created", session_id=session_id, request_id=None, timestamp=current,
                task_category=None, provider_id=None, model_id=None, model_version=None, prompt_version=None,
                output_schema_version=None, result_classification="OK", validation_outcome=None,
                context_source_ids=(), tool_calls=(), metadata={"session_id": session_id},
            )
            conn.execute("COMMIT")
        except AuditError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        except sqlite3.IntegrityError as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise AuditError("session_exists", f"session {session_id!r} already exists") from exc
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        return {"session_id": session_id, "created_at": current, "updated_at": current, "audit_event_id": event["event_id"], "secrets_included": False}

    def session_exists(self, session_id: str) -> bool:
        conn = self._connect()
        try:
            return conn.execute("SELECT 1 FROM copilot_sessions WHERE session_id = ?", (session_id,)).fetchone() is not None
        finally:
            conn.close()

    def append_event(
        self, event_type: str, *, session_id: str | None = None, request_id: str | None = None,
        now: int | None = None, task_category: str | None = None, provider_id: str | None = None,
        model_id: str | None = None, model_version: str | None = None, prompt_version: str | None = None,
        output_schema_version: str | None = None, result_classification: str | None = None,
        validation_outcome: str | None = None, context_source_ids: Iterable[str] = (),
        tool_calls: Iterable[Mapping[str, Any]] = (), metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(event_type, str) or not event_type or len(event_type) > 64 or any(ord(ch) < 32 for ch in event_type):
            raise AuditError("invalid_event_type", "event_type must be a short printable string")
        current = self._now(now)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if session_id is not None:
                if not isinstance(session_id, str) or conn.execute("SELECT 1 FROM copilot_sessions WHERE session_id = ?", (session_id,)).fetchone() is None:
                    conn.execute("ROLLBACK")
                    raise AuditError("session_not_found", f"session {session_id!r} does not exist")
            event = self._append_event_conn(
                conn, event_type=event_type, session_id=session_id, request_id=request_id, timestamp=current,
                task_category=task_category, provider_id=provider_id, model_id=model_id,
                model_version=model_version, prompt_version=prompt_version,
                output_schema_version=output_schema_version, result_classification=result_classification,
                validation_outcome=validation_outcome, context_source_ids=context_source_ids,
                tool_calls=tool_calls, metadata=metadata,
            )
            conn.execute("COMMIT")
            return event
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["context_source_ids"] = json.loads(item.pop("context_source_ids_json"))
        item["tool_calls"] = json.loads(item.pop("tool_calls_json"))
        item["metadata"] = json.loads(item.pop("metadata_json"))
        return item

    def list_events(self, *, session_id: str | None = None, request_id: str | None = None, event_type: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or not (1 <= limit <= 500):
            raise AuditError("invalid_limit", "limit must be an integer in 1..500")
        clauses: list[str] = []
        params: list[Any] = []
        for name, value in (("session_id", session_id), ("request_id", request_id), ("event_type", event_type)):
            if value is not None:
                clauses.append(f"{name} = ?")
                params.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM copilot_audit_events{where} ORDER BY seq DESC LIMIT ?", params + [limit]
            ).fetchall()
            return [self._row_to_event(row) for row in reversed(rows)]
        finally:
            conn.close()

    def session_history(self, session_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        if type(limit) is not int or not (1 <= limit <= 200):
            raise AuditError("invalid_limit", "limit must be an integer in 1..200")
        if not self.session_exists(session_id):
            raise AuditError("session_not_found", f"session {session_id!r} does not exist")
        events = self.list_events(session_id=session_id, event_type="request_completed", limit=limit)
        history: list[dict[str, Any]] = []
        for event in events:
            meta = event.get("metadata") if isinstance(event.get("metadata"), Mapping) else {}
            history.append({
                "request_id": event.get("request_id"),
                "timestamp": event.get("timestamp"),
                "task_category": event.get("task_category"),
                "provider_id": event.get("provider_id"),
                "provider_type": meta.get("provider_type"),
                "provider_class": meta.get("provider_class"),
                "model_id": event.get("model_id"),
                "prompt_version": event.get("prompt_version"),
                "output_schema_version": event.get("output_schema_version"),
                "result_classification": event.get("result_classification"),
                "data_classification": meta.get("data_classification"),
                "validation_outcome": event.get("validation_outcome"),
                "grounding_outcome": meta.get("grounding_outcome"),
                "latency_ms": meta.get("latency_ms"),
                "usage_available": meta.get("usage_available"),
                "failure_category": meta.get("failure_category"),
                "status": meta.get("status"),
                "turn_summary": meta.get("turn_summary") if isinstance(meta.get("turn_summary"), Mapping) else {},
                "context_source_ids": event.get("context_source_ids", []),
                "tool_calls": event.get("tool_calls", []),
            })
        return history

    def verify_chain(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            prefix_head = self._prefix_head(conn)
            rows = conn.execute("SELECT * FROM copilot_audit_events ORDER BY seq ASC").fetchall()
            previous = prefix_head
            errors: list[dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                if item["previous_event_hash"] != previous:
                    errors.append({"code": "audit_link_mismatch", "seq": item["seq"], "event_id": item["event_id"]})
                expected = _canonical_event_hash(item)
                if expected != item["event_hash"]:
                    errors.append({"code": "audit_hash_mismatch", "seq": item["seq"], "event_id": item["event_id"]})
                previous = item["event_hash"]
            return {
                "valid": not errors,
                "event_count": len(rows),
                "head_hash": previous,
                "prefix_hash": prefix_head,
                "errors": errors,
            }
        finally:
            conn.close()

    def purge_before(self, cutoff: int, *, now: int | None = None) -> dict[str, Any]:
        """Explicit retention purge of the oldest prefix; retained suffix remains hash-chain verifiable."""
        if type(cutoff) is not int or cutoff < 0:
            raise AuditError("invalid_cutoff", "cutoff must be a non-negative integer Unix timestamp")
        current = self._now(now)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute("SELECT seq, event_hash FROM copilot_audit_events WHERE timestamp < ? ORDER BY seq ASC", (cutoff,)).fetchall()
            if not rows:
                conn.execute("COMMIT")
                return {"purged": 0, "cutoff": cutoff, "checked_at": current, "retained_prefix_hash": self._prefix_head(conn)}
            max_seq = int(rows[-1]["seq"])
            new_prefix = str(rows[-1]["event_hash"])
            conn.execute("INSERT OR REPLACE INTO copilot_audit_meta (key, value) VALUES ('prefix_purge_in_progress', '1')")
            conn.execute("DELETE FROM copilot_audit_events WHERE seq <= ?", (max_seq,))
            conn.execute("INSERT OR REPLACE INTO copilot_audit_meta (key, value) VALUES ('prefix_head_hash', ?)", (new_prefix,))
            conn.execute("INSERT OR REPLACE INTO copilot_audit_meta (key, value) VALUES ('prefix_purge_in_progress', '0')")
            self._append_event_conn(
                conn, event_type="audit_retention_purged", session_id=None, request_id=None, timestamp=current,
                task_category=None, provider_id=None, model_id=None, model_version=None, prompt_version=None,
                output_schema_version=None, result_classification="OK", validation_outcome=None,
                context_source_ids=(), tool_calls=(), metadata={"purged_events": len(rows), "cutoff": cutoff},
            )
            conn.execute("COMMIT")
            return {"purged": len(rows), "cutoff": cutoff, "checked_at": current, "retained_prefix_hash": new_prefix}
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def retention_status(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        cutoff = current - self.retention_days * 86400
        conn = self._connect()
        try:
            total = int(conn.execute("SELECT COUNT(*) AS n FROM copilot_audit_events").fetchone()["n"])
            eligible = int(conn.execute("SELECT COUNT(*) AS n FROM copilot_audit_events WHERE timestamp < ?", (cutoff,)).fetchone()["n"])
            oldest_row = conn.execute("SELECT MIN(timestamp) AS ts FROM copilot_audit_events").fetchone()
            sessions = int(conn.execute("SELECT COUNT(*) AS n FROM copilot_sessions").fetchone()["n"])
            return {
                "retention_days": self.retention_days,
                "store_prompt_text": self.store_prompt_text,
                "checked_at": current,
                "cutoff": cutoff,
                "event_count": total,
                "eligible_for_purge": eligible,
                "oldest_event_at": oldest_row["ts"] if oldest_row is not None else None,
                "session_count": sessions,
            }
        finally:
            conn.close()

    def enforce_retention(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        cutoff = current - self.retention_days * 86400
        return self.purge_before(cutoff, now=current)

    def status(self, *, now: int | None = None) -> dict[str, Any]:
        result = self.retention_status(now=now)
        chain = self.verify_chain()
        result["chain_valid"] = chain["valid"]
        result["chain_event_count"] = chain["event_count"]
        result["secrets_included"] = False
        return result
