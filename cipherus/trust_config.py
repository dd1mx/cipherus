"""Versioned security/trust configuration store (Milestone 009).

Administrative trust configuration changes are explicit, audited and recorded in
the same versioned record-integrity journal as financial records (record type
``TRUST_CONFIG``). Configuration must not contain secrets (passphrases, tokens,
private keys); such fields are rejected. A configured ``TrustGate`` is required
before any change (``trust.configure`` operation).

This store is local metadata; it is anchored by the external trust anchor
checkpoint via the ``config`` journal head when included in the runtime's
anchored store map, and its own callers/checkpoints verify it.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    IntegrityReport,
    append_record_version,
    canonical_json,
    inspect_record,
    journal_head,
    verify_journal,
)

_FORBIDDEN_KEY_FRAGMENTS = ("passphrase", "password", "secret", "token", "private_key", "seed", "credential")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS trust_config (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    config_json TEXT NOT NULL,
    version     INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    reason      TEXT NOT NULL
);
""" + RECORD_INTEGRITY_SCHEMA


class TrustConfigError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _check_no_secret_keys(value: Any, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TrustConfigError("invalid_config", f"config key at {path} must be a string")
            lowered = key.lower()
            if any(fragment in lowered for fragment in _FORBIDDEN_KEY_FRAGMENTS):
                raise TrustConfigError("secret_in_config_rejected", f"trust configuration must not contain secret field {path}.{key}")
            _check_no_secret_keys(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check_no_secret_keys(item, f"{path}[{index}]")


class TrustConfigStore:
    """SQLite-backed versioned trust/security configuration (no secrets)."""

    def __init__(self, path: str | Path, *, trust_gate: Any = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._trust_gate = trust_gate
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

    def set_trust_gate(self, gate: Any) -> None:
        self._trust_gate = gate

    def _require_gate(self, operation: str = "trust.configure") -> None:
        from .security_runtime import runtime_operation_guard

        try:
            runtime_operation_guard(self._trust_gate, operation)
        except Exception as exc:
            code = getattr(exc, "code", "trust_verification_required")
            message = getattr(exc, "message", str(exc))
            raise TrustConfigError(code, message) from exc

    def current(self) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM trust_config WHERE id = 1").fetchone()
            if row is None:
                return None
            return {
                "version": int(row["version"]),
                "updated_at": int(row["updated_at"]),
                "actor": row["actor"],
                "reason": row["reason"],
                "config": json.loads(row["config_json"]),
            }
        finally:
            conn.close()

    def set_config(self, config: Mapping[str, Any], *, actor: str, reason: str, now: int) -> dict[str, Any]:
        if not isinstance(config, Mapping):
            raise TrustConfigError("invalid_config", "config must be a mapping")
        _check_no_secret_keys(config)
        if not isinstance(actor, str) or not actor:
            raise TrustConfigError("actor_required", "an authenticated actor identity is required for trust configuration changes")
        if not isinstance(reason, str) or not reason.strip():
            raise TrustConfigError("reason_required", "a non-empty reason is required for trust configuration changes")
        if type(now) is not int or now < 0:
            raise TrustConfigError("invalid_timestamp", "now must be a non-negative integer")
        self._require_gate("trust.configure")
        try:
            encoded = canonical_json(dict(config))
        except Exception as exc:  # noqa: BLE001
            raise TrustConfigError("invalid_config", f"config is not canonical JSON compatible: {type(exc).__name__}") from exc
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM trust_config WHERE id = 1").fetchone()
            version = (int(row["version"]) + 1) if row is not None else 1
            if row is None:
                conn.execute(
                    "INSERT INTO trust_config (id, config_json, version, updated_at, actor, reason) VALUES (1, ?, ?, ?, ?, ?)",
                    (encoded, version, now, actor, reason.strip()),
                )
            else:
                conn.execute(
                    "UPDATE trust_config SET config_json = ?, version = ?, updated_at = ?, actor = ?, reason = ? WHERE id = 1",
                    (encoded, version, now, actor, reason.strip()),
                )
            live = conn.execute("SELECT * FROM trust_config WHERE id = 1").fetchone()
            append_record_version(conn, "TRUST_CONFIG", "active", dict(live), now=now)
            conn.execute("COMMIT")
            return {
                "version": version, "updated_at": now, "actor": actor, "reason": reason.strip(), "config": dict(config),
            }
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def journal_head(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return journal_head(conn)
        finally:
            conn.close()

    def verify_integrity(self) -> IntegrityReport:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM trust_config WHERE id = 1").fetchone()
            live = {"active": dict(row)} if row is not None else {}
            return verify_journal(
                conn, record_types=("TRUST_CONFIG",), live_records={"TRUST_CONFIG": live}
            )
        finally:
            conn.close()

    def inspect_integrity(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return inspect_record(conn, "TRUST_CONFIG", "active")
        finally:
            conn.close()
