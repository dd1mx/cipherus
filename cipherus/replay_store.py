"""Persistent replay / duplicate-processing protection for payment intents.

SQLite gives atomic uniqueness constraints and survives process restarts.
Intent IDs and nonces are both globally unique; attempts to reuse either are
rejected. Failed verifications are never recorded, so an attacker cannot burn
a victim's intent ID or nonce with garbage.
"""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .payment_intent import canonical_payload_bytes


@dataclass(frozen=True)
class RecordOutcome:
    recorded: bool
    reason: str | None = None
    message: str = "recorded"


_SCHEMA = """
CREATE TABLE IF NOT EXISTS payment_intents (
    intent_id         TEXT PRIMARY KEY,
    nonce             TEXT NOT NULL UNIQUE,
    invoice_id        TEXT NOT NULL,
    payload_hash      TEXT NOT NULL,
    issuer_public_key TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    recorded_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_intents_invoice
    ON payment_intents (invoice_id);
"""


class IntentStore:
    """SQLite-backed registry of accepted payment intents."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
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

    def record_if_new(self, intent: dict[str, Any], *, recorded_at: int) -> RecordOutcome:
        """Atomically record a verified intent, or report why it is a duplicate."""
        payload_hash = hashlib.sha256(canonical_payload_bytes(intent)).hexdigest()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT intent_id FROM payment_intents WHERE intent_id = ?",
                (intent["intent_id"],),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK")
                return RecordOutcome(False, "duplicate_intent", "intent_id has already been processed")

            same_nonce = conn.execute(
                "SELECT intent_id FROM payment_intents WHERE nonce = ?",
                (intent["nonce"],),
            ).fetchone()
            if same_nonce is not None:
                conn.execute("ROLLBACK")
                return RecordOutcome(
                    False,
                    "duplicate_nonce",
                    "nonce has already been used by another payment intent",
                )

            conn.execute(
                """
                INSERT INTO payment_intents (
                    intent_id, nonce, invoice_id, payload_hash, issuer_public_key,
                    created_at, expires_at, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    intent["intent_id"],
                    intent["nonce"],
                    intent["invoice_id"],
                    payload_hash,
                    intent["issuer_public_key"],
                    intent["created_at"],
                    intent["expires_at"],
                    recorded_at,
                ),
            )
            conn.execute("COMMIT")
            return RecordOutcome(True, None, "recorded")
        except sqlite3.IntegrityError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return self._diagnose_existing(intent)
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _diagnose_existing(self, intent: dict[str, Any]) -> RecordOutcome:
        """Classify a uniqueness conflict after a concurrent insert."""
        with self._connect() as conn:
            by_id = conn.execute(
                "SELECT 1 FROM payment_intents WHERE intent_id = ?", (intent["intent_id"],)
            ).fetchone()
            by_nonce = conn.execute(
                "SELECT 1 FROM payment_intents WHERE nonce = ?", (intent["nonce"],)
            ).fetchone()
        if by_id is not None:
            return RecordOutcome(False, "duplicate_intent", "intent_id has already been processed")
        if by_nonce is not None:
            return RecordOutcome(
                False, "duplicate_nonce", "nonce has already been used by another payment intent"
            )
        return RecordOutcome(False, "duplicate_intent", "intent conflicts with an existing record")

    def get(self, intent_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM payment_intents WHERE intent_id = ?", (intent_id,)
            ).fetchone()
        finally:
            conn.close()
        return dict(row) if row is not None else None

    def count(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS n FROM payment_intents").fetchone()
        finally:
            conn.close()
        return int(row["n"])
