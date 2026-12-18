"""Trust-state machine, fail-closed operation gate and auditable recovery (Milestone 008).

States: NORMAL, DEGRADED, TRUST_VERIFICATION_REQUIRED, QUARANTINED,
RECOVERY_PENDING, RECOVERED. Reads/audit inspection remain available in every
state; new payments, policy changes and key administration are blocked unless
the state is NORMAL. Recovery requires an explicitly authorized administrator,
a non-empty reason, a trusted checkpoint reference and is recorded in an
append-only hash-chained recovery log. Nothing is automatically repaired or
rewritten.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from .record_integrity import ZERO_HASH

STATE_NORMAL = "NORMAL"
STATE_DEGRADED = "DEGRADED"
STATE_TRUST_VERIFICATION_REQUIRED = "TRUST_VERIFICATION_REQUIRED"
STATE_QUARANTINED = "QUARANTINED"
STATE_RECOVERY_PENDING = "RECOVERY_PENDING"
STATE_RECOVERED = "RECOVERED"
STATES = (
    STATE_NORMAL,
    STATE_DEGRADED,
    STATE_TRUST_VERIFICATION_REQUIRED,
    STATE_QUARANTINED,
    STATE_RECOVERY_PENDING,
    STATE_RECOVERED,
)
RECOVERY_HASH_DOMAIN = b"CIPHERUS-TRUST-RECOVERY-V1\n"

READ_ONLY_OPERATIONS = frozenset({"read", "audit", "trust.verify", "recovery.status", "payment.reconcile"})
_RECOVERY_BEGIN = "recovery.begin"
_RECOVERY_COMPLETE = "recovery.complete"
_RECOVERY_RESUME = "recovery.resume"

_ALLOWED_BY_STATE: dict[str, frozenset[str]] = {
    STATE_NORMAL: frozenset({"*"}),
    STATE_DEGRADED: READ_ONLY_OPERATIONS | frozenset({_RECOVERY_BEGIN}),
    STATE_TRUST_VERIFICATION_REQUIRED: READ_ONLY_OPERATIONS | frozenset({_RECOVERY_BEGIN}),
    STATE_QUARANTINED: READ_ONLY_OPERATIONS | frozenset({_RECOVERY_BEGIN}),
    STATE_RECOVERY_PENDING: READ_ONLY_OPERATIONS | frozenset({_RECOVERY_COMPLETE}),
    STATE_RECOVERED: READ_ONLY_OPERATIONS | frozenset({_RECOVERY_RESUME}),
}

STATE_OPERATION_POLICY: dict[str, dict[str, bool]] = {
    state: {
        "read_only_audit": True,
        "new_payments": state == STATE_NORMAL,
        "policy_changes": state == STATE_NORMAL,
        "key_administration": state == STATE_NORMAL,
        "key_signing": state == STATE_NORMAL,
        "recovery_begin": _RECOVERY_BEGIN in ops,
        "recovery_complete": _RECOVERY_COMPLETE in ops,
        "recovery_resume": _RECOVERY_RESUME in ops,
    }
    for state, ops in _ALLOWED_BY_STATE.items()
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS trust_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL,
    checkpoint_id TEXT,
    checkpoint_sequence INTEGER,
    previous_state TEXT,
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL,
    reason TEXT
);
CREATE TABLE IF NOT EXISTS trust_recovery_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    previous_state TEXT NOT NULL,
    new_state TEXT NOT NULL,
    checkpoint_id TEXT,
    affected_records_json TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS trust_recovery_events_no_update
BEFORE UPDATE ON trust_recovery_events
BEGIN
    SELECT RAISE(ABORT, 'trust recovery evidence is append-only');
END;
CREATE TRIGGER IF NOT EXISTS trust_recovery_events_no_delete
BEFORE DELETE ON trust_recovery_events
BEGIN
    SELECT RAISE(ABORT, 'trust recovery evidence is append-only');
END;
"""


class TrustError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _event_hash(event: dict[str, Any]) -> str:
    payload = {
        "seq": event["seq"],
        "timestamp": event["timestamp"],
        "actor": event["actor"],
        "reason": event["reason"],
        "previous_state": event["previous_state"],
        "new_state": event["new_state"],
        "checkpoint_id": event["checkpoint_id"],
        "affected_records": event["affected_records"],
        "previous_event_hash": event["previous_event_hash"],
    }
    return hashlib.sha256(RECOVERY_HASH_DOMAIN + _canonical(payload).encode("utf-8")).hexdigest()


class TrustStateManager:
    """Persistent trust state + append-only recovery evidence in a small SQLite DB."""

    def __init__(self, path: str | Path, *, allowed_admins: Iterable[str] = ("admin-primary",)):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        admins = tuple(allowed_admins)
        if not admins or any(not isinstance(item, str) or not item for item in admins):
            raise TrustError("invalid_config", "allowed_admins must contain at least one admin identity")
        self.allowed_admins = frozenset(admins)
        self._required_authorization_token: Any = None
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA)
            row = conn.execute("SELECT * FROM trust_state WHERE id = 1").fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO trust_state (id, state, checkpoint_id, checkpoint_sequence, previous_state, updated_at, updated_by, reason) "
                    "VALUES (1, ?, NULL, NULL, NULL, ?, ?, ?)",
                    (STATE_NORMAL, int(time.time()), "system:init", "initial trust state"),
                )
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _current_row(self, conn: sqlite3.Connection) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM trust_state WHERE id = 1").fetchone()
        if row is None:  # pragma: no cover - schema initialization guarantees this
            raise TrustError("trust_state_corrupt", "trust state row is missing")
        return row

    def enable_authenticated_recovery(self) -> Any:
        """Require an authenticated authorization-service token for admin transitions."""
        if self._required_authorization_token is None:
            self._required_authorization_token = object()
        return self._required_authorization_token

    def disable_authenticated_recovery(self) -> None:
        self._required_authorization_token = None

    def authorization_token_if_required(self) -> Any:
        return self._required_authorization_token

    def _check_authorization_token(self, token: Any) -> None:
        required = self._required_authorization_token
        if required is not None and token is not required:
            raise TrustError(
                "authenticated_recovery_required",
                "this trust state requires an authenticated, replay-protected administrative recovery request",
            )

    def current(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            row = self._current_row(conn)
            return {
                "state": row["state"],
                "checkpoint_id": row["checkpoint_id"],
                "checkpoint_sequence": row["checkpoint_sequence"],
                "previous_state": row["previous_state"],
                "updated_at": row["updated_at"],
                "updated_by": row["updated_by"],
                "reason": row["reason"],
            }
        finally:
            conn.close()

    def state(self) -> str:
        return str(self.current()["state"])

    def _require_admin(self, actor: Any, reason: Any) -> tuple[str, str]:
        if not isinstance(actor, str) or actor not in self.allowed_admins:
            raise TrustError("recovery_not_authorized", "recovery requires an explicitly authorized administrator")
        if not isinstance(reason, str) or not reason.strip():
            raise TrustError("reason_required", "a non-empty reason is required for a trust-state transition")
        if len(reason.strip()) > 500:
            raise TrustError("invalid_reason", "reason is too long")
        return actor, reason.strip()

    def _append_event(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        reason: str,
        previous_state: str,
        new_state: str,
        checkpoint_id: str | None,
        affected_records: Iterable[str],
        now: int,
    ) -> dict[str, Any]:
        last = conn.execute("SELECT seq, event_hash FROM trust_recovery_events ORDER BY seq DESC LIMIT 1").fetchone()
        seq = int(last["seq"]) + 1 if last is not None else 1
        prev_hash = str(last["event_hash"]) if last is not None else ZERO_HASH
        records = sorted({str(item) for item in affected_records if isinstance(item, str) and item})
        event = {
            "seq": seq,
            "timestamp": now,
            "actor": actor,
            "reason": reason,
            "previous_state": previous_state,
            "new_state": new_state,
            "checkpoint_id": checkpoint_id,
            "affected_records": records,
            "previous_event_hash": prev_hash,
        }
        event["event_hash"] = _event_hash(event)
        conn.execute(
            "INSERT INTO trust_recovery_events (timestamp, actor, reason, previous_state, new_state, checkpoint_id, "
            "affected_records_json, previous_event_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                now, actor, reason, previous_state, new_state, checkpoint_id, _canonical(records),
                prev_hash, event["event_hash"],
            ),
        )
        return event

    def _transition(
        self,
        new_state: str,
        *,
        actor: str,
        reason: str,
        now: int | None,
        checkpoint_id: str | None = None,
        checkpoint_sequence: int | None = None,
        affected_records: Iterable[str] = (),
        update_state_row: bool = True,
    ) -> dict[str, Any]:
        current_time = int(time.time()) if now is None else now
        if type(current_time) is not int or current_time < 0:
            raise TrustError("invalid_timestamp", "now must be a non-negative integer")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._current_row(conn)
            previous_state = str(row["state"])
            event = self._append_event(
                conn,
                actor=actor,
                reason=reason,
                previous_state=previous_state,
                new_state=new_state,
                checkpoint_id=checkpoint_id,
                affected_records=affected_records,
                now=current_time,
            )
            if update_state_row:
                conn.execute(
                    "UPDATE trust_state SET state = ?, checkpoint_id = ?, checkpoint_sequence = ?, previous_state = ?, updated_at = ?, updated_by = ?, reason = ? WHERE id = 1",
                    (
                        new_state,
                        checkpoint_id if checkpoint_id is not None else row["checkpoint_id"],
                        checkpoint_sequence if checkpoint_sequence is not None else row["checkpoint_sequence"],
                        previous_state,
                        current_time,
                        actor,
                        reason,
                    ),
                )
            conn.execute("COMMIT")
            return {"previous_state": previous_state, "new_state": new_state, "event": event, "state": self.current()}
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def record_trust_failure(self, outcome: str, message: str, *, now: int | None = None) -> dict[str, Any]:
        """Atomically degrade/quarantine when verification does not yield TRUSTED."""
        if not isinstance(outcome, str) or not outcome:
            raise TrustError("invalid_outcome", "outcome must be a non-empty string")
        if outcome == "TRUSTED":
            return {"previous_state": self.state(), "new_state": self.state(), "changed": False}
        target = STATE_TRUST_VERIFICATION_REQUIRED if outcome == "ANCHOR_UNAVAILABLE" else STATE_QUARANTINED
        current_time = int(time.time()) if now is None else now
        if type(current_time) is not int or current_time < 0:
            raise TrustError("invalid_timestamp", "now must be a non-negative integer")
        reason = f"trust verification failure: {outcome}: {str(message)[:400]}"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._current_row(conn)
            previous_state = str(row["state"])
            # Never downgrade quarantine/recovery to a weaker state on a concurrent failure.
            if previous_state in (STATE_QUARANTINED, STATE_RECOVERY_PENDING) and target != STATE_QUARANTINED:
                conn.execute("ROLLBACK")
                return {"previous_state": previous_state, "new_state": previous_state, "changed": False}
            if previous_state == target:
                conn.execute("ROLLBACK")
                return {"previous_state": previous_state, "new_state": previous_state, "changed": False}
            event = self._append_event(
                conn,
                actor="system:trust-check",
                reason=reason,
                previous_state=previous_state,
                new_state=target,
                checkpoint_id=None,
                affected_records=(),
                now=current_time,
            )
            conn.execute(
                "UPDATE trust_state SET state = ?, previous_state = ?, updated_at = ?, updated_by = ?, reason = ? WHERE id = 1",
                (target, previous_state, current_time, "system:trust-check", reason),
            )
            conn.execute("COMMIT")
            return {
                "previous_state": previous_state,
                "new_state": target,
                "changed": previous_state != target,
                "event": event,
                "state": self.current(),
            }
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def observe_trusted_checkpoint(self, checkpoint_id: str, checkpoint_sequence: int, *, now: int | None = None) -> dict[str, Any]:
        """Remember the latest verified checkpoint high-water mark (does not change trust state)."""
        if not isinstance(checkpoint_id, str) or not checkpoint_id:
            raise TrustError("checkpoint_reference_required", "checkpoint_id is required")
        if type(checkpoint_sequence) is not int or checkpoint_sequence < 1:
            raise TrustError("invalid_checkpoint_sequence", "checkpoint_sequence must be a positive integer")
        current_time = int(time.time()) if now is None else now
        if type(current_time) is not int or current_time < 0:
            raise TrustError("invalid_timestamp", "now must be a non-negative integer")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._current_row(conn)
            previous_sequence = row["checkpoint_sequence"]
            if previous_sequence is not None and checkpoint_sequence < previous_sequence:
                conn.execute("ROLLBACK")
                raise TrustError("checkpoint_regression", "observed checkpoint is older than the remembered trusted checkpoint")
            state = str(row["state"])
            if previous_sequence == checkpoint_sequence and row["checkpoint_id"] == checkpoint_id:
                conn.execute("ROLLBACK")
                return {"state": state, "checkpoint_id": checkpoint_id, "checkpoint_sequence": checkpoint_sequence, "changed": False}
            event = self._append_event(
                conn, actor="system:trust-check", reason="trusted checkpoint observed", previous_state=state,
                new_state=state, checkpoint_id=checkpoint_id, affected_records=(), now=current_time,
            )
            conn.execute(
                "UPDATE trust_state SET checkpoint_id = ?, checkpoint_sequence = ?, updated_at = ?, updated_by = ?, reason = ? WHERE id = 1",
                (checkpoint_id, checkpoint_sequence, current_time, "system:trust-check", "trusted checkpoint observed"),
            )
            conn.execute("COMMIT")
            return {"state": state, "checkpoint_id": checkpoint_id, "checkpoint_sequence": checkpoint_sequence, "changed": True, "event": event}
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def degrade(self, actor: str, reason: str, *, affected_records: Iterable[str] = (), now: int | None = None, authorization_token: Any = None) -> dict[str, Any]:
        self._check_authorization_token(authorization_token)
        actor, reason = self._require_admin(actor, reason)
        current = self.state()
        if current not in (STATE_NORMAL, STATE_RECOVERED):
            raise TrustError("invalid_transition", f"cannot degrade from trust state {current}")
        return self._transition(STATE_DEGRADED, actor=actor, reason=reason, now=now, affected_records=affected_records)

    def begin_recovery(
        self,
        actor: str,
        reason: str,
        *,
        checkpoint_id: str,
        checkpoint_sequence: int | None = None,
        affected_records: Iterable[str] = (),
        now: int | None = None,
        authorization_token: Any = None,
    ) -> dict[str, Any]:
        self._check_authorization_token(authorization_token)
        actor, reason = self._require_admin(actor, reason)
        if not isinstance(checkpoint_id, str) or not checkpoint_id:
            raise TrustError("checkpoint_reference_required", "recovery requires a trusted checkpoint reference")
        if checkpoint_sequence is not None and (type(checkpoint_sequence) is not int or checkpoint_sequence < 1):
            raise TrustError("invalid_checkpoint_sequence", "checkpoint_sequence must be a positive integer or None")
        current = self.state()
        if current not in (STATE_DEGRADED, STATE_TRUST_VERIFICATION_REQUIRED, STATE_QUARANTINED):
            raise TrustError("invalid_transition", f"cannot begin recovery from trust state {current}")
        return self._transition(
            STATE_RECOVERY_PENDING, actor=actor, reason=reason, now=now, checkpoint_id=checkpoint_id,
            checkpoint_sequence=checkpoint_sequence, affected_records=affected_records,
        )

    def complete_recovery(
        self,
        actor: str,
        reason: str,
        *,
        verification_outcome: str,
        checkpoint_id: str,
        checkpoint_sequence: int | None = None,
        affected_records: Iterable[str] = (),
        now: int | None = None,
        authorization_token: Any = None,
    ) -> dict[str, Any]:
        self._check_authorization_token(authorization_token)
        actor, reason = self._require_admin(actor, reason)
        if not isinstance(checkpoint_id, str) or not checkpoint_id:
            raise TrustError("checkpoint_reference_required", "recovery requires a trusted checkpoint reference")
        if checkpoint_sequence is not None and (type(checkpoint_sequence) is not int or checkpoint_sequence < 1):
            raise TrustError("invalid_checkpoint_sequence", "checkpoint_sequence must be a positive integer or None")
        if verification_outcome != "TRUSTED":
            raise TrustError(
                "recovery_verification_required",
                f"recovery cannot complete while trust verification outcome is {verification_outcome!r}",
            )
        current = self.state()
        if current != STATE_RECOVERY_PENDING:
            raise TrustError("invalid_transition", f"cannot complete recovery from trust state {current}")
        return self._transition(
            STATE_RECOVERED, actor=actor, reason=reason, now=now, checkpoint_id=checkpoint_id,
            checkpoint_sequence=checkpoint_sequence, affected_records=affected_records,
        )

    def resume(self, actor: str, reason: str, *, now: int | None = None, authorization_token: Any = None) -> dict[str, Any]:
        self._check_authorization_token(authorization_token)
        actor, reason = self._require_admin(actor, reason)
        current = self.state()
        if current != STATE_RECOVERED:
            raise TrustError("invalid_transition", f"cannot resume normal operation from trust state {current}")
        return self._transition(STATE_NORMAL, actor=actor, reason=reason, now=now)

    def events(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM trust_recovery_events ORDER BY seq ASC").fetchall()
            result: list[dict[str, Any]] = []
            for row in rows:
                event = {
                    "seq": row["seq"],
                    "timestamp": row["timestamp"],
                    "actor": row["actor"],
                    "reason": row["reason"],
                    "previous_state": row["previous_state"],
                    "new_state": row["new_state"],
                    "checkpoint_id": row["checkpoint_id"],
                    "affected_records": json.loads(row["affected_records_json"]),
                    "previous_event_hash": row["previous_event_hash"],
                    "event_hash": row["event_hash"],
                }
                result.append(event)
            return result
        finally:
            conn.close()

    def verify_events(self) -> dict[str, Any]:
        events = self.events()
        errors: list[dict[str, Any]] = []
        previous = ZERO_HASH
        for index, event in enumerate(events, 1):
            if event["seq"] != index:
                errors.append({"code": "sequence_gap", "seq": event["seq"]})
            if event["previous_event_hash"] != previous:
                errors.append({"code": "previous_hash_mismatch", "seq": event["seq"]})
            if _event_hash(event) != event["event_hash"]:
                errors.append({"code": "event_hash_mismatch", "seq": event["seq"]})
            previous = event["event_hash"]
        return {"valid": not errors, "event_count": len(events), "head_hash": previous, "errors": errors}


CRITICAL_OPERATIONS = frozenset({
    "payment.approve", "payment.execute", "approval.create", "approval.sign",
    "policy.add", "key.admin", "key.sign", "key.rotate", "key.revoke", "key.assign",
    "trust.configure", "scheduler.publish",
})
RECOVERY_OPERATIONS = frozenset({_RECOVERY_BEGIN, _RECOVERY_COMPLETE, _RECOVERY_RESUME})
_FRESHNESS_EXEMPT_OPERATIONS = READ_ONLY_OPERATIONS | RECOVERY_OPERATIONS


class TrustGate:
    """Checks whether an operation is permitted in the current trust state and freshness policy."""

    def __init__(self, manager: TrustStateManager, *, freshness_check: Any = None):
        if not isinstance(manager, TrustStateManager):
            raise TypeError("manager must be a TrustStateManager")
        self.manager = manager
        self._freshness_check = freshness_check

    @property
    def state(self) -> str:
        return self.manager.state()

    def set_freshness_check(self, freshness_check: Any) -> None:
        if freshness_check is not None and not callable(freshness_check):
            raise TypeError("freshness_check must be callable or None")
        self._freshness_check = freshness_check

    def allowed_operations(self, state: str | None = None) -> frozenset[str]:
        current = self.state if state is None else state
        return _ALLOWED_BY_STATE.get(current, frozenset(READ_ONLY_OPERATIONS))

    def is_allowed(self, operation: str) -> bool:
        if not isinstance(operation, str) or not operation:
            return False
        allowed = self.allowed_operations()
        return "*" in allowed or operation in allowed

    def freshness_status(self) -> dict[str, Any] | None:
        if self._freshness_check is None:
            return None
        return self._freshness_check()

    def require(self, operation: str) -> None:
        if not self.is_allowed(operation):
            state = self.state
            raise TrustError(
                "operation_blocked_by_trust_state",
                f"operation {operation!r} is blocked while trust state is {state}; explicit authorized recovery is required",
            )
        if operation not in _FRESHNESS_EXEMPT_OPERATIONS and self._freshness_check is not None:
            status = self._freshness_check()
            if isinstance(status, dict) and not status.get("fresh", True):
                reasons = status.get("reasons") or ["checkpoint freshness policy not satisfied"]
                raise TrustError(
                    "trust_checkpoint_stale",
                    f"operation {operation!r} blocked: " + "; ".join(str(reason) for reason in reasons[:3]),
                )
