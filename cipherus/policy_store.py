"""SQLite persistence for treasury policies, decisions and budget reservations.

All mutating operations use ``BEGIN IMMEDIATE`` so concurrent policy
evaluations are serialized before budget limits and duplicate checks are
applied. Policies are append-only: SQLite triggers reject UPDATE/DELETE, and
stored hashes are re-verified on every load (fail closed on corruption).
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .policies import (
    DECISION_ALLOW,
    DECISION_REQUIRE_APPROVAL,
    EvaluationContext,
    PolicyDecision,
    PolicyError,
    TreasuryPolicy,
    _canonical_json,
)
from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    IntegrityReport,
    append_record_version,
    inspect_record,
    journal_head,
    verify_journal,
)
from .schema_integrity import verify_schema_objects

RESERVATION_RESERVED = "reserved"
RESERVATION_COMMITTED = "committed"
RESERVATION_RELEASED = "released"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS treasury_policies (
    policy_id     TEXT NOT NULL,
    version       INTEGER NOT NULL,
    policy_hash   TEXT NOT NULL,
    policy_json   TEXT NOT NULL,
    previous_hash TEXT,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (policy_id, version)
);

CREATE TRIGGER IF NOT EXISTS treasury_policies_no_update
BEFORE UPDATE ON treasury_policies
BEGIN
    SELECT RAISE(ABORT, 'treasury policies are immutable');
END;

CREATE TRIGGER IF NOT EXISTS treasury_policies_no_delete
BEFORE DELETE ON treasury_policies
BEGIN
    SELECT RAISE(ABORT, 'treasury policies are immutable');
END;

CREATE TABLE IF NOT EXISTS policy_decisions (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id   TEXT NOT NULL UNIQUE,
    intent_id     TEXT,
    intent_hash   TEXT,
    invoice_id    TEXT,
    decision      TEXT NOT NULL,
    policy_id     TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    policy_hash   TEXT NOT NULL,
    evaluated_at  INTEGER NOT NULL,
    decision_hash TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_policy_decisions_intent
    ON policy_decisions (intent_id, seq);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_invoice
    ON policy_decisions (invoice_id, decision, seq);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_policy
    ON policy_decisions (policy_id, policy_version, seq);

CREATE TABLE IF NOT EXISTS budget_reservations (
    decision_id       TEXT PRIMARY KEY,
    intent_id         TEXT NOT NULL,
    invoice_id        TEXT,
    recipient_address TEXT NOT NULL,
    amount_zatoshis   INTEGER NOT NULL,
    policy_id         TEXT NOT NULL,
    policy_version    INTEGER NOT NULL,
    policy_hash       TEXT NOT NULL,
    status            TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_budget_reservations_status
    ON budget_reservations (status, created_at);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_recipient
    ON budget_reservations (recipient_address, status, created_at);
"""

_FULL_SCHEMA = _SCHEMA + RECORD_INTEGRITY_SCHEMA


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


class PolicyStore:
    """Persistence and atomic accounting for the Treasury Policy Engine."""

    def __init__(self, path: str | Path, *, trust_gate: Any = None):
        from .security_runtime import require_constructor_gate

        require_constructor_gate(trust_gate, "PolicyStore")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._trust_gate = trust_gate
        conn = self._connect()
        try:
            conn.executescript(_FULL_SCHEMA)
            # Fail closed if a security-critical trigger was replaced by a weaker definition.
            verify_schema_objects(conn, _FULL_SCHEMA, PolicyError)
        finally:
            conn.close()

    def verify_schema(self) -> None:
        """Re-verify critical triggers against the schema script (raises PolicyError)."""
        conn = self._connect()
        try:
            verify_schema_objects(conn, _FULL_SCHEMA, PolicyError)
        finally:
            conn.close()

    def _require_trust(self, operation: str) -> None:
        from .security_runtime import runtime_operation_guard

        try:
            runtime_operation_guard(self._trust_gate, operation)
        except Exception as exc:
            code = getattr(exc, "code", "trust_verification_required")
            message = getattr(exc, "message", str(exc))
            raise PolicyError(code, message) from exc

    def journal_head(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return journal_head(conn)
        finally:
            conn.close()

    def verify_integrity(self) -> IntegrityReport:
        """Verify local record integrity evidence for policies, decisions and reservations."""
        conn = self._connect()
        try:
            policies = {
                f"{row['policy_id']}:v{row['version']}": dict(row)
                for row in conn.execute("SELECT * FROM treasury_policies").fetchall()
            }
            decisions = {row["decision_id"]: dict(row) for row in conn.execute("SELECT * FROM policy_decisions").fetchall()}
            reservations = {
                row["decision_id"]: dict(row) for row in conn.execute("SELECT * FROM budget_reservations").fetchall()
            }
            return verify_journal(
                conn,
                record_types=("TREASURY_POLICY", "POLICY_DECISION", "BUDGET_RESERVATION"),
                live_records={
                    "TREASURY_POLICY": policies,
                    "POLICY_DECISION": decisions,
                    "BUDGET_RESERVATION": reservations,
                },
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
        """Serialize a read-modify-write operation across connections."""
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

    # -- policies ---------------------------------------------------------

    def add_policy(self, policy: TreasuryPolicy, *, now: int | None = None) -> TreasuryPolicy:
        """Append a new immutable policy version; idempotent for identical version/hash."""
        if not isinstance(policy, TreasuryPolicy):
            raise PolicyError("invalid_policy", "policy must be a TreasuryPolicy")
        self._require_trust("policy.add")
        created = int(time.time()) if now is None else now
        digest = policy.policy_hash
        with self.atomic() as conn:
            existing_row = conn.execute(
                "SELECT policy_id, version, policy_json, policy_hash, previous_hash FROM treasury_policies "
                "WHERE policy_id = ? AND version = ?",
                (policy.policy_id, policy.version),
            ).fetchone()
            if existing_row is not None:
                existing = self._policy_from_row(existing_row, policy.policy_id, policy.version)
                if existing.policy_hash == digest and existing.to_dict() == policy.to_dict():
                    return existing
                raise PolicyError(
                    "policy_version_conflict",
                    f"policy {policy.policy_id!r} version {policy.version} already exists with different content",
                )
            latest_row = conn.execute(
                "SELECT policy_id, version, policy_json, policy_hash, previous_hash FROM treasury_policies "
                "WHERE policy_id = ? ORDER BY version DESC LIMIT 1",
                (policy.policy_id,),
            ).fetchone()
            if latest_row is None:
                if policy.version != 1:
                    raise PolicyError("policy_chain_broken", "first policy version must be version 1")
            else:
                latest = self._policy_from_row(latest_row, latest_row["policy_id"], latest_row["version"])
                if policy.version != latest.version + 1:
                    raise PolicyError(
                        "policy_version_sequence_error",
                        f"next policy version must be {latest.version + 1}, got {policy.version}",
                    )
                if policy.previous_hash != latest.policy_hash:
                    raise PolicyError(
                        "policy_previous_hash_mismatch",
                        "new policy previous_hash must equal the current active policy hash",
                    )
            conn.execute(
                """
                INSERT INTO treasury_policies
                    (policy_id, version, policy_hash, policy_json, previous_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    policy.policy_id,
                    policy.version,
                    digest,
                    _canonical_json(policy.to_dict()),
                    policy.previous_hash,
                    created,
                ),
            )
            self._journal_policy(conn, policy.policy_id, policy.version, created)
            return policy

    def _journal_policy(self, conn: sqlite3.Connection, policy_id: str, version: int, now: int) -> None:
        row = conn.execute(
            "SELECT * FROM treasury_policies WHERE policy_id = ? AND version = ?", (policy_id, version)
        ).fetchone()
        if row is None:
            raise PolicyError("policy_not_found", "cannot journal missing policy row")
        append_record_version(conn, "TREASURY_POLICY", f"{policy_id}:v{version}", dict(row), now=now)

    def _journal_decision(self, conn: sqlite3.Connection, decision_id: str, now: int) -> None:
        row = conn.execute("SELECT * FROM policy_decisions WHERE decision_id = ?", (decision_id,)).fetchone()
        if row is None:
            raise PolicyError("decision_not_found", "cannot journal missing decision row")
        append_record_version(conn, "POLICY_DECISION", decision_id, dict(row), now=now)

    def _journal_reservation(self, conn: sqlite3.Connection, decision_id: str, now: int) -> None:
        row = conn.execute("SELECT * FROM budget_reservations WHERE decision_id = ?", (decision_id,)).fetchone()
        if row is None:
            raise PolicyError("reservation_not_found", "cannot journal missing reservation row")
        append_record_version(conn, "BUDGET_RESERVATION", decision_id, dict(row), now=now)

    def _policy_from_row(self, row: sqlite3.Row, policy_id: str, version: int) -> TreasuryPolicy:
        try:
            data = json.loads(row["policy_json"])
            policy = TreasuryPolicy.from_dict(data)
        except PolicyError as exc:
            raise PolicyError("policy_integrity_error", f"stored policy data is invalid: {exc.message}") from exc
        except (json.JSONDecodeError, TypeError, ValueError, KeyError) as exc:
            raise PolicyError("policy_integrity_error", f"stored policy JSON is invalid: {exc}") from exc
        if policy.policy_id != policy_id or policy.version != version:
            raise PolicyError("policy_integrity_error", "stored policy identity does not match its row")
        if policy.policy_hash != row["policy_hash"]:
            raise PolicyError("policy_integrity_error", "stored policy hash does not match row hash")
        if policy.previous_hash != row["previous_hash"]:
            raise PolicyError("policy_integrity_error", "stored previous_hash does not match row")
        return policy

    def get_policy_conn(
        self, conn: sqlite3.Connection, policy_id: str, version: int | None = None
    ) -> TreasuryPolicy:
        if version is None:
            row = conn.execute(
                "SELECT policy_id, version, policy_json, policy_hash, previous_hash FROM treasury_policies "
                "WHERE policy_id = ? ORDER BY version DESC LIMIT 1",
                (policy_id,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT policy_id, version, policy_json, policy_hash, previous_hash FROM treasury_policies "
                "WHERE policy_id = ? AND version = ?",
                (policy_id, version),
            ).fetchone()
        if row is None:
            label = f"{policy_id!r}" if version is None else f"{policy_id!r} version {version}"
            raise PolicyError("policy_not_found", f"policy {label} not found")
        return self._policy_from_row(row, row["policy_id"], row["version"])

    def get_active_policy_conn(self, conn: sqlite3.Connection, policy_id: str) -> TreasuryPolicy:
        return self.get_policy_conn(conn, policy_id, None)

    def get_active_policy(self, policy_id: str) -> TreasuryPolicy:
        conn = self._connect()
        try:
            return self.get_active_policy_conn(conn, policy_id)
        finally:
            conn.close()

    def get_policy(self, policy_id: str, version: int | None = None) -> TreasuryPolicy:
        conn = self._connect()
        try:
            return self.get_policy_conn(conn, policy_id, version)
        finally:
            conn.close()

    def list_policy_versions(self, policy_id: str) -> list[TreasuryPolicy]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT policy_id, version, policy_json, policy_hash, previous_hash FROM treasury_policies "
                "WHERE policy_id = ? ORDER BY version ASC",
                (policy_id,),
            ).fetchall()
            return [self._policy_from_row(row, row["policy_id"], row["version"]) for row in rows]
        finally:
            conn.close()

    # -- decisions --------------------------------------------------------

    def _decision_from_row(self, row: sqlite3.Row) -> PolicyDecision:
        try:
            data = json.loads(row["decision_json"])
            decision = PolicyDecision.from_dict(data)
        except PolicyError as exc:
            raise PolicyError("decision_integrity_error", f"stored decision is invalid: {exc.message}") from exc
        except (json.JSONDecodeError, TypeError, ValueError, KeyError) as exc:
            raise PolicyError("decision_integrity_error", f"stored decision JSON is invalid: {exc}") from exc
        if decision.decision_hash != row["decision_hash"] or decision.decision_id != row["decision_id"]:
            raise PolicyError("decision_integrity_error", "stored decision hash/identity does not match its row")
        if (
            decision.intent_id != row["intent_id"]
            or decision.intent_hash != row["intent_hash"]
            or decision.intent_invoice_id != row["invoice_id"]
            or decision.decision != row["decision"]
            or decision.policy_id != row["policy_id"]
            or decision.policy_version != row["policy_version"]
            or decision.policy_hash != row["policy_hash"]
            or decision.evaluated_at != row["evaluated_at"]
        ):
            raise PolicyError("decision_integrity_error", "stored decision columns do not match the signed snapshot")
        return decision

    def get_decision_conn(self, conn: sqlite3.Connection, decision_id: str) -> PolicyDecision | None:
        row = conn.execute("SELECT * FROM policy_decisions WHERE decision_id = ?", (decision_id,)).fetchone()
        return self._decision_from_row(row) if row is not None else None

    def get_decision(self, decision_id: str) -> PolicyDecision:
        conn = self._connect()
        try:
            decision = self.get_decision_conn(conn, decision_id)
        finally:
            conn.close()
        if decision is None:
            raise PolicyError("decision_not_found", f"policy decision {decision_id!r} not found")
        return decision

    def insert_decision_conn(
        self, conn: sqlite3.Connection, decision: PolicyDecision, *, created_at: int
    ) -> PolicyDecision:
        existing = self.get_decision_conn(conn, decision.decision_id)
        if existing is not None:
            if existing.decision_hash != decision.decision_hash:
                raise PolicyError("decision_integrity_error", "decision_id collision with different content")
            return existing
        conn.execute(
            """
            INSERT INTO policy_decisions (
                decision_id, intent_id, intent_hash, invoice_id, decision, policy_id,
                policy_version, policy_hash, evaluated_at, decision_hash, decision_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision.decision_id,
                decision.intent_id,
                decision.intent_hash,
                decision.intent_invoice_id,
                decision.decision,
                decision.policy_id,
                decision.policy_version,
                decision.policy_hash,
                decision.evaluated_at,
                decision.decision_hash,
                _canonical_json(decision.to_dict()),
                created_at,
            ),
        )
        self._journal_decision(conn, decision.decision_id, created_at)
        return decision

    def first_decision_for_intent_conn(self, conn: sqlite3.Connection, intent_id: str) -> PolicyDecision | None:
        row = conn.execute(
            "SELECT * FROM policy_decisions WHERE intent_id = ? ORDER BY seq ASC LIMIT 1", (intent_id,)
        ).fetchone()
        return self._decision_from_row(row) if row is not None else None

    def find_authorizing_invoice_intent_conn(
        self, conn: sqlite3.Connection, invoice_id: str, *, exclude_intent_id: str | None = None
    ) -> str | None:
        # Load and hash-verify each candidate snapshot rather than trusting
        # mutable filter columns; corruption fails closed.
        rows = conn.execute(
            "SELECT * FROM policy_decisions WHERE invoice_id = ? ORDER BY seq ASC", (invoice_id,)
        ).fetchall()
        for row in rows:
            decision = self._decision_from_row(row)
            if decision.decision not in (DECISION_ALLOW, DECISION_REQUIRE_APPROVAL):
                continue
            if exclude_intent_id is not None and decision.intent_id == exclude_intent_id:
                continue
            if decision.intent_id is not None:
                return str(decision.intent_id)
        return None

    def list_decisions_for_intent(self, intent_id: str) -> list[PolicyDecision]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM policy_decisions WHERE intent_id = ? ORDER BY seq ASC", (intent_id,)
            ).fetchall()
            return [self._decision_from_row(row) for row in rows]
        finally:
            conn.close()

    def list_decisions(self, *, limit: int = 100) -> list[PolicyDecision]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM policy_decisions ORDER BY seq ASC LIMIT ?", (limit,)
            ).fetchall()
            return [self._decision_from_row(row) for row in rows]
        finally:
            conn.close()

    # -- budget reservations / spending ledger ----------------------------

    def reserve_budget_conn(
        self,
        conn: sqlite3.Connection,
        decision: PolicyDecision,
        *,
        recipient_address: str,
        expires_at: int,
        now: int,
    ) -> None:
        if not decision.authorizing:
            raise PolicyError("invalid_reservation", "only ALLOW/REQUIRE_APPROVAL decisions can reserve budget")
        if not isinstance(recipient_address, str) or not recipient_address:
            raise PolicyError("invalid_reservation", "recipient_address is required for a budget reservation")
        existing = conn.execute(
            "SELECT * FROM budget_reservations WHERE decision_id = ?", (decision.decision_id,)
        ).fetchone()
        if existing is not None:
            if (
                existing["intent_id"] != decision.intent_id
                or existing["recipient_address"] != recipient_address
                or existing["amount_zatoshis"] != decision.spending.amount_zatoshis
                or existing["expires_at"] != expires_at
            ):
                raise PolicyError("reservation_conflict", "existing reservation does not match decision")
            return
        conn.execute(
            """
            INSERT INTO budget_reservations (
                decision_id, intent_id, invoice_id, recipient_address, amount_zatoshis,
                policy_id, policy_version, policy_hash, status, created_at, expires_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision.decision_id,
                decision.intent_id,
                decision.intent_invoice_id,
                recipient_address,
                decision.spending.amount_zatoshis,
                decision.policy_id,
                decision.policy_version,
                decision.policy_hash,
                RESERVATION_RESERVED,
                now,
                expires_at,
                now,
            ),
        )
        self._journal_reservation(conn, decision.decision_id, now)

    def spending_context_conn(
        self,
        conn: sqlite3.Connection,
        recipient: str | None,
        invoice_id: str | None,
        now: int,
    ) -> EvaluationContext:
        """Compute active spending/history facts inside the caller's transaction."""
        day_start = now - (now % 86400)
        month_dt = datetime.fromtimestamp(now, tz=timezone.utc)
        month_start = int(month_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp())
        active = "(status = ? OR (status = ? AND expires_at > ?))"
        active_params: list[Any] = [RESERVATION_COMMITTED, RESERVATION_RESERVED, now]

        def scalar(sql: str, params: list[Any]) -> int:
            row = conn.execute(sql, params).fetchone()
            return int(row[0]) if row is not None and row[0] is not None else 0

        daily = scalar(
            f"SELECT COALESCE(SUM(amount_zatoshis), 0) FROM budget_reservations WHERE {active} "
            "AND created_at >= ? AND created_at <= ?",
            active_params + [day_start, now],
        )
        monthly = scalar(
            f"SELECT COALESCE(SUM(amount_zatoshis), 0) FROM budget_reservations WHERE {active} "
            "AND created_at >= ? AND created_at <= ?",
            active_params + [month_start, now],
        )
        recipient_daily = recipient_monthly = recipient_all_time = prior_payments = 0
        if recipient is not None:
            recipient_daily = scalar(
                f"SELECT COALESCE(SUM(amount_zatoshis), 0) FROM budget_reservations WHERE {active} "
                "AND recipient_address = ? AND created_at >= ? AND created_at <= ?",
                active_params + [recipient, day_start, now],
            )
            recipient_monthly = scalar(
                f"SELECT COALESCE(SUM(amount_zatoshis), 0) FROM budget_reservations WHERE {active} "
                "AND recipient_address = ? AND created_at >= ? AND created_at <= ?",
                active_params + [recipient, month_start, now],
            )
            recipient_all_time = scalar(
                f"SELECT COALESCE(SUM(amount_zatoshis), 0) FROM budget_reservations WHERE {active} "
                "AND recipient_address = ? AND created_at <= ?",
                active_params + [recipient, now],
            )
            prior_payments = scalar(
                f"SELECT COUNT(*) FROM budget_reservations WHERE {active} "
                "AND recipient_address = ? AND created_at <= ?",
                active_params + [recipient, now],
            )
        duplicate_invoice_intent_id = (
            self.find_authorizing_invoice_intent_conn(conn, invoice_id) if invoice_id is not None else None
        )
        return EvaluationContext(
            daily_spent_zatoshis=daily,
            monthly_spent_zatoshis=monthly,
            recipient_spent_daily_zatoshis=recipient_daily,
            recipient_spent_monthly_zatoshis=recipient_monthly,
            recipient_spent_all_time_zatoshis=recipient_all_time,
            recipient_prior_payments=prior_payments,
            duplicate_invoice_intent_id=duplicate_invoice_intent_id,
        )

    def _require_reservation(self, conn: sqlite3.Connection, decision_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM budget_reservations WHERE decision_id = ?", (decision_id,)).fetchone()
        if row is None:
            raise PolicyError("reservation_not_found", f"no budget reservation for decision {decision_id!r}")
        return row

    def mark_spending_committed(self, decision_id: str, *, now: int) -> None:
        with self.atomic() as conn:
            row = self._require_reservation(conn, decision_id)
            status = row["status"]
            if status == RESERVATION_COMMITTED:
                return
            if status != RESERVATION_RESERVED:
                raise PolicyError("reservation_released", f"reservation is {status} and cannot be committed")
            conn.execute(
                "UPDATE budget_reservations SET status = ?, updated_at = ? WHERE decision_id = ?",
                (RESERVATION_COMMITTED, now, decision_id),
            )
            self._journal_reservation(conn, decision_id, now)

    def mark_spending_released(self, decision_id: str, *, now: int) -> None:
        with self.atomic() as conn:
            row = self._require_reservation(conn, decision_id)
            status = row["status"]
            if status == RESERVATION_RELEASED:
                return
            if status == RESERVATION_COMMITTED:
                raise PolicyError("reservation_already_committed", "committed spending cannot be released")
            conn.execute(
                "UPDATE budget_reservations SET status = ?, updated_at = ? WHERE decision_id = ?",
                (RESERVATION_RELEASED, now, decision_id),
            )
            self._journal_reservation(conn, decision_id, now)

    def get_reservation(self, decision_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM budget_reservations WHERE decision_id = ?", (decision_id,)
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def list_reservations(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM budget_reservations ORDER BY created_at, decision_id").fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()
