"""Payment execution and reconciliation state machine.

The orchestrator sits between a verified, approved Payment Intent and the
zecd wallet. It persists every transition in SQLite, is idempotent for an
already-broadcast intent, and never blindly re-sends after an ambiguous
broadcast outcome: it first reconciles against wallet history and otherwise
requires an explicit, reviewed retry.

States::

    approved --send ok--> broadcast --confirmations--> confirmed
       |                    |
       |                    +--wallet reports expired--> expired
       +--definite reject--> failed
       +--ambiguous outcome--> broadcast_unknown --history match--> broadcast
                                    |
                                    +--expiry reached--> expired
                                    +--manual review--> approved
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterable

from .approvals import ApprovalPolicy, evaluate_approvals, intent_hash
from .payment_intent import IntentValidationError, verify_payment_intent
from .policies import (
    DECISION_ALLOW,
    EvaluationContext,
    FraudPolicyContext,
    InvoicePolicyContext,
    PolicyError,
)
from .zcash_zecd import ZecdAdapterError
from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    IntegrityReport,
    append_record_version,
    inspect_record,
    journal_head,
    verify_journal,
)

if TYPE_CHECKING:  # pragma: no cover
    from .policy import PolicyEngine

STATUS_APPROVED = "approved"
STATUS_BROADCASTING = "broadcasting"  # in-flight claim; never auto-resent
STATUS_BROADCAST = "broadcast"
STATUS_BROADCAST_UNKNOWN = "broadcast_unknown"
STATUS_CONFIRMED = "confirmed"
STATUS_FAILED = "failed"
STATUS_EXPIRED = "expired"

TERMINAL_STATUSES = frozenset({STATUS_CONFIRMED, STATUS_FAILED, STATUS_EXPIRED})

# Errors that prove zecd did not broadcast a transaction. Anything else is
# treated as an ambiguous outcome and requires reconciliation before retry.
DEFINITE_SEND_REJECTION_CODES = frozenset(
    {
        "rpc_-26",  # node examined the transaction and rejected it
        "rpc_-8",  # invalid parameter / policy refusal
        "rpc_-6",  # insufficient spendable funds
        "rpc_-5",  # invalid address
        "rpc_-4",  # wallet-level build failure
        "rpc_-3",  # invalid amount
        "rpc_-13",  # wallet locked
        "rpc_-8",
        "invalid_amount",
        "invalid_memo",
        "transparent_recipient_refused",
        "sending_disabled",
        "invalid_address",
        "wrong_network",
        "not_testnet",
        "unsupported_network",
        "unsupported_capability",
    }
)


class PaymentError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _is_canonical_txid(value: Any) -> bool:
    """TxIDs accepted from wallets are canonical 64-character lowercase hex."""
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def intents_memo(intent: dict[str, Any], memo: str | None) -> str:
    """Deterministic shielded memo: explicit memo or the intent's invoice_id."""
    chosen_memo = intent["invoice_id"] if memo is None else memo
    if not isinstance(chosen_memo, str):
        raise PaymentError("invalid_memo", "memo must be text")
    if len(chosen_memo.encode("utf-8")) > 512:
        raise PaymentError("invalid_memo", "memo exceeds the 512-byte shielded memo limit")
    return chosen_memo


@dataclass(frozen=True)
class PaymentRecord:
    intent_id: str
    intent_hash: str
    invoice_id: str
    recipient_address: str
    amount_zatoshis: int
    memo: str
    expires_at: int
    status: str
    txid: str | None
    created_at: int
    updated_at: int
    approved_at: int
    broadcast_at: int | None
    confirmed_at: int | None
    confirmations: int
    block_height: int | None
    block_hash: str | None
    last_error: str | None
    review_note: str | None
    approvals_count: int
    approval_roles: tuple[str, ...]
    policy_decision_id: str | None = None
    policy_id: str | None = None
    policy_version: int | None = None
    policy_hash: str | None = None
    required_approvals: int | None = None

    @property
    def terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @property
    def confirmed(self) -> bool:
        return self.status == STATUS_CONFIRMED


_SCHEMA = """
CREATE TABLE IF NOT EXISTS payments (
    intent_id         TEXT PRIMARY KEY,
    intent_hash       TEXT NOT NULL,
    invoice_id        TEXT NOT NULL,
    recipient_address TEXT NOT NULL,
    amount_zatoshis   INTEGER NOT NULL,
    memo              TEXT NOT NULL,
    expires_at        INTEGER NOT NULL,
    status            TEXT NOT NULL,
    txid              TEXT UNIQUE,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    approved_at       INTEGER NOT NULL,
    broadcast_at      INTEGER,
    confirmed_at      INTEGER,
    confirmations     INTEGER NOT NULL DEFAULT 0,
    block_height      INTEGER,
    block_hash        TEXT,
    last_error        TEXT,
    review_note       TEXT,
    approvals_count   INTEGER NOT NULL DEFAULT 0,
    approval_roles    TEXT NOT NULL DEFAULT '[]',
    policy_decision_id TEXT,
    policy_id          TEXT,
    policy_version     INTEGER,
    policy_hash        TEXT,
    required_approvals INTEGER
);
CREATE INDEX IF NOT EXISTS idx_payments_status ON payments (status);
"""

_PAYMENT_MIGRATION_COLUMNS = {
    "policy_decision_id": "TEXT",
    "policy_id": "TEXT",
    "policy_version": "INTEGER",
    "policy_hash": "TEXT",
    "required_approvals": "INTEGER",
}


def _record_from_row(row: sqlite3.Row) -> PaymentRecord:
    return PaymentRecord(
        intent_id=row["intent_id"],
        intent_hash=row["intent_hash"],
        invoice_id=row["invoice_id"],
        recipient_address=row["recipient_address"],
        amount_zatoshis=row["amount_zatoshis"],
        memo=row["memo"],
        expires_at=row["expires_at"],
        status=row["status"],
        txid=row["txid"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        approved_at=row["approved_at"],
        broadcast_at=row["broadcast_at"],
        confirmed_at=row["confirmed_at"],
        confirmations=row["confirmations"],
        block_height=row["block_height"],
        block_hash=row["block_hash"],
        last_error=row["last_error"],
        review_note=row["review_note"],
        approvals_count=row["approvals_count"],
        approval_roles=tuple(json.loads(row["approval_roles"])),
        policy_decision_id=row["policy_decision_id"],
        policy_id=row["policy_id"],
        policy_version=row["policy_version"],
        policy_hash=row["policy_hash"],
        required_approvals=row["required_approvals"],
    )


class PaymentStore:
    """SQLite persistence for approval-to-confirmation payment state."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA + RECORD_INTEGRITY_SCHEMA)
            existing = {row[1] for row in conn.execute("PRAGMA table_info(payments)").fetchall()}
            for column, column_type in _PAYMENT_MIGRATION_COLUMNS.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE payments ADD COLUMN {column} {column_type}")
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _get(self, conn: sqlite3.Connection, intent_id: str) -> PaymentRecord | None:
        row = conn.execute("SELECT * FROM payments WHERE intent_id = ?", (intent_id,)).fetchone()
        return _record_from_row(row) if row is not None else None

    def _journal(self, conn: sqlite3.Connection, intent_id: str, now: int) -> None:
        row = conn.execute("SELECT * FROM payments WHERE intent_id = ?", (intent_id,)).fetchone()
        if row is None:
            raise PaymentError("payment_not_found", f"cannot journal missing payment {intent_id!r}")
        append_record_version(conn, "PAYMENT", intent_id, dict(row), now=now)

    def journal_head(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return journal_head(conn)
        finally:
            conn.close()

    def verify_integrity(self) -> IntegrityReport:
        conn = self._connect()
        try:
            rows = {row["intent_id"]: dict(row) for row in conn.execute("SELECT * FROM payments").fetchall()}
            return verify_journal(conn, record_types=("PAYMENT",), live_records={"PAYMENT": rows})
        finally:
            conn.close()

    def inspect_integrity(self, intent_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            info = inspect_record(conn, "PAYMENT", intent_id)
            row = conn.execute("SELECT * FROM payments WHERE intent_id = ?", (intent_id,)).fetchone()
            info["live_record_present"] = row is not None
            if row is not None and info.get("latest") is not None and int(info["latest"]["deleted"]) == 0:
                from .record_integrity import content_hash

                info["live_content_matches_latest"] = content_hash("PAYMENT", dict(row)) == info["latest"]["content_hash"]
            else:
                info["live_content_matches_latest"] = row is None and info.get("latest") is not None and int(info["latest"]["deleted"]) == 1
            return info
        finally:
            conn.close()

    def get(self, intent_id: str) -> PaymentRecord | None:
        conn = self._connect()
        try:
            return self._get(conn, intent_id)
        finally:
            conn.close()

    def list_all(self) -> list[PaymentRecord]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM payments ORDER BY created_at, intent_id").fetchall()
            return [_record_from_row(row) for row in rows]
        finally:
            conn.close()

    def list_by_status(self, statuses: Iterable[str]) -> list[PaymentRecord]:
        wanted = tuple(statuses)
        if not wanted:
            return []
        placeholders = ",".join("?" for _ in wanted)
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM payments WHERE status IN ({placeholders}) ORDER BY created_at, intent_id",
                wanted,
            ).fetchall()
            return [_record_from_row(row) for row in rows]
        finally:
            conn.close()

    def upsert_approved(
        self,
        intent: dict[str, Any],
        *,
        memo: str,
        now: int,
        approvals_count: int,
        approval_roles: list[str],
        policy_decision_id: str | None = None,
        policy_id: str | None = None,
        policy_version: int | None = None,
        policy_hash: str | None = None,
        required_approvals: int | None = None,
    ) -> PaymentRecord:
        digest = intent_hash(intent)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._get(conn, intent["intent_id"])
            if existing is not None:
                conn.execute("ROLLBACK")
                if existing.intent_hash != digest:
                    raise PaymentError(
                        "intent_conflict",
                        "an existing payment record for this intent_id has a different signed payload",
                    )
                if (
                    existing.policy_decision_id != policy_decision_id
                    or existing.policy_id != policy_id
                    or existing.policy_version != policy_version
                    or existing.policy_hash != policy_hash
                    or existing.required_approvals != required_approvals
                ):
                    raise PaymentError(
                        "policy_binding_conflict",
                        "an existing payment record has a different policy decision binding",
                    )
                return existing
            conn.execute(
                """
                INSERT INTO payments (
                    intent_id, intent_hash, invoice_id, recipient_address, amount_zatoshis,
                    memo, expires_at, status, created_at, updated_at, approved_at,
                    approvals_count, approval_roles,
                    policy_decision_id, policy_id, policy_version, policy_hash, required_approvals
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    intent["intent_id"],
                    digest,
                    intent["invoice_id"],
                    intent["recipient_address"],
                    intent["amount"],
                    memo,
                    intent["expires_at"],
                    STATUS_APPROVED,
                    now,
                    now,
                    now,
                    approvals_count,
                    json.dumps(list(approval_roles)),
                    policy_decision_id,
                    policy_id,
                    policy_version,
                    policy_hash,
                    required_approvals,
                ),
            )
            self._journal(conn, intent["intent_id"], now)
            record = self._get(conn, intent["intent_id"])
            conn.execute("COMMIT")
            assert record is not None
            return record
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_broadcast(self, intent_id: str, txid: str, *, now: int) -> PaymentRecord:
        if not _is_canonical_txid(txid):
            raise PaymentError("invalid_txid", "txid must be 64 lowercase hex characters")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.txid is not None and record.txid != txid:
                conn.execute("ROLLBACK")
                raise PaymentError("intent_conflict", "payment already recorded with a different txid")
            if record.status == STATUS_CONFIRMED:
                conn.execute("ROLLBACK")
                return record
            # A new broadcast txid may only be attached after the atomic broadcast claim
            # (broadcasting) or while reconciling an ambiguous/known broadcast. Direct
            # store calls cannot turn approved/failed/expired records into broadcasts.
            if record.status not in (STATUS_BROADCASTING, STATUS_BROADCAST_UNKNOWN, STATUS_BROADCAST):
                conn.execute("ROLLBACK")
                raise PaymentError("invalid_transition", f"cannot broadcast from status {record.status}")
            conn.execute(
                """
                UPDATE payments
                SET status = ?, txid = ?, broadcast_at = COALESCE(broadcast_at, ?),
                    updated_at = ?, last_error = NULL
                WHERE intent_id = ?
                """,
                (STATUS_BROADCAST, txid, now, now, intent_id),
            )
            self._journal(conn, intent_id, now)
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_unknown(self, intent_id: str, error: str, *, now: int) -> PaymentRecord:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.txid is not None or record.status in (STATUS_BROADCAST, STATUS_CONFIRMED):
                # A broadcast transaction already exists; never downgrade it to unknown.
                conn.execute(
                    "UPDATE payments SET last_error = ?, updated_at = ? WHERE intent_id = ?",
                    (error, now, intent_id),
                )
            elif record.status in (STATUS_APPROVED, STATUS_BROADCASTING, STATUS_BROADCAST_UNKNOWN):
                conn.execute(
                    "UPDATE payments SET status = ?, last_error = ?, updated_at = ? WHERE intent_id = ?",
                    (STATUS_BROADCAST_UNKNOWN, error, now, intent_id),
                )
            else:
                conn.execute("ROLLBACK")
                raise PaymentError("invalid_transition", f"cannot mark {record.status} as broadcast_unknown")
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_failed(self, intent_id: str, error: str, *, now: int) -> PaymentRecord:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.txid is not None or record.status not in (
                STATUS_APPROVED,
                STATUS_BROADCASTING,
                STATUS_BROADCAST_UNKNOWN,
            ):
                conn.execute("ROLLBACK")
                raise PaymentError("invalid_transition", f"cannot mark {record.status} with txid={record.txid} as failed")
            conn.execute(
                "UPDATE payments SET status = ?, last_error = ?, updated_at = ? WHERE intent_id = ?",
                (STATUS_FAILED, error, now, intent_id),
            )
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_expired(self, intent_id: str, error: str, *, now: int) -> PaymentRecord:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.status == STATUS_EXPIRED:
                conn.execute("ROLLBACK")
                return record
            allowed = (
                record.status in (STATUS_APPROVED, STATUS_BROADCASTING, STATUS_BROADCAST_UNKNOWN)
                and record.txid is None
            ) or (record.status == STATUS_BROADCAST and record.txid is not None)
            if not allowed:
                conn.execute("ROLLBACK")
                raise PaymentError("invalid_transition", f"cannot expire payment in status {record.status}")
            conn.execute(
                "UPDATE payments SET status = ?, last_error = ?, updated_at = ? WHERE intent_id = ?",
                (STATUS_EXPIRED, error, now, intent_id),
            )
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_confirmed(
        self,
        intent_id: str,
        *,
        confirmations: int,
        block_height: int | None,
        block_hash: str | None,
        now: int,
    ) -> PaymentRecord:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.txid is None:
                conn.execute("ROLLBACK")
                raise PaymentError("invalid_transition", "cannot confirm a payment without a txid")
            if record.status == STATUS_CONFIRMED:
                conn.execute("ROLLBACK")
                return record
            if record.status == STATUS_EXPIRED:
                conn.execute("ROLLBACK")
                raise PaymentError("invalid_transition", "cannot confirm an expired payment record")
            conn.execute(
                """
                UPDATE payments
                SET status = ?, confirmations = ?, block_height = ?, block_hash = ?,
                    confirmed_at = ?, updated_at = ?, last_error = NULL
                WHERE intent_id = ?
                """,
                (STATUS_CONFIRMED, confirmations, block_height, block_hash, now, now, intent_id),
            )
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def update_confirmations(self, intent_id: str, *, confirmations: int, now: int) -> PaymentRecord:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.status == STATUS_BROADCAST:
                conn.execute(
                    "UPDATE payments SET confirmations = ?, updated_at = ? WHERE intent_id = ?",
                    (confirmations, now, intent_id),
                )
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def transition_to_approved_after_review(self, intent_id: str, note: str, *, now: int) -> PaymentRecord:
        if not isinstance(note, str) or not note.strip():
            raise PaymentError("review_note_required", "a non-empty manual review note is required")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.status not in (STATUS_BROADCAST_UNKNOWN, STATUS_BROADCASTING) or record.txid is not None:
                conn.execute("ROLLBACK")
                raise PaymentError("manual_retry_not_applicable", f"payment is in status {record.status}")
            conn.execute(
                """
                UPDATE payments
                SET status = ?, last_error = ?, review_note = ?, updated_at = ?
                WHERE intent_id = ?
                """,
                (STATUS_APPROVED, f"manual retry after review: {note.strip()}", note.strip(), now, intent_id),
            )
            self._journal(conn, intent_id, now)
            updated = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return updated
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def claim_broadcast(self, intent_id: str, *, now: int) -> tuple[PaymentRecord, bool]:
        """Atomically claim the single broadcast slot for an approved payment.

        Returns ``(record, True)`` only to the caller that moved the record from
        ``approved`` to ``broadcasting``. Concurrent callers receive
        ``(record, False)`` and must not send.
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            record = self._require(conn, intent_id)
            if record.status != STATUS_APPROVED or record.txid is not None:
                conn.execute("ROLLBACK")
                return record, False
            conn.execute(
                "UPDATE payments SET status = ?, updated_at = ? WHERE intent_id = ?",
                (STATUS_BROADCASTING, now, intent_id),
            )
            self._journal(conn, intent_id, now)
            claimed = self._require(conn, intent_id)
            conn.execute("COMMIT")
            return claimed, True
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _require(self, conn: sqlite3.Connection, intent_id: str) -> PaymentRecord:
        record = self._get(conn, intent_id)
        if record is None:
            raise PaymentError("payment_not_found", f"no payment record for intent_id {intent_id!r}")
        return record


class PaymentOrchestrator:
    """Approve, execute, confirm and reconcile payment intents against a wallet."""

    def __init__(
        self,
        wallet: Any,
        store: PaymentStore,
        *,
        policy: ApprovalPolicy | None = None,
        policy_engine: "PolicyEngine | None" = None,
        key_management: Any = None,
        min_confirmations: int = 1,
        confirm_timeout_seconds: int = 900,
        poll_interval_seconds: int = 10,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        trust_gate: Any = None,
    ):
        if min_confirmations < 1:
            raise ValueError("min_confirmations must be at least 1")
        from .security_runtime import require_constructor_gate

        require_constructor_gate(trust_gate, "PaymentOrchestrator")
        self.wallet = wallet
        self.store = store
        self.trust_gate = trust_gate
        # Legacy approval policy, used only when policy_engine is not configured.
        self.policy = policy or ApprovalPolicy()
        # When set, approvals must be bound to a persisted Treasury Policy decision.
        self.policy_engine = policy_engine
        # Optional Milestone 006 KMS: when set, approvals must additionally be
        # signed by registered, currently authorized managed keys/identities.
        self.key_management = key_management
        self.min_confirmations = min_confirmations
        self.confirm_timeout_seconds = confirm_timeout_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self._clock = clock
        self._sleep = sleep
        self._history_lookback = 500
        self._history_time_tolerance = 900

    def _now(self, now: int | None) -> int:
        return int(self._clock()) if now is None else now

    def _require_trust(self, operation: str) -> None:
        from .security_runtime import runtime_operation_guard

        try:
            runtime_operation_guard(self.trust_gate, operation)
        except Exception as exc:
            code = getattr(exc, "code", "trust_verification_required")
            message = getattr(exc, "message", str(exc))
            raise PaymentError(code, message) from exc

    # -- approvals / recording -------------------------------------------

    def _evaluate_approvals(
        self,
        intent: dict[str, Any],
        approvals: Iterable[dict[str, Any]],
        policy: ApprovalPolicy | None = None,
        *,
        now: int,
        decision: Any = None,
    ):
        """Evaluate approvals; with KMS configured also enforce managed-key authorization."""
        if self.key_management is not None:
            from .managed_approvals import evaluate_managed_approvals

            return evaluate_managed_approvals(
                self.key_management, intent, approvals, policy, now=now, decision=decision
            )
        return evaluate_approvals(intent, approvals, policy, now=now, decision=decision)

    def evaluate_policy(
        self,
        intent: dict[str, Any],
        *,
        invoice_context: InvoicePolicyContext | None = None,
        fraud_context: FraudPolicyContext | None = None,
        now: int | None = None,
    ):
        """Run the Treasury Policy Engine for ``intent`` (never broadcasts).

        ``invoice_context`` and ``fraud_context`` are structured assessment
        summaries from Milestones 004/005; budget and recipient history still
        come exclusively from the policy store, and neither context can
        authorize a payment on its own.
        """
        if self.policy_engine is None:
            raise PaymentError("policy_engine_required", "this orchestrator has no policy engine configured")
        current = self._now(now)
        has_context = invoice_context is not None or fraud_context is not None
        context = (
            EvaluationContext(invoice=invoice_context, fraud=fraud_context) if has_context else None
        )
        try:
            return self.policy_engine.evaluate(intent, context=context, now=current)
        except PolicyError as exc:
            raise PaymentError(exc.code, exc.message) from exc

    def approve(
        self,
        intent: dict[str, Any],
        approvals: Iterable[dict[str, Any]] | None = None,
        *,
        memo: str | None = None,
        now: int | None = None,
        decision_id: str | None = None,
    ) -> PaymentRecord:
        """Approve a payment for later execution.

        Legacy mode (no ``policy_engine``): v1 approvals evaluated against
        ``self.policy`` as before. Policy mode: ``decision_id`` is mandatory and
        approvals must be v2 statements bound to that still-current decision.
        """
        self._require_trust("payment.approve")
        if self.policy_engine is None:
            if decision_id is not None:
                raise PaymentError(
                    "policy_engine_required", "a policy decision_id needs an orchestrator policy_engine"
                )
            current = self._now(now)
            legacy_approvals = [] if approvals is None else approvals
            result = self._evaluate_approvals(intent, legacy_approvals, self.policy, now=current)
            if not result.valid:
                raise PaymentError(result.code, result.message)
            chosen_memo = intents_memo(intent, memo)
            return self.store.upsert_approved(
                intent,
                memo=chosen_memo,
                now=current,
                approvals_count=result.approvals_count,
                approval_roles=list(result.roles),
            )
        if decision_id is None:
            raise PaymentError(
                "policy_decision_required", "policy-bound approval requires decision_id from evaluate_policy()"
            )
        return self.approve_with_decision(intent, decision_id, approvals or [], memo=memo, now=now)

    def approve_with_decision(
        self,
        intent: dict[str, Any],
        decision_id: str,
        approvals: Iterable[dict[str, Any]] | None = None,
        *,
        memo: str | None = None,
        now: int | None = None,
    ) -> PaymentRecord:
        """Record an approved payment using a current, non-BLOCK policy decision."""
        self._require_trust("payment.approve")
        if self.policy_engine is None:
            raise PaymentError("policy_engine_required", "this orchestrator has no policy engine configured")
        current = self._now(now)
        try:
            decision = self.policy_engine.assert_decision_usable_for_payment(intent, decision_id, now=current)
        except PolicyError as exc:
            raise PaymentError(exc.code, exc.message) from exc
        approval_list = [] if approvals is None else list(approvals)
        if decision.decision == DECISION_ALLOW:
            result = self._evaluate_approvals(intent, approval_list, now=current, decision=decision)
            if not result.valid:
                raise PaymentError(result.code, result.message)
            approvals_count = 0
            approval_roles: list[str] = []
        else:
            try:
                approval_policy = self.policy_engine.approval_policy_for(decision)
            except PolicyError as exc:
                raise PaymentError(exc.code, exc.message) from exc
            result = self._evaluate_approvals(intent, approval_list, approval_policy, now=current, decision=decision)
            if not result.valid:
                raise PaymentError(result.code, result.message)
            approvals_count = result.approvals_count
            approval_roles = list(result.roles)
        chosen_memo = intents_memo(intent, memo)
        return self.store.upsert_approved(
            intent,
            memo=chosen_memo,
            now=current,
            approvals_count=approvals_count,
            approval_roles=approval_roles,
            policy_decision_id=decision.decision_id,
            policy_id=decision.policy_id,
            policy_version=decision.policy_version,
            policy_hash=decision.policy_hash,
            required_approvals=decision.required_approvals,
        )

    # -- policy accounting / execution guard -----------------------------

    def _release_policy_budget(self, record: PaymentRecord, now: int) -> None:
        if record.policy_decision_id is None or self.policy_engine is None:
            return
        try:
            self.policy_engine.mark_spending_released(record.policy_decision_id, now=now)
        except PolicyError as exc:
            if exc.code in ("reservation_not_found", "reservation_released", "reservation_already_committed"):
                return
            raise PaymentError("policy_accounting_error", exc.message) from exc

    def _commit_policy_budget(self, record: PaymentRecord, now: int) -> None:
        if record.policy_decision_id is None:
            return
        if self.policy_engine is None:
            raise PaymentError("policy_engine_required", "policy-bound payment needs a policy_engine")
        try:
            self.policy_engine.mark_spending_committed(record.policy_decision_id, now=now)
        except PolicyError as exc:
            raise PaymentError("policy_accounting_error", exc.message) from exc

    def _assert_policy_for_new_broadcast(self, record: PaymentRecord, intent: dict[str, Any], now: int) -> None:
        """Fail closed before the first broadcast if the authorization is stale."""
        if record.policy_decision_id is None:
            return  # legacy payment without a policy decision

        def fail(code: str, message: str) -> None:
            # Approval/authorization is no longer valid; this payment must not
            # be broadcast and must not be silently re-evaluated.
            if record.status == STATUS_APPROVED and record.txid is None:
                self.store.mark_failed(record.intent_id, f"{code}: {message}", now=now)
                self._release_policy_budget(record, now)
            raise PaymentError(code, message)

        if self.policy_engine is None:
            fail("policy_engine_required", "policy-bound payment needs a policy_engine")
        try:
            decision = self.policy_engine.assert_decision_usable_for_payment(intent, record.policy_decision_id, now=now)
        except PolicyError as exc:
            fail(exc.code, exc.message)
            return  # unreachable, keeps type checkers calm
        if (
            decision.required_approvals != record.required_approvals
            or decision.policy_id != record.policy_id
            or decision.policy_version != record.policy_version
            or decision.policy_hash != record.policy_hash
        ):
            fail("policy_decision_mismatch", "stored payment authorization does not match the policy decision")

    def _require_record(self, intent: dict[str, Any]) -> PaymentRecord:
        if not isinstance(intent, dict) or not isinstance(intent.get("intent_id"), str):
            raise PaymentError("invalid_intent", "intent must be an object with an intent_id")
        record = self.store.get(intent["intent_id"])
        if record is None:
            raise PaymentError("not_approved", "intent has no approved payment record")
        try:
            digest = intent_hash(intent)
        except IntentValidationError as exc:
            raise PaymentError("invalid_intent", f"{exc.code}: {exc.message}") from exc
        if digest != record.intent_hash:
            raise PaymentError("intent_conflict", "intent payload does not match the approved intent hash")
        return record

    # -- wallet interaction ----------------------------------------------

    def _refresh(self, record: PaymentRecord, now: int) -> PaymentRecord:
        if record.txid is None:
            return record
        try:
            status = self.wallet.transaction_status(record.txid)
        except ZecdAdapterError as exc:
            raise PaymentError("status_unavailable", f"{exc.code}: {exc.message}") from exc
        except Exception as exc:
            # Unexpected transport/adapter failures must fail safe with a structured error,
            # leaving the broadcast record and its budget reservation unchanged.
            raise PaymentError("status_unavailable", f"unexpected wallet status error: {type(exc).__name__}") from exc
        # A response that refers to another transaction, or contains nonsensical
        # confirmation data, must never be interpreted as confirmation of this payment.
        status_txid = getattr(status, "txid", None)
        if status_txid is not None and status_txid != record.txid:
            raise PaymentError(
                "status_mismatch",
                "wallet status response refers to a different transaction; payment remains unresolved",
            )
        confirmations = getattr(status, "confirmations", None)
        if type(confirmations) is not int:
            raise PaymentError("invalid_wallet_response", "wallet returned non-integer confirmation data")
        if confirmations >= 0 and status_txid != record.txid:
            # Non-negative confirmation data without the matching txid cannot be attributed
            # to this payment (expired status responses with confirmations < 0 are exempt).
            raise PaymentError(
                "invalid_wallet_response",
                "wallet status response did not identify the transaction being confirmed",
            )
        if confirmations < 0:
            updated = self.store.mark_expired(
                record.intent_id, "wallet reports transaction expired without being mined", now=now
            )
            self._release_policy_budget(record, now)
            return updated
        if status.confirmed and confirmations >= self.min_confirmations:
            block_height = getattr(status, "block_height", None)
            block_hash = getattr(status, "block_hash", None)
            if block_height is not None and (type(block_height) is not int or block_height < 0):
                raise PaymentError("invalid_wallet_response", "wallet returned invalid block height")
            if block_hash is not None and not _is_canonical_txid(block_hash):
                raise PaymentError("invalid_wallet_response", "wallet returned invalid block hash")
            updated = self.store.mark_confirmed(
                record.intent_id,
                confirmations=confirmations,
                block_height=block_height,
                block_hash=block_hash,
                now=now,
            )
            self._commit_policy_budget(record, now)
            return updated
        return self.store.update_confirmations(
            record.intent_id, confirmations=max(0, confirmations), now=now
        )

    def _find_in_history(self, record: PaymentRecord) -> str | None:
        """Find the outgoing wallet-history entry matching this payment."""
        try:
            entries = self.wallet.list_transactions(count=self._history_lookback)
        except ZecdAdapterError as exc:
            raise PaymentError("reconciliation_unavailable", f"{exc.code}: {exc.message}") from exc
        except Exception as exc:
            raise PaymentError(
                "reconciliation_unavailable", f"unexpected wallet history error: {type(exc).__name__}"
            ) from exc
        strong: list[str] = []
        weak: list[str] = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("category") != "send":
                continue
            txid = entry.get("txid")
            if not _is_canonical_txid(txid):
                continue
            if entry.get("address") != record.recipient_address:
                continue
            try:
                amount = abs(int(entry.get("amountZat")))
            except (TypeError, ValueError):
                continue
            if amount != record.amount_zatoshis:
                continue
            entry_time = entry.get("time")
            if isinstance(entry_time, int) and entry_time < record.approved_at - self._history_time_tolerance:
                continue
            memo_text = entry.get("memoStr")
            if not record.memo:
                strong.append(txid)
            elif isinstance(memo_text, str):
                if record.memo in memo_text:
                    strong.append(txid)
            else:
                weak.append(txid)
        candidates = strong if strong else weak
        unique = list(dict.fromkeys(candidates))
        return unique[0] if len(unique) == 1 else None

    def _reconcile_record(self, record: PaymentRecord, now: int) -> PaymentRecord:
        if record.txid is not None:
            try:
                return self._refresh(record, now)
            except PaymentError:
                # The txid is known even if status polling is temporarily unavailable.
                return record
        txid = self._find_in_history(record)
        if txid is None:
            return record
        updated = self.store.mark_broadcast(record.intent_id, txid, now=now)
        try:
            return self._refresh(updated, now)
        except PaymentError:
            return updated

    # -- public transitions ----------------------------------------------

    def execute(self, intent: dict[str, Any], *, now: int | None = None) -> PaymentRecord:
        """Broadcast an approved intent at most once; never blindly re-send."""
        self._require_trust("payment.execute")
        current = self._now(now)
        record = self._require_record(intent)

        # Terminal / already-broadcast records stay idempotent even if the
        # intent's validity window has since closed.
        if record.status == STATUS_CONFIRMED:
            return record
        if record.status in (STATUS_FAILED, STATUS_EXPIRED):
            raise PaymentError(f"payment_{record.status}", f"payment is {record.status} and cannot be retried")
        if record.status == STATUS_BROADCAST:
            return self._refresh(record, current)
        if record.status == STATUS_BROADCASTING:
            # Another caller may be mid-send, or a previous process died after
            # claiming the slot. Check history, but never auto-resend.
            record = self._reconcile_record(record, current)
            if record.status == STATUS_CONFIRMED:
                return record
            if record.status == STATUS_BROADCAST:
                return self._refresh(record, current)
            if record.status == STATUS_EXPIRED:
                raise PaymentError("payment_expired", "payment expired without appearing in wallet history")
            raise PaymentError(
                "broadcast_in_progress_or_unknown",
                "payment is claimed for broadcast or its outcome is unknown; reconcile before any reviewed retry",
            )
        if record.status == STATUS_BROADCAST_UNKNOWN:
            record = self._reconcile_record(record, current)
            if record.status == STATUS_CONFIRMED:
                return record
            if record.status == STATUS_BROADCAST:
                return self._refresh(record, current)
            if record.status == STATUS_EXPIRED:
                raise PaymentError("payment_expired", "payment expired without appearing in wallet history")
            check = verify_payment_intent(intent, now=current)
            if not check.valid:
                if check.code == "expired":
                    self.store.mark_expired(
                        record.intent_id, "ambiguous broadcast not found before intent expiry", now=current
                    )
                    self._release_policy_budget(record, current)
                    raise PaymentError("expired", "intent expired without appearing in wallet history")
                raise PaymentError(check.code, check.message)
            raise PaymentError(
                "reconciliation_required",
                "previous broadcast outcome is unknown; reconcile against wallet history before a reviewed retry",
            )

        # STATUS_APPROVED: the only state from which a new broadcast may start.
        # Policy-bound payments must still have a current, matching authorization.
        self._assert_policy_for_new_broadcast(record, intent, current)
        check = verify_payment_intent(intent, now=current)
        if not check.valid:
            if check.code == "expired":
                self.store.mark_expired(record.intent_id, "payment intent expired before broadcast", now=current)
                self._release_policy_budget(record, current)
            raise PaymentError(check.code, check.message)

        claimed, is_owner = self.store.claim_broadcast(record.intent_id, now=current)
        if not is_owner:
            # Lost the claim to another caller or a concurrent state change.
            # Re-enter execute; it will inspect, refresh or reconcile without sending.
            return self.execute(intent, now=current)

        try:
            txid = self.wallet.send_shielded(claimed.recipient_address, claimed.amount_zatoshis, claimed.memo)
        except ZecdAdapterError as exc:
            if exc.code in DEFINITE_SEND_REJECTION_CODES:
                self.store.mark_failed(claimed.intent_id, f"{exc.code}: {exc.message}", now=current)
                self._release_policy_budget(claimed, current)
                raise PaymentError("broadcast_rejected", f"{exc.code}: {exc.message}") from exc
            self.store.mark_unknown(claimed.intent_id, f"{exc.code}: {exc.message}", now=current)
            raise PaymentError(
                "broadcast_outcome_unknown",
                f"{exc.code}: {exc.message}; outcome recorded as unknown, reconcile before any retry",
            ) from exc
        except Exception as exc:  # unexpected wallet/transport failure: assume ambiguous
            detail = f"{type(exc).__name__}: {exc}"
            self.store.mark_unknown(claimed.intent_id, detail, now=current)
            raise PaymentError("broadcast_outcome_unknown", f"{detail}; reconcile before any retry") from exc
        if not _is_canonical_txid(txid):
            # The wallet may or may not have broadcast the transaction; never record a
            # malformed identifier as a known broadcast and never auto-resend.
            detail = "wallet returned a malformed transaction id; broadcast outcome is unknown"
            self.store.mark_unknown(claimed.intent_id, detail, now=current)
            raise PaymentError("broadcast_outcome_unknown", f"{detail}; reconcile before any retry")
        return self.store.mark_broadcast(claimed.intent_id, txid, now=current)

    def reconcile(self, intent_id: str, *, now: int | None = None) -> PaymentRecord:
        current = self._now(now)
        record = self.store.get(intent_id)
        if record is None:
            raise PaymentError("payment_not_found", f"no payment record for intent_id {intent_id!r}")
        if record.status in (STATUS_BROADCAST, STATUS_BROADCASTING, STATUS_BROADCAST_UNKNOWN):
            record = self._reconcile_record(record, current)
            if record.status in (STATUS_BROADCASTING, STATUS_BROADCAST_UNKNOWN) and current >= record.expires_at:
                record = self.store.mark_expired(
                    intent_id, "ambiguous broadcast not found in wallet history before intent expiry", now=current
                )
                self._release_policy_budget(record, current)
        return record

    def retry_after_review(
        self,
        intent: dict[str, Any],
        *,
        note: str,
        now: int | None = None,
    ) -> PaymentRecord:
        """Explicit manual retry of an unknown outcome after human review."""
        self._require_trust("payment.execute")
        current = self._now(now)
        if not isinstance(note, str) or not note.strip():
            raise PaymentError("review_note_required", "a non-empty manual review note is required")
        record = self._require_record(intent)
        if record.status not in (STATUS_BROADCAST_UNKNOWN, STATUS_BROADCASTING) or record.txid is not None:
            raise PaymentError("manual_retry_not_applicable", f"payment is in status {record.status}")
        record = self._reconcile_record(record, current)
        if record.status in (STATUS_BROADCAST, STATUS_CONFIRMED):
            return record
        if record.status == STATUS_EXPIRED:
            raise PaymentError("payment_expired", "payment expired without appearing in wallet history")
        if current >= record.expires_at:
            self.store.mark_expired(record.intent_id, "intent expired before reviewed retry", now=current)
            self._release_policy_budget(record, current)
            raise PaymentError("expired", "intent expired; a new intent is required")
        self.store.transition_to_approved_after_review(record.intent_id, note, now=current)
        return self.execute(intent, now=current)

    def wait_for_settlement(
        self,
        intent_id: str,
        *,
        timeout_seconds: int | None = None,
        poll_interval_seconds: int | None = None,
    ) -> PaymentRecord:
        timeout = self.confirm_timeout_seconds if timeout_seconds is None else timeout_seconds
        poll = self.poll_interval_seconds if poll_interval_seconds is None else poll_interval_seconds
        deadline = self._now(None) + timeout
        last_transient: str | None = None
        while True:
            record = self.store.get(intent_id)
            if record is None:
                raise PaymentError("payment_not_found", f"no payment record for intent_id {intent_id!r}")
            if record.terminal:
                return record
            now = self._now(None)
            try:
                if record.status == STATUS_BROADCAST:
                    record = self._refresh(record, now)
                elif record.status in (STATUS_BROADCAST_UNKNOWN, STATUS_BROADCASTING):
                    record = self.reconcile(intent_id, now=now)
                elif record.status == STATUS_APPROVED:
                    raise PaymentError("not_broadcast", "approved payment has not been broadcast yet")
            except PaymentError as exc:
                if exc.code in ("status_unavailable", "reconciliation_unavailable"):
                    last_transient = f"{exc.code}: {exc.message}"
                else:
                    raise
            if record.terminal:
                return record
            if self._now(None) >= deadline:
                detail = f"; last transient error: {last_transient}" if last_transient else ""
                raise PaymentError(
                    "confirmation_timeout",
                    f"payment {intent_id} not confirmed with {self.min_confirmations} confirmation(s) "
                    f"in {timeout}s; status={record.status} confirmations={record.confirmations}{detail}",
                )
            self._sleep(poll)
