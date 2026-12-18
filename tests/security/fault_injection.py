"""Deterministic fault-injection helpers for the Milestone 007 security suite.

No sleeps, no network, no real wallet: failures are triggered by explicit
callables/exception queues so every scenario is reproducible.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Callable, Iterable

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.approvals import ApprovalPolicy, create_approval
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent
from cipherus.payments import PaymentOrchestrator, PaymentStore
from cipherus.policies import TreasuryPolicy
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from cipherus.zcash_zecd import ZecdAdapterError

NOW = 1_800_000_000
TAZ = 100_000_000


class StepClock:
    """Deterministic clock: calling sleep advances time instead of sleeping."""

    def __init__(self, start: int = NOW, step: int = 10):
        self.t = int(start)
        self.step = step

    def __call__(self) -> int:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += max(int(seconds), self.step)

    def advance(self, seconds: int) -> None:
        self.t += seconds
TXID = "ab" * 32
TXID2 = "cd" * 32
BLOCK_HASH = "00" * 32
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
OTHER_RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
ISSUER = IssuerKeyPair.from_private_bytes(bytes([1]) * 32)
TREASURY = IssuerKeyPair.from_private_bytes(bytes([11]) * 32)
COMPLIANCE = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)
RISK = IssuerKeyPair.from_private_bytes(bytes([13]) * 32)
ROLE_KEYS = {"treasury": TREASURY, "compliance": COMPLIANCE, "risk": RISK}


def tx_status(
    confirmations: int = 1,
    *,
    txid: Any = TXID,
    confirmed: bool | None = None,
    block_height: Any = 100,
    block_hash: Any = BLOCK_HASH,
    tip: int = 101,
    status_text: str | None = None,
) -> SimpleNamespace:
    if confirmed is None:
        confirmed = confirmations >= 1
    return SimpleNamespace(
        txid=txid,
        status=status_text if status_text is not None else ("confirmed" if confirmed else "pending"),
        confirmations=confirmations,
        confirmed=confirmed,
        block_height=block_height if confirmations > 0 else None,
        block_hash=block_hash if confirmations > 0 else None,
        chain_tip=tip,
    )


class FaultyWallet:
    """Fake wallet whose send/status/history behaviour is scripted deterministically.

    ``send_behavior``: ``None`` -> returns TXID; an Exception instance/class -> raised;
    a callable ``(recipient, amount, memo) -> txid`` (may raise).
    ``statuses``: queue of statuses/exceptions/callables ``(txid) -> status``; when
    exhausted, raises AssertionError to expose unexpected polling.
    ``history``: Exception (raised), list, or callable ``() -> list``.
    """

    def __init__(
        self,
        *,
        send_behavior: Any = None,
        statuses: Iterable[Any] | None = None,
        history: Any = None,
    ):
        self.send_behavior = send_behavior
        self.statuses = list(statuses or [])
        self.history = history
        self.send_calls: list[tuple[str, int, str]] = []
        self.status_calls: list[str] = []
        self.history_calls = 0

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_calls.append((recipient, amount_zatoshis, memo))
        behavior = self.send_behavior
        if behavior is None:
            return TXID
        if isinstance(behavior, BaseException):
            raise behavior
        if isinstance(behavior, type) and issubclass(behavior, BaseException):
            raise behavior("injected send failure")
        if callable(behavior):
            return behavior(recipient, amount_zatoshis, memo)
        return behavior

    def transaction_status(self, txid: str):
        self.status_calls.append(txid)
        if not self.statuses:
            raise AssertionError("unexpected transaction_status call")
        item = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, type) and issubclass(item, BaseException):
            raise item("injected status failure")
        if callable(item):
            return item(txid)
        return item

    def list_transactions(self, *, count: int = 200, skip: int = 0):
        self.history_calls += 1
        history = self.history
        if history is None:
            return []
        if isinstance(history, BaseException):
            raise history
        if callable(history):
            return history()
        return list(history)


def send_rpc_error(code: str = "rpc_unavailable", message: str = "backend unavailable") -> ZecdAdapterError:
    return ZecdAdapterError(code, message)


def make_intent(
    *,
    amount: int = 20_000,
    invoice_id: str = "INV-SEC-1",
    recipient: str = RECIPIENT,
    purpose: str = "Security audit test",
    now: int = NOW,
    ttl: int = 3_600,
    intent_id: str | None = None,
    issuer: IssuerKeyPair = ISSUER,
) -> dict[str, Any]:
    return create_payment_intent(
        issuer,
        recipient_address=recipient,
        amount=amount,
        invoice_id=invoice_id,
        purpose=purpose,
        now=now,
        ttl_seconds=ttl,
        intent_id=intent_id,
    )


def approval_set(intent: dict[str, Any], decision: Any = None, *, roles: Iterable[str] = ("treasury", "compliance"), now: int = NOW + 1) -> list[dict[str, Any]]:
    return [
        create_approval(intent, ROLE_KEYS[role], role, now=now, decision=decision)
        for role in roles
    ]


class PolicyStack:
    """PolicyStore + PolicyEngine + PaymentStore + PaymentOrchestrator on temp paths."""

    def __init__(
        self,
        tmp_path,
        *,
        policy: TreasuryPolicy | None = None,
        wallet: Any = None,
        key_management: Any = None,
        approval_policy: ApprovalPolicy | None = None,
        name: str = "state",
        clock_now: int = NOW,
        min_confirmations: int = 1,
        clock: Any = None,
        sleep: Any = None,
    ):
        self.policy = policy or TreasuryPolicy()
        db = tmp_path / f"{name}.sqlite3"
        self.clock = clock if clock is not None else (lambda: clock_now)
        self.sleep = sleep if sleep is not None else (lambda _seconds: None)
        self.policy_store = PolicyStore(db)
        self.policy_store.add_policy(self.policy, now=NOW)
        self.engine = PolicyEngine(self.policy_store, clock=self.clock)
        self.payment_store = PaymentStore(tmp_path / f"{name}-payments.sqlite3")
        self.wallet = wallet or FaultyWallet()
        self.orchestrator = PaymentOrchestrator(
            self.wallet,
            self.payment_store,
            policy=approval_policy,
            policy_engine=self.engine,
            key_management=key_management,
            min_confirmations=min_confirmations,
            confirm_timeout_seconds=120,
            poll_interval_seconds=10,
            clock=self.clock,
            sleep=self.sleep,
        )

    def approve_default(self, intent: dict[str, Any], *, now: int = NOW + 1, roles: Iterable[str] = ("treasury", "compliance")):
        decision = self.engine.evaluate(intent, now=now)
        approvals = approval_set(intent, decision, roles=roles, now=now)
        record = self.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=now + 1)
        return decision, record


def asset_snapshot(store_path) -> dict[str, Any]:
    """Read-only inspection of payment/reservation state for invariant assertions."""
    import sqlite3

    conn = sqlite3.connect(str(store_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        snapshot: dict[str, Any] = {}
        if "payments" in tables:
            snapshot["payments"] = [dict(row) for row in conn.execute("SELECT * FROM payments ORDER BY created_at, intent_id")]
        if "budget_reservations" in tables:
            snapshot["reservations"] = [dict(row) for row in conn.execute("SELECT * FROM budget_reservations ORDER BY created_at, decision_id")]
        if "policy_decisions" in tables:
            snapshot["decisions"] = [dict(row) for row in conn.execute("SELECT * FROM policy_decisions ORDER BY seq")]
        return snapshot
    finally:
        conn.close()
