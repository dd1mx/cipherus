from __future__ import annotations

import base64
import dataclasses
import json
import sqlite3
import uuid
from types import SimpleNamespace

import pytest

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.approvals import create_approval
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent
from cipherus.payments import (
    PaymentError,
    PaymentOrchestrator,
    PaymentStore,
    STATUS_APPROVED,
    STATUS_BROADCAST,
    STATUS_BROADCAST_UNKNOWN,
    STATUS_CONFIRMED,
    STATUS_FAILED,
)
from cipherus.policies import (
    AMOUNT_ABOVE_MAXIMUM,
    APPROVAL_REQUIRED,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DUPLICATE_INVOICE,
    NEW_RECIPIENT,
    POLICY_ALLOWED,
    POLICY_EXPIRED,
    POLICY_SUPERSEDED,
    PolicyError,
    TreasuryPolicy,
)
from cipherus.policy import PolicyEngine
from cipherus.policy_store import (
    RESERVATION_COMMITTED,
    RESERVATION_RELEASED,
    RESERVATION_RESERVED,
    PolicyStore,
)
from cipherus.zcash_zecd import ZecdAdapterError

NOW = 1_800_000_000
TAZ = 100_000_000
TXID = "ab" * 32
BLOCK_HASH = "00" * 32
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
ISSUER = IssuerKeyPair.from_private_bytes(bytes([1]) * 32)
TREASURY = IssuerKeyPair.from_private_bytes(bytes([11]) * 32)
COMPLIANCE = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)
RISK = IssuerKeyPair.from_private_bytes(bytes([13]) * 32)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def tx_status(confirmations: int, *, block_height: int = 100, tip: int = 100):
    return SimpleNamespace(
        txid=TXID,
        status="confirmed" if confirmations >= 1 else "pending",
        confirmations=confirmations,
        confirmed=confirmations >= 1,
        block_height=block_height if confirmations > 0 else None,
        block_hash=BLOCK_HASH if confirmations > 0 else None,
        chain_tip=tip,
    )


class Clock:
    def __init__(self, start: int):
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class FakeWallet:
    def __init__(self, *, txid: str = TXID, statuses=None, history=None, send_behavior=None):
        self.txid = txid
        self.statuses = list(statuses or [])
        self.history = history if isinstance(history, Exception) else list(history or [])
        self.send_behavior = send_behavior if send_behavior is not None else txid
        self.send_calls: list[tuple[str, int, str]] = []

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_calls.append((recipient, amount_zatoshis, memo))
        if isinstance(self.send_behavior, Exception):
            raise self.send_behavior
        if callable(self.send_behavior):
            return self.send_behavior(recipient, amount_zatoshis, memo)
        return self.send_behavior

    def transaction_status(self, txid: str):
        if not self.statuses:
            raise AssertionError("unexpected transaction_status call")
        if len(self.statuses) == 1:
            return self.statuses[0]
        result = self.statuses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    def list_transactions(self, *, count: int = 200, skip: int = 0):
        if isinstance(self.history, Exception):
            raise self.history
        return list(self.history)


def make_intent(
    *,
    recipient: str = RECIPIENT,
    amount: int = 20_000,
    invoice_id: str | None = None,
    intent_id: str | None = None,
    nonce_seed: int | None = None,
    created: int = NOW,
    ttl: int = 900,
):
    seed = nonce_seed if nonce_seed is not None else uuid.uuid4().int
    return create_payment_intent(
        ISSUER,
        recipient_address=recipient,
        amount=amount,
        invoice_id=invoice_id or f"INV-{uuid.uuid4().hex[:10]}",
        purpose="Policy integration test",
        created_at=created,
        expires_at=created + ttl,
        ttl_seconds=ttl,
        intent_id=intent_id or str(uuid.uuid4()),
        nonce=b64u(seed.to_bytes(32, "big")[:32]),
        now=created,
    )


def build(tmp_path, wallet: FakeWallet, *, policy: TreasuryPolicy | None = None, min_confirmations: int = 1):
    db = tmp_path / "state.sqlite3"
    clock = Clock(NOW)
    policy_store = PolicyStore(db)
    policy = policy or TreasuryPolicy()
    policy_store.add_policy(policy, now=NOW)
    engine = PolicyEngine(policy_store, clock=clock)
    payment_store = PaymentStore(db)
    orchestrator = PaymentOrchestrator(
        wallet,
        payment_store,
        policy_engine=engine,
        min_confirmations=min_confirmations,
        confirm_timeout_seconds=120,
        poll_interval_seconds=10,
        clock=clock,
        sleep=clock.sleep,
    )
    return engine, policy_store, payment_store, orchestrator, clock


def policy_approvals(decision, intent, clock, *, roles=("treasury", "compliance"), keys=None, ttl=600):
    keys = keys or {"treasury": TREASURY, "compliance": COMPLIANCE, "risk": RISK}
    now = int(clock())
    return [
        create_approval(
            intent,
            keys[role],
            role,
            decided_at=now,
            expires_at=now + ttl,
            ttl_seconds=ttl,
            now=now,
            decision=decision,
        )
        for role in roles
    ]


# ---------------------------------------------------------------------------
# Policy gating and approval/execution integration
# ---------------------------------------------------------------------------


def test_block_decision_never_reaches_payment_store_or_broadcaster(tmp_path):
    wallet = FakeWallet()
    engine, policy_store, payment_store, orch, clock = build(
        tmp_path, wallet, policy=TreasuryPolicy(max_amount_zatoshis=100)
    )
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in decision.reason_codes
    assert policy_store.get_reservation(decision.decision_id) is None

    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "policy_blocked"
    assert payment_store.get(intent["intent_id"]) is None
    assert wallet.send_calls == []
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 3)
    assert exc.value.code == "not_approved"
    assert wallet.send_calls == []


def test_require_approval_uses_existing_signed_approvals_bound_to_decision(tmp_path):
    wallet = FakeWallet(statuses=[tx_status(1)])
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet)
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 2
    assert NEW_RECIPIENT in decision.reason_codes

    # Legacy v1 approvals are rejected in policy mode.
    now = int(clock())
    legacy = [
        create_approval(intent, TREASURY, "treasury", decided_at=now, expires_at=now + 600, ttl_seconds=600, now=now),
        create_approval(intent, COMPLIANCE, "compliance", decided_at=now, expires_at=now + 600, ttl_seconds=600, now=now),
    ]
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, legacy, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "approval_not_bound_to_policy"
    assert payment_store.get(intent["intent_id"]) is None

    # v2 approvals are created through the existing signed approval system.
    approvals = policy_approvals(decision, intent, clock)
    record = orch.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 3)
    assert record.status == STATUS_APPROVED
    assert record.policy_decision_id == decision.decision_id
    assert record.policy_id == decision.policy_id
    assert record.policy_version == decision.policy_version == 1
    assert record.policy_hash == decision.policy_hash
    assert record.required_approvals == 2
    assert record.approvals_count == 2 and set(record.approval_roles) == {"treasury", "compliance"}
    assert wallet.send_calls == []  # approval alone never broadcasts

    broadcast = orch.execute(intent, now=NOW + 4)
    assert broadcast.status == STATUS_BROADCAST and broadcast.txid == TXID
    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED
    assert wallet.send_calls == [(RECIPIENT, 20_000, intent["invoice_id"])]
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_COMMITTED


def test_allow_trusted_recipient_follows_execution_path_without_approvals(tmp_path):
    wallet = FakeWallet(statuses=[tx_status(1)])
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet, policy=policy)
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_ALLOW and decision.required_approvals == 0
    assert set(decision.reason_codes) == {POLICY_ALLOWED, "TRUSTED_RECIPIENT"}
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RESERVED

    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, [{}], decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "approvals_not_required"
    assert payment_store.get(intent["intent_id"]) is None

    record = orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED and record.approvals_count == 0 and record.required_approvals == 0
    assert record.policy_decision_id == decision.decision_id
    broadcast = orch.execute(intent, now=NOW + 3)
    assert broadcast.status == STATUS_BROADCAST
    # Reservation is not committed until confirmation.
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RESERVED

    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_COMMITTED
    again = orch.execute(intent, now=NOW + 5000)
    assert again.status == STATUS_CONFIRMED and len(wallet.send_calls) == 1
    assert wallet.send_calls == [(RECIPIENT, 20_000, intent["invoice_id"])]


def test_policy_mode_requires_decision_id_and_legacy_mode_does_not_accept_one(tmp_path):
    wallet = FakeWallet()
    engine, _, payment_store, orch, clock = build(tmp_path, wallet)
    intent = make_intent()
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    approvals = policy_approvals(decision, intent, clock)
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, approvals, now=NOW + 2)
    assert exc.value.code == "policy_decision_required"
    assert wallet.send_calls == []

    legacy_store = PaymentStore(tmp_path / "legacy.sqlite3")
    legacy_orch = PaymentOrchestrator(wallet, legacy_store, clock=clock, sleep=clock.sleep)
    with pytest.raises(PaymentError) as exc:
        legacy_orch.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "policy_engine_required"


def test_policy_required_threshold_tier_is_enforced_by_approvals(tmp_path):
    wallet = FakeWallet(statuses=[tx_status(1)])
    policy = TreasuryPolicy(max_amount_zatoshis=100 * TAZ)  # 20 TAZ new recipient => tier 2 + extra 1 = 3
    engine, _, payment_store, orch, clock = build(tmp_path, wallet, policy=policy)
    intent = make_intent(amount=20 * TAZ)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 3

    two = policy_approvals(decision, intent, clock, roles=("treasury", "compliance"))
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, two, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "insufficient_approvals"
    assert payment_store.get(intent["intent_id"]) is None

    three = policy_approvals(decision, intent, clock, roles=("treasury", "compliance", "risk"))
    record = orch.approve(intent, three, decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED and record.required_approvals == 3 and record.approvals_count == 3
    assert wallet.send_calls == []


def test_required_role_policy_flow(tmp_path):
    wallet = FakeWallet()
    policy = TreasuryPolicy(
        approval_tiers=((0, 0),),
        required_approval_roles=("compliance",),
        new_recipient_extra_approvals=0,
    )
    engine, _, payment_store, orch, clock = build(tmp_path, wallet, policy=policy)
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 1
    assert decision.required_roles == ("compliance",)

    wrong = policy_approvals(decision, intent, clock, roles=("treasury",))
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, wrong, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "missing_required_role"
    right = policy_approvals(decision, intent, clock, roles=("compliance",))
    record = orch.approve(intent, right, decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED and record.approval_roles == ("compliance",)


def test_duplicate_invoice_second_intent_is_blocked_before_approval(tmp_path):
    wallet = FakeWallet()
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))  # first payment ALLOW for simplicity
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet, policy=policy)
    invoice = "INV-DUP-FLOW"
    first_intent = make_intent(amount=20_000, invoice_id=invoice)
    first_decision = orch.evaluate_policy(first_intent, now=NOW + 1)
    assert first_decision.decision == DECISION_ALLOW
    orch.approve(first_intent, [], decision_id=first_decision.decision_id, now=NOW + 2)

    second_intent = make_intent(amount=20_000, invoice_id=invoice)
    second_decision = orch.evaluate_policy(second_intent, now=NOW + 3)
    assert second_decision.decision == DECISION_BLOCK and DUPLICATE_INVOICE in second_decision.reason_codes
    assert policy_store.get_reservation(second_decision.decision_id) is None
    with pytest.raises(PaymentError) as exc:
        orch.approve(second_intent, [], decision_id=second_decision.decision_id, now=NOW + 4)
    assert exc.value.code == "policy_blocked"
    assert payment_store.get(second_intent["intent_id"]) is None
    assert len(payment_store.list_all()) == 1
    assert wallet.send_calls == []


# ---------------------------------------------------------------------------
# Policy changes, expiry and tampering
# ---------------------------------------------------------------------------


def test_policy_change_after_approval_blocks_execution_without_reevaluation(tmp_path):
    wallet = FakeWallet()
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet)
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    approvals = policy_approvals(decision, intent, clock)
    record = orch.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED

    v2 = policy_store.get_active_policy("cipherus-treasury").next_version(trusted_recipients=(RECIPIENT,))
    policy_store.add_policy(v2, now=NOW + 3)

    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 4)
    assert exc.value.code == "policy_superseded"
    failed = payment_store.get(intent["intent_id"])
    assert failed.status == STATUS_FAILED and failed.txid is None
    assert "policy_superseded" in failed.last_error
    assert wallet.send_calls == []
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RELEASED

    # The old decision can no longer be used for approval.
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 5)
    assert exc.value.code == "policy_superseded"
    # Evaluating the same intent under the new policy must not silently authorize it.
    reevaluated = engine.evaluate(intent, now=NOW + 6)
    assert reevaluated.decision == DECISION_BLOCK and POLICY_SUPERSEDED in reevaluated.reason_codes
    assert policy_store.get_reservation(reevaluated.decision_id) is None
    assert wallet.send_calls == []


def test_policy_change_before_approval_rejects_old_decision_and_approvals(tmp_path):
    wallet = FakeWallet()
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet)
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    approvals = policy_approvals(decision, intent, clock)
    policy_store.add_policy(
        policy_store.get_active_policy("cipherus-treasury").next_version(max_amount_zatoshis=5 * TAZ), now=NOW + 2
    )
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 3)
    assert exc.value.code == "policy_superseded"
    assert payment_store.get(intent["intent_id"]) is None
    assert wallet.send_calls == []


def test_policy_expiry_after_approval_blocks_execution(tmp_path):
    wallet = FakeWallet()
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,), expires_at=NOW + 100)
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet, policy=policy)
    intent = make_intent(amount=20_000, ttl=900)
    decision = orch.evaluate_policy(intent, now=NOW + 10)
    assert decision.decision == DECISION_ALLOW
    orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 11)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 100)
    assert exc.value.code == "policy_expired"
    failed = payment_store.get(intent["intent_id"])
    assert failed.status == STATUS_FAILED and failed.txid is None
    assert wallet.send_calls == []
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RELEASED


def test_decision_tampering_in_sqlite_fails_closed(tmp_path):
    wallet = FakeWallet()
    engine, policy_store, payment_store, orch, clock = build(
        tmp_path, wallet, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    )
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_ALLOW
    orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)

    raw = sqlite3.connect(tmp_path / "state.sqlite3")
    try:
        row = raw.execute(
            "SELECT decision_json FROM policy_decisions WHERE decision_id = ?", (decision.decision_id,)
        ).fetchone()
        data = json.loads(row[0])
        data["explanation"] = "tampered"
        raw.execute(
            "UPDATE policy_decisions SET decision_json = ? WHERE decision_id = ?",
            (json.dumps(data, separators=(",", ":"), sort_keys=True), decision.decision_id),
        )
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(PolicyError) as exc:
        engine.get_decision(decision.decision_id)
    assert exc.value.code == "decision_integrity_error"
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 3)
    assert exc.value.code == "decision_integrity_error"
    assert wallet.send_calls == []
    assert payment_store.get(intent["intent_id"]).status == STATUS_FAILED


def test_policy_tampering_after_approval_fails_closed(tmp_path):
    wallet = FakeWallet()
    engine, policy_store, payment_store, orch, clock = build(
        tmp_path, wallet, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    )
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)

    raw = sqlite3.connect(tmp_path / "state.sqlite3")
    try:
        raw.execute("DROP TRIGGER treasury_policies_no_update")
        row = raw.execute(
            "SELECT policy_json FROM treasury_policies WHERE policy_id = ? AND version = 1", ("cipherus-treasury",)
        ).fetchone()
        data = json.loads(row[0])
        data["trusted_recipients"] = []
        raw.execute(
            "UPDATE treasury_policies SET policy_json = ? WHERE policy_id = ? AND version = 1",
            (json.dumps(data, separators=(",", ":"), sort_keys=True), "cipherus-treasury"),
        )
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 3)
    assert exc.value.code == "policy_integrity_error"
    assert wallet.send_calls == []
    assert payment_store.get(intent["intent_id"]).status == STATUS_FAILED
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RELEASED


# ---------------------------------------------------------------------------
# Reconciliation, idempotency and budget lifecycle in policy mode
# ---------------------------------------------------------------------------


def test_policy_payment_reconciliation_after_ambiguous_broadcast_still_works(tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_timeout", "timed out after submit"),
        statuses=[tx_status(1, block_height=110, tip=110)],
        history=[],
    )
    engine, policy_store, payment_store, orch, clock = build(
        tmp_path, wallet, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    )
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    assert decision.decision == DECISION_ALLOW
    orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)

    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 3)
    assert exc.value.code == "broadcast_outcome_unknown"
    record = payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST_UNKNOWN and record.txid is None
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RESERVED
    assert len(wallet.send_calls) == 1

    # Still no blind resend before history contains the transaction.
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 4)
    assert exc.value.code == "reconciliation_required"
    assert len(wallet.send_calls) == 1

    wallet.history = [
        {
            "txid": TXID,
            "category": "send",
            "address": RECIPIENT,
            "amountZat": -20_000,
            "memoStr": intent["invoice_id"],
            "time": NOW + 3,
        }
    ]
    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID
    assert len(wallet.send_calls) == 1
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_COMMITTED
    assert orch.execute(intent, now=NOW + 100) == settled
    assert len(wallet.send_calls) == 1


def test_definite_rejection_marks_failed_and_releases_policy_budget(tmp_path):
    wallet = FakeWallet(send_behavior=ZecdAdapterError("rpc_-26", "rejected by node"))
    engine, policy_store, payment_store, orch, clock = build(
        tmp_path, wallet, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    )
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 3)
    assert exc.value.code == "broadcast_rejected"
    failed = payment_store.get(intent["intent_id"])
    assert failed.status == STATUS_FAILED and failed.txid is None
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RELEASED
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 4)
    assert exc.value.code == "payment_failed"
    assert len(wallet.send_calls) == 1


def test_budget_reservation_released_when_payment_intent_expires_before_broadcast(tmp_path):
    wallet = FakeWallet()
    policy = TreasuryPolicy(
        max_amount_zatoshis=100,
        daily_limit_zatoshis=100,
        monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
        approval_tiers=((0, 0),),
        new_recipient_extra_approvals=0,
    )
    engine, policy_store, payment_store, orch, clock = build(tmp_path, wallet, policy=policy)
    first = make_intent(amount=60, invoice_id="INV-EXP-1", ttl=60)
    second = make_intent(amount=60, invoice_id="INV-EXP-2", created=NOW + 50, ttl=600)
    d1 = orch.evaluate_policy(first, now=NOW + 1)
    assert d1.decision == DECISION_ALLOW
    orch.approve(first, [], decision_id=d1.decision_id, now=NOW + 2)
    d2 = orch.evaluate_policy(second, now=NOW + 51)
    assert d2.decision == DECISION_BLOCK  # first reservation active (expires NOW+60)
    with pytest.raises(PaymentError) as exc:
        orch.execute(first, now=NOW + 60)  # intent expired before broadcast
    assert exc.value.code == "expired"
    assert policy_store.get_reservation(d1.decision_id)["status"] == RESERVATION_RELEASED
    retry_second = make_intent(amount=60, invoice_id="INV-EXP-3", created=NOW + 60, ttl=600)
    d3 = orch.evaluate_policy(retry_second, now=NOW + 60)
    assert d3.decision == DECISION_ALLOW  # budget released
    assert wallet.send_calls == []


def test_reservation_is_committed_only_after_confirmation(tmp_path):
    wallet = FakeWallet(statuses=[tx_status(0, tip=100), tx_status(2, block_height=100, tip=101)])
    engine, policy_store, payment_store, orch, clock = build(
        tmp_path, wallet, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    )
    intent = make_intent(amount=20_000)
    decision = orch.evaluate_policy(intent, now=NOW + 1)
    orch.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)
    orch.execute(intent, now=NOW + 3)
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_RESERVED
    pending = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    # First status poll is 0-conf; wait sleeps then sees 2 confirmations.
    assert pending.status == STATUS_CONFIRMED and pending.confirmations == 2
    assert policy_store.get_reservation(decision.decision_id)["status"] == RESERVATION_COMMITTED


def test_legacy_payment_schema_is_migrated_in_place(tmp_path):
    db = tmp_path / "legacy-payments.sqlite3"
    raw = sqlite3.connect(db)
    raw.executescript(
        """
        CREATE TABLE payments (
            intent_id TEXT PRIMARY KEY, intent_hash TEXT NOT NULL, invoice_id TEXT NOT NULL,
            recipient_address TEXT NOT NULL, amount_zatoshis INTEGER NOT NULL, memo TEXT NOT NULL,
            expires_at INTEGER NOT NULL, status TEXT NOT NULL, txid TEXT UNIQUE,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, approved_at INTEGER NOT NULL,
            broadcast_at INTEGER, confirmed_at INTEGER, confirmations INTEGER NOT NULL DEFAULT 0,
            block_height INTEGER, block_hash TEXT, last_error TEXT, review_note TEXT,
            approvals_count INTEGER NOT NULL DEFAULT 0, approval_roles TEXT NOT NULL DEFAULT '[]'
        );
        """
    )
    raw.commit()
    raw.close()

    store = PaymentStore(db)
    conn = sqlite3.connect(db)
    try:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(payments)")}
    finally:
        conn.close()
    assert {"policy_decision_id", "policy_id", "policy_version", "policy_hash", "required_approvals"} <= columns

    # Legacy path still works after migration; new columns default to NULL.
    wallet = FakeWallet(statuses=[tx_status(1)])
    clock = Clock(NOW)
    orch = PaymentOrchestrator(wallet, store, clock=clock, sleep=clock.sleep)
    intent = make_intent(amount=20_000)
    now = NOW
    approvals = [
        create_approval(intent, TREASURY, "treasury", decided_at=now, expires_at=now + 600, ttl_seconds=600, now=now),
        create_approval(intent, COMPLIANCE, "compliance", decided_at=now, expires_at=now + 600, ttl_seconds=600, now=now),
    ]
    record = orch.approve(intent, approvals, now=now)
    assert record.policy_decision_id is None and record.required_approvals is None
    orch.execute(intent, now=now + 1)
    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=30, poll_interval_seconds=5)
    assert settled.status == STATUS_CONFIRMED
