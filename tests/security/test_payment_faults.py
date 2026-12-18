"""Milestone 007: payment execution fault injection and state-transition matrix."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from cipherus.payments import (
    PaymentError,
    STATUS_APPROVED,
    STATUS_BROADCAST,
    STATUS_BROADCAST_UNKNOWN,
    STATUS_BROADCASTING,
    STATUS_CONFIRMED,
    STATUS_EXPIRED,
    STATUS_FAILED,
)
from cipherus.zcash_zecd import ZecdAdapterError
from security.fault_injection import (
    NOW,
    OTHER_RECIPIENT,
    RECIPIENT,
    TXID,
    TXID2,
    FaultyWallet,
    PolicyStack,
    approval_set,
    make_intent,
    send_rpc_error,
    tx_status,
    StepClock,
)


def approved_stack(tmp_path, wallet, *, policy=None, name="state"):
    stack = PolicyStack(tmp_path, wallet=wallet, policy=policy, name=name)
    intent = make_intent(invoice_id=f"INV-{name}")
    stack.approve_default(intent, now=NOW + 1)
    return stack, intent


def reservation(stack, decision_id):
    return stack.policy_store.get_reservation(decision_id)


# ---------------------------------------------------------------------------
# Broadcast failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("behavior", "expected_code"),
    [
        (send_rpc_error("rpc_unavailable", "connection refused"), "broadcast_outcome_unknown"),
        (TimeoutError("timed out before transmission"), "broadcast_outcome_unknown"),
        (ConnectionResetError("connection reset after transmission"), "broadcast_outcome_unknown"),
        (RuntimeError("wallet process crashed"), "broadcast_outcome_unknown"),
        ({"unexpected": "dict"}, "broadcast_outcome_unknown"),
    ],
)
def test_ambiguous_broadcast_failures_are_recorded_unknown_never_failed_or_resent(tmp_path, behavior, expected_code):
    wallet = FaultyWallet(send_behavior=behavior, statuses=[])
    stack, intent = approved_stack(tmp_path, wallet)
    decision_id = stack.engine.evaluate(intent, now=NOW + 1).decision_id
    record_before = stack.payment_store.get(intent["intent_id"])
    assert record_before.status == STATUS_APPROVED

    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert exc.value.code == expected_code
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST_UNKNOWN and record.txid is None
    assert record.last_error
    assert len(wallet.send_calls) == 1
    # Budget is neither released nor committed for an ambiguous outcome.
    assert reservation(stack, decision_id)["status"] == "reserved"

    # Execute again without evidence must refuse to rebroadcast.
    with pytest.raises(PaymentError) as exc2:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert exc2.value.code == "reconciliation_required"
    assert len(wallet.send_calls) == 1
    # Explicit reconcile with empty history leaves it unresolved.
    reconciled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 12)
    assert reconciled.status == STATUS_BROADCAST_UNKNOWN and reconciled.txid is None
    assert reservation(stack, decision_id)["status"] == "reserved"


def test_definite_wallet_rejection_marks_failed_releases_reservation_and_never_resends(tmp_path):
    wallet = FaultyWallet(send_behavior=send_rpc_error("rpc_-26", "transaction rejected by node"))
    stack, intent = approved_stack(tmp_path, wallet)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert exc.value.code == "broadcast_rejected"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_FAILED and record.txid is None
    assert reservation(stack, decision.decision_id)["status"] == "released"
    assert len(wallet.send_calls) == 1
    with pytest.raises(PaymentError) as again:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert again.value.code == "payment_failed"
    assert len(wallet.send_calls) == 1


def test_wallet_accepts_then_response_lost_reconciles_history_without_resending(tmp_path):
    tx_seen = {"txid": None}

    def send_then_lose_response(recipient, amount, memo):
        tx_seen["txid"] = TXID
        raise TimeoutError("response lost after wallet accepted transaction")

    history_entry = {
        "category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -20_000,
        "time": NOW + 11, "memoStr": "INV-seen",
    }
    wallet = FaultyWallet(
        send_behavior=send_then_lose_response,
        history=lambda: [history_entry] if tx_seen["txid"] else [],
        statuses=[tx_status(2, txid=TXID)],
    )
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-seen")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN

    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 12)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID and settled.confirmations == 2
    assert settled.block_hash == "00" * 32
    assert reservation(stack, decision.decision_id)["status"] == "committed"
    assert len(wallet.send_calls) == 1  # reconciliation never broadcasts
    # Further execute/reconcile calls on confirmed records stay idempotent.
    assert stack.orchestrator.execute(intent, now=NOW + 13).status == STATUS_CONFIRMED
    assert stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 14).status == STATUS_CONFIRMED
    assert len(wallet.send_calls) == 1


@pytest.mark.parametrize(
    "bad_txid",
    ["not-a-txid", "ab" * 31 + "zz", "AB" * 32, "ab" * 31, "ab" * 33, "", None, 12345, ["ab" * 32]],
)
def test_malformed_wallet_txid_is_unknown_never_recorded_as_broadcast(tmp_path, bad_txid):
    wallet = FaultyWallet(send_behavior=lambda recipient, amount, memo: bad_txid, history=[])
    stack, intent = approved_stack(tmp_path, wallet)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert exc.value.code == "broadcast_outcome_unknown"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST_UNKNOWN and record.txid is None
    assert "malformed transaction id" in (record.last_error or "")
    assert len(wallet.send_calls) == 1
    # A later execute must reconcile, not resend.
    with pytest.raises(PaymentError) as second:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert second.value.code == "reconciliation_required"
    assert len(wallet.send_calls) == 1


def test_payment_store_rejects_invalid_txid_and_unclaimed_transitions(tmp_path):
    stack, intent = approved_stack(tmp_path, FaultyWallet())
    intent_id = intent["intent_id"]
    store = stack.payment_store
    # Direct store API cannot attach a malformed txid.
    for bad in ("garbage", "AB" * 32, "ab" * 31, None, 123):
        with pytest.raises(PaymentError) as exc:
            store.mark_broadcast(intent_id, bad, now=NOW + 10)  # type: ignore[arg-type]
        assert exc.value.code == "invalid_txid"
    # APPROVED -> BROADCAST without the atomic claim is rejected.
    with pytest.raises(PaymentError) as exc:
        store.mark_broadcast(intent_id, TXID, now=NOW + 10)
    assert exc.value.code == "invalid_transition"
    assert store.get(intent_id).status == STATUS_APPROVED and store.get(intent_id).txid is None
    # Direct claim is required; second claim loses.
    claimed, owner = store.claim_broadcast(intent_id, now=NOW + 11)
    assert owner is True and claimed.status == STATUS_BROADCASTING
    _, second_owner = store.claim_broadcast(intent_id, now=NOW + 12)
    assert second_owner is False
    # Unknown -> broadcast with txid is allowed during reconciliation; conflicting txid is rejected.
    store.mark_unknown(intent_id, "ambiguous", now=NOW + 12)
    marked = store.mark_broadcast(intent_id, TXID, now=NOW + 13)
    assert marked.status == STATUS_BROADCAST and marked.txid == TXID
    with pytest.raises(PaymentError) as exc:
        store.mark_broadcast(intent_id, TXID2, now=NOW + 14)
    assert exc.value.code == "intent_conflict"
    # Invalid transitions from terminal states.
    confirmed = store.mark_confirmed(intent_id, confirmations=1, block_height=100, block_hash="00" * 32, now=NOW + 15)
    assert confirmed.status == STATUS_CONFIRMED
    with pytest.raises(PaymentError) as exc:
        store.mark_failed(intent_id, "cannot fail confirmed", now=NOW + 16)
    assert exc.value.code == "invalid_transition"
    with pytest.raises(PaymentError) as exc:
        store.mark_expired(intent_id, "cannot expire confirmed", now=NOW + 16)
    assert exc.value.code == "invalid_transition"


def test_wallet_status_temporarily_unavailable_preserves_broadcast_state(tmp_path):
    wallet = FaultyWallet(statuses=[send_rpc_error("rpc_unavailable", "status backend down")])
    stack, intent = approved_stack(tmp_path, wallet)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    broadcast = stack.orchestrator.execute(intent, now=NOW + 10)
    assert broadcast.status == STATUS_BROADCAST and broadcast.txid == TXID
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert exc.value.code == "status_unavailable"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST and record.confirmations == 0
    assert reservation(stack, decision.decision_id)["status"] == "reserved"
    assert len(wallet.send_calls) == 1
    # Reconcile keeps the known txid/broadcast state when status polling is unavailable.
    unchanged = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 12)
    assert unchanged.status == STATUS_BROADCAST and unchanged.txid == TXID and unchanged.confirmations == 0
    assert reservation(stack, decision.decision_id)["status"] == "reserved"
    assert len(wallet.send_calls) == 1


def test_wait_for_settlement_tolerates_transient_status_failure_then_confirms(tmp_path):
    clock = StepClock(NOW, step=10)
    wallet = FaultyWallet(
        statuses=[
            send_rpc_error("rpc_unavailable", "temporary"),
            tx_status(0, confirmed=False),
            tx_status(1, confirmed=True, block_height=101, block_hash="11" * 32),
        ]
    )
    stack = PolicyStack(tmp_path, wallet=wallet, clock=clock, sleep=clock.sleep)
    intent = make_intent(invoice_id="INV-state")
    stack.approve_default(intent, now=NOW + 1)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.execute(intent, now=NOW + 10)
    settled = stack.orchestrator.wait_for_settlement(intent["intent_id"], timeout_seconds=120, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED and settled.confirmations == 1 and settled.block_hash == "11" * 32
    assert reservation(stack, decision.decision_id)["status"] == "committed"
    assert len(wallet.send_calls) == 1


def test_wait_for_settlement_times_out_without_failing_or_unresolving_payment(tmp_path):
    clock = StepClock(NOW, step=10)
    wallet = FaultyWallet(statuses=[send_rpc_error("rpc_unavailable", "still down")])
    stack = PolicyStack(tmp_path, wallet=wallet, clock=clock, sleep=clock.sleep)
    intent = make_intent(invoice_id="INV-timeout")
    stack.approve_default(intent, now=NOW + 1)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.execute(intent, now=NOW + 10)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.wait_for_settlement(intent["intent_id"], timeout_seconds=30, poll_interval_seconds=10)
    assert exc.value.code == "confirmation_timeout"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST and record.txid == TXID
    assert reservation(stack, decision.decision_id)["status"] == "reserved"
    assert len(wallet.send_calls) == 1


def test_inconsistent_confirmation_lookup_never_confirms_or_commits(tmp_path):
    wallet = FaultyWallet(statuses=[tx_status(5, txid=TXID2, confirmed=True)])  # different transaction!
    stack, intent = approved_stack(tmp_path, wallet)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.execute(intent, now=NOW + 10)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert exc.value.code == "status_mismatch"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST and record.confirmations == 0 and record.block_hash is None
    assert reservation(stack, decision.decision_id)["status"] == "reserved"
    assert len(wallet.send_calls) == 1


@pytest.mark.parametrize(
    "bad_status",
    [
        SimpleNamespace(txid=TXID, confirmations="5", confirmed=True, block_height=100, block_hash="00" * 32),
        SimpleNamespace(txid=TXID, confirmations=None, confirmed=True, block_height=100, block_hash="00" * 32),
        SimpleNamespace(txid=TXID, confirmations=True, confirmed=True, block_height=100, block_hash="00" * 32),
        SimpleNamespace(txid=TXID, confirmations=1.5, confirmed=True, block_height=100, block_hash="00" * 32),
        SimpleNamespace(confirmations=1, confirmed=True),  # missing txid attribute is tolerated, confirmations valid? -> no hash etc
    ],
)
def test_malformed_confirmation_data_is_rejected_safely(tmp_path, bad_status):
    wallet = FaultyWallet(statuses=[bad_status])
    stack, intent = approved_stack(tmp_path, wallet)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.execute(intent, now=NOW + 10)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert exc.value.code == "invalid_wallet_response"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST and record.status != STATUS_CONFIRMED
    assert reservation(stack, decision.decision_id)["status"] == "reserved"


def test_unrelated_or_ambiguous_history_is_never_treated_as_success(tmp_path):
    def history():
        return [
            {"category": "receive", "txid": TXID, "address": RECIPIENT, "amountZat": 20_000, "time": NOW + 10, "memoStr": "INV-1"},
            {"category": "send", "txid": TXID, "address": OTHER_RECIPIENT, "amountZat": -20_000, "time": NOW + 10, "memoStr": "INV-1"},
            {"category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -19_999, "time": NOW + 10, "memoStr": "INV-1"},
            {"category": "send", "txid": "not-hex", "address": RECIPIENT, "amountZat": -20_000, "time": NOW + 10, "memoStr": "INV-1"},
            {"category": "send", "txid": TXID2, "address": RECIPIENT, "amountZat": -20_000, "time": NOW - 100_000, "memoStr": "INV-1"},
        ]

    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=history, statuses=[])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-1")
    stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    reconciled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 11)
    assert reconciled.status == STATUS_BROADCAST_UNKNOWN and reconciled.txid is None
    assert len(wallet.send_calls) == 1


def test_multiple_matching_history_candidates_without_unique_memo_stay_unresolved(tmp_path):
    entries = [
        {"category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -20_000, "time": NOW + 10},
        {"category": "send", "txid": TXID2, "address": RECIPIENT, "amountZat": -20_000, "time": NOW + 10},
    ]
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=entries, statuses=[])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-AMBIG")
    stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    reconciled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 11)
    assert reconciled.status == STATUS_BROADCAST_UNKNOWN and reconciled.txid is None
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 12)
    assert exc.value.code == "reconciliation_required"
    assert len(wallet.send_calls) == 1


def test_history_unavailable_during_reconciliation_fails_closed(tmp_path):
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=send_rpc_error("rpc_unavailable", "history down"), statuses=[])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-HIST-DOWN")
    stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 11)
    assert exc.value.code == "reconciliation_unavailable"
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    with pytest.raises(PaymentError) as exc2:
        stack.orchestrator.execute(intent, now=NOW + 12)
    assert exc2.value.code == "reconciliation_unavailable"
    assert len(wallet.send_calls) == 1


def test_unknown_outcome_expires_without_evidence_and_releases_reservation(tmp_path):
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=[], statuses=[])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-EXP", ttl=100)
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    # After expiry a reconcile marks expired and releases the budget (never committed).
    expired = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 200)
    assert expired.status == STATUS_EXPIRED and expired.txid is None
    assert reservation(stack, decision.decision_id)["status"] == "released"
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 201)
    assert exc.value.code == "payment_expired"
    assert len(wallet.send_calls) == 1


def test_retry_after_review_requires_note_reconciles_first_and_never_double_sends(tmp_path):
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=[], statuses=[tx_status(1)])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-RETRY", ttl=3_600)
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.retry_after_review(intent, note="  ", now=NOW + 20)
    assert exc.value.code == "review_note_required"
    # Human review confirms wallet history is empty and requests a retry before expiry.
    wallet.send_behavior = None
    retried = stack.orchestrator.retry_after_review(intent, note="verified not in wallet; operator approved retry", now=NOW + 30)
    assert retried.status == STATUS_BROADCAST and retried.txid == TXID
    assert len(wallet.send_calls) == 2
    confirmed = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 31)
    assert confirmed.status == STATUS_CONFIRMED
    assert reservation(stack, decision.decision_id)["status"] == "committed"
    # Once confirmed, further execute/reconcile/retry cannot broadcast again.
    for call in (
        lambda: stack.orchestrator.execute(intent, now=NOW + 40),
        lambda: stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 40),
    ):
        assert call().status == STATUS_CONFIRMED
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.retry_after_review(intent, note="again", now=NOW + 40)
    assert exc.value.code == "manual_retry_not_applicable"
    assert len(wallet.send_calls) == 2


def test_retry_after_review_returns_confirmed_when_history_finds_payment(tmp_path):
    history = {
        "category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -20_000,
        "time": NOW + 11, "memoStr": "INV-RETRY-FOUND",
    }
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=[history], statuses=[tx_status(2)])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-RETRY-FOUND")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    record = stack.orchestrator.retry_after_review(intent, note="operator review", now=NOW + 12)
    assert record.status == STATUS_CONFIRMED and record.txid == TXID
    assert len(wallet.send_calls) == 1  # history found; no second broadcast
    assert reservation(stack, decision.decision_id)["status"] == "committed"


def test_changed_intent_payload_cannot_be_executed_against_approved_record(tmp_path):
    wallet = FaultyWallet()
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-TAMPER")
    stack.approve_default(intent, now=NOW + 1)
    tampered = dict(intent)
    tampered["amount"] = intent["amount"] + 1
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(tampered, now=NOW + 10)
    assert exc.value.code == "intent_conflict"
    tampered_recipient = dict(intent)
    tampered_recipient["recipient_address"] = OTHER_RECIPIENT
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(tampered_recipient, now=NOW + 10)
    assert exc.value.code == "intent_conflict"
    tampered_invoice = dict(intent)
    tampered_invoice["invoice_id"] = "INV-OTHER"
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(tampered_invoice, now=NOW + 10)
    assert exc.value.code == "intent_conflict"
    assert wallet.send_calls == []
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_APPROVED

def test_unexpected_non_adapter_wallet_exceptions_become_structured_errors(tmp_path):
    # Status lookup raising a non-adapter exception: structured error, state unchanged.
    wallet = FaultyWallet(statuses=[RuntimeError("adapter bug")])
    stack, intent = approved_stack(tmp_path, wallet)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.execute(intent, now=NOW + 10)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 11)
    assert exc.value.code == "status_unavailable"
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST
    assert reservation(stack, decision.decision_id)["status"] == "reserved"

    # History lookup raising a non-adapter exception during reconciliation: structured error.
    wallet2 = FaultyWallet(send_behavior=TimeoutError("lost"), history=RuntimeError("history adapter bug"))
    stack2 = PolicyStack(tmp_path, wallet=wallet2, name="hist")
    intent2 = make_intent(invoice_id="INV-HIST-GENERIC-ERR")
    stack2.approve_default(intent2, now=NOW + 1)
    with pytest.raises(PaymentError) as first:
        stack2.orchestrator.execute(intent2, now=NOW + 10)
    assert first.value.code == "broadcast_outcome_unknown"
    with pytest.raises(PaymentError) as second:
        stack2.orchestrator.reconcile(intent2["intent_id"], now=NOW + 11)
    assert second.value.code == "reconciliation_unavailable"
    assert stack2.payment_store.get(intent2["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    assert len(wallet2.send_calls) == 1

