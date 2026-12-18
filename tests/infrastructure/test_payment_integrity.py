"""Milestone 008: payment record integrity versions and tamper detection."""

from __future__ import annotations

import sqlite3
import threading

import pytest

from cipherus.payments import PaymentError, PaymentStore, STATUS_BROADCAST, STATUS_CONFIRMED
from cipherus.policy_store import PolicyStore
from security.fault_injection import (
    NOW,
    FaultyWallet,
    PolicyStack,
    approval_set,
    make_intent,
    tx_status,
)


def make_stack(tmp_path, name="pay", wallet=None):
    return PolicyStack(tmp_path, name=name, wallet=wallet or FaultyWallet(statuses=[tx_status(2)]))


def approve(stack, intent, now=NOW + 1):
    decision = stack.engine.evaluate(intent, now=now)
    return decision, stack.orchestrator.approve(intent, approval_set(intent, decision, now=now), decision_id=decision.decision_id, now=now + 1)


def test_payment_versions_follow_state_transitions_and_verify(tmp_path):
    stack = make_stack(tmp_path)
    intent = make_intent(invoice_id="INV-M008-PAY-1")
    decision, approved = approve(stack, intent)
    assert stack.payment_store.verify_integrity().valid is True
    assert stack.payment_store.inspect_integrity(intent["intent_id"])["latest"]["record_version"] == 1
    broadcast = stack.orchestrator.execute(intent, now=NOW + 2)
    # claim_broadcast -> version 2; mark_broadcast -> version 3.
    info = stack.payment_store.inspect_integrity(intent["intent_id"])
    assert [v["record_version"] for v in info["versions"]] == [1, 2, 3]
    assert stack.payment_store.verify_integrity().valid is True
    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 3)
    assert settled.status == STATUS_CONFIRMED
    info2 = stack.payment_store.inspect_integrity(intent["intent_id"])
    assert [v["record_version"] for v in info2["versions"]] == [1, 2, 3, 4]
    assert info2["valid_chain_locally"] is True and info2["live_content_matches_latest"] is True
    report = stack.payment_store.verify_integrity()
    assert report.valid is True and report.journal_entries == 4 and report.records_checked == 1
    # Historical envelopes remain linked and verifiable.
    for first, second in zip(info2["versions"], info2["versions"][1:]):
        assert second["previous_version_hash"] == first["envelope_hash"]
    # Idempotent execute/reconcile after confirmation does not append a version or resend.
    assert stack.orchestrator.execute(intent, now=NOW + 4).status == STATUS_CONFIRMED
    assert stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 5).status == STATUS_CONFIRMED
    assert stack.payment_store.inspect_integrity(intent["intent_id"])["latest"]["record_version"] == 4
    assert len(stack.wallet.send_calls) == 1


def test_payment_tampering_and_missing_journal_evidence_are_detected(tmp_path):
    stack = make_stack(tmp_path)
    intent = make_intent(invoice_id="INV-M008-PAY-2")
    approve(stack, intent)
    stack.orchestrator.execute(intent, now=NOW + 2)
    store = stack.payment_store
    assert store.verify_integrity().valid is True
    # Tamper the business row directly.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("UPDATE payments SET amount_zatoshis = 1, status = 'confirmed' WHERE intent_id = ?", (intent["intent_id"],))
    finally:
        conn.close()
    report = store.verify_integrity()
    assert report.valid is False
    errors = report.errors
    assert any(e["code"] == "record_content_mismatch" for e in errors)
    # A live row whose journal evidence was deleted is detected as missing integrity evidence.
    stack3 = make_stack(tmp_path, name="pay3")
    intent3 = make_intent(invoice_id="INV-M008-PAY-4")
    approve(stack3, intent3)
    conn = sqlite3.connect(str(stack3.payment_store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
        conn.execute("DELETE FROM record_integrity_journal WHERE record_id = ?", (intent3["intent_id"],))
        conn.execute(
            "UPDATE payments SET memo = 'tampered memo' WHERE intent_id = ?", (intent3["intent_id"],)
        )
    finally:
        conn.close()
    report3 = stack3.payment_store.verify_integrity()
    assert report3.valid is False
    assert any(e["code"] == "missing_integrity_evidence" for e in report3.errors)


def test_ambiguous_and_reviewed_retry_lifecycle_keeps_integrity_chain_valid(tmp_path):
    # Ambiguous -> reviewed retry -> confirmed; every write gets a linked version.
    history = []
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=history, statuses=[tx_status(2)])
    stack = make_stack(tmp_path, name="retry", wallet=wallet)
    intent = make_intent(invoice_id="INV-M008-RETRY", ttl=3_600)
    approve(stack, intent)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 2)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert stack.payment_store.verify_integrity().valid is True
    # Review retry sends the transaction (status broadcast), then reconcile confirms.
    wallet.send_behavior = None
    after_retry = stack.orchestrator.retry_after_review(intent, note="operator verified", now=NOW + 3)
    assert after_retry.status == STATUS_BROADCAST
    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 4)
    assert settled.status == STATUS_CONFIRMED
    report = stack.payment_store.verify_integrity()
    assert report.valid is True
    info = stack.payment_store.inspect_integrity(intent["intent_id"])
    # created, claim, unknown, approved-after-review, claim, broadcast, confirmed = 7 versions.
    assert len(info["versions"]) == 7
    assert [v["record_version"] for v in info["versions"]] == list(range(1, 8))
    assert info["live_content_matches_latest"] is True


def test_concurrent_payments_produce_valid_interleaved_journal_chain(tmp_path):
    stack = make_stack(tmp_path, name="conc")
    count = 4
    intents = [make_intent(invoice_id=f"INV-M008-CONC-{i}") for i in range(count)]
    # Approve sequentially, then execute concurrently with unique txids derived from memo.
    import hashlib

    wallet = FaultyWallet(
        send_behavior=lambda recipient, amount, memo: hashlib.sha256(memo.encode()).hexdigest(),
        statuses=[type("S", (), {"txid": None, "confirmations": 1, "confirmed": True, "block_height": 100, "block_hash": "00" * 32, "chain_tip": 101})()],
    )
    stack.orchestrator.wallet = wallet
    for intent in intents:
        approve(stack, intent)
    barrier = threading.Barrier(count)
    results: list[str] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def run(intent):
        try:
            barrier.wait(timeout=10)
            record = stack.orchestrator.execute(intent, now=NOW + 2)
            with lock:
                results.append(record.status)
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=run, args=(intent,)) for intent in intents]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert errors == []
    assert results == [STATUS_BROADCAST] * count
    report = stack.payment_store.verify_integrity()
    assert report.valid is True and report.records_checked == count
    # Each payment has three versions: approved, broadcasting claim, broadcast.
    for intent in intents:
        info = stack.payment_store.inspect_integrity(intent["intent_id"])
        assert [v["record_version"] for v in info["versions"]] == [1, 2, 3]
    # Journal sequence is contiguous despite concurrent writers.
    conn = sqlite3.connect(str(stack.payment_store.path))
    try:
        seqs = [row[0] for row in conn.execute("SELECT seq FROM record_integrity_journal ORDER BY seq")]
    finally:
        conn.close()
    assert seqs == list(range(1, len(seqs) + 1))


def test_invalid_transition_does_not_append_integrity_version(tmp_path):
    stack = make_stack(tmp_path)
    intent = make_intent(invoice_id="INV-M008-BADTRANS")
    approve(stack, intent)
    before = stack.payment_store.journal_head()
    with pytest.raises(PaymentError):
        stack.payment_store.mark_broadcast(intent["intent_id"], "ab" * 32, now=NOW + 2)
    # mark_broadcast from approved must fail with invalid_transition and leave journal unchanged.
    assert stack.payment_store.journal_head() == before
    stack.payment_store.claim_broadcast(intent["intent_id"], now=NOW + 3)
    head_after_claim = stack.payment_store.journal_head()
    with pytest.raises(PaymentError):
        stack.payment_store.mark_confirmed(intent["intent_id"], confirmations=1, block_height=1, block_hash="00" * 32, now=NOW + 4)
    # No txid -> mark_confirmed fails invalid_transition, no new version.
    assert stack.payment_store.journal_head() == head_after_claim
