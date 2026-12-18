"""Milestone 007: crash/restart recovery and fail-safe persistence matrix."""

from __future__ import annotations

import json
import sqlite3
import sys

import pytest

from cipherus.fraud_intelligence import FraudIntelligence, fuse_assessment, persist_assessment
from cipherus.fraud_store import FraudStore
from cipherus.fraud_training import DEFAULT_MODEL_DIR
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.invoice_risk import RiskAssessment
from cipherus.key_management import KeyManagementService
from cipherus.key_revocation import revoke_key
from cipherus.key_rotation import rotate_key
from cipherus.key_store import KeyStore
from cipherus.local_key_provider import LocalKeyProvider
from cipherus.payments import (
    PaymentError,
    PaymentOrchestrator,
    PaymentStore,
    STATUS_APPROVED,
    STATUS_BROADCAST,
    STATUS_BROADCAST_UNKNOWN,
    STATUS_BROADCASTING,
    STATUS_CONFIRMED,
    STATUS_EXPIRED,
    STATUS_FAILED,
)
from cipherus.policies import DECISION_ALLOW, PolicyError, TreasuryPolicy
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from fraud_fixtures import make_context
from invoice_fixtures import RECIPIENT, signed_json_bytes
from key_fixtures import NOW, TEST_PASSPHRASE, setup_team
from security.fault_injection import (
    TXID,
    FaultyWallet,
    PolicyStack,
    approval_set,
    make_intent,
    tx_status,
)


def reopened_orchestrator(tmp_path, wallet, *, name="state", now=NOW, policy=None):
    """Fresh engine/store/orchestrator instances as after an operator process restart."""
    engine = PolicyEngine(PolicyStore(tmp_path / f"{name}.sqlite3"), clock=lambda: now)
    payment_store = PaymentStore(tmp_path / f"{name}-payments.sqlite3")
    orchestrator = PaymentOrchestrator(
        wallet,
        payment_store,
        policy_engine=engine,
        clock=lambda: now,
        sleep=lambda _s: None,
        min_confirmations=1,
        confirm_timeout_seconds=120,
        poll_interval_seconds=10,
    )
    return engine, payment_store, orchestrator


# ---------------------------------------------------------------------------
# Payment recovery
# ---------------------------------------------------------------------------


def test_approved_payment_survives_restart_and_is_broadcast_exactly_once(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-RESTART-1")
    decision, record = stack.approve_default(intent, now=NOW + 1)
    assert record.status == STATUS_APPROVED
    # Simulate process restart: brand new wallet, engine, store, orchestrator.
    wallet2 = FaultyWallet(statuses=[tx_status(1)])
    engine2, store2, orchestrator2 = reopened_orchestrator(tmp_path, wallet2, now=NOW + 5)
    broadcast = orchestrator2.execute(intent, now=NOW + 5)
    assert broadcast.status == STATUS_BROADCAST and broadcast.txid == TXID and len(wallet2.send_calls) == 1
    assert PolicyStore(tmp_path / "state.sqlite3").get_reservation(decision.decision_id)["status"] == "reserved"
    # Second process restarts again: confirmed payment remains confirmed and never resends.
    wallet3 = FaultyWallet(statuses=[tx_status(2)])
    _, _, orchestrator3 = reopened_orchestrator(tmp_path, wallet3, now=NOW + 10)
    confirmed = orchestrator3.execute(intent, now=NOW + 10)
    assert confirmed.status == STATUS_CONFIRMED and confirmed.txid == TXID and len(wallet3.send_calls) == 0
    assert PolicyStore(tmp_path / "state.sqlite3").get_reservation(decision.decision_id)["status"] == "committed"
    # A restarted engine sees the same policy hash and returns the existing decision
    # (idempotent re-evaluation), so no authorization drift occurred across restart.
    restarted_decision = engine2.evaluate(intent, now=NOW + 11)
    assert restarted_decision.policy_hash == decision.policy_hash
    assert restarted_decision.decision_id == decision.decision_id


def test_crash_after_broadcast_claim_never_auto_resends_and_reconciles_via_history(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-CRASH-CLAIM")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    # Simulate a process that claimed broadcasting and died before recording a txid.
    claimed, is_owner = stack.payment_store.claim_broadcast(intent["intent_id"], now=NOW + 2)
    assert is_owner and claimed.status == STATUS_BROADCASTING and claimed.txid is None
    # Restart with empty history: never resend, never fail permanently.
    wallet_empty = FaultyWallet(history=[])
    _, _, orchestrator = reopened_orchestrator(tmp_path, wallet_empty, now=NOW + 5)
    with pytest.raises(PaymentError) as exc:
        orchestrator.execute(intent, now=NOW + 5)
    assert exc.value.code == "broadcast_in_progress_or_unknown"
    assert wallet_empty.send_calls == []
    assert stack.payment_store.get(intent["intent_id"]).status in (STATUS_BROADCASTING, STATUS_BROADCAST_UNKNOWN)
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "reserved"
    # Restart again with history showing the transaction: it is adopted and confirmed, never resent.
    history_entry = {
        "category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -20_000,
        "time": NOW + 3, "memoStr": "INV-CRASH-CLAIM",
    }
    wallet_hist = FaultyWallet(history=[history_entry], statuses=[tx_status(2)])
    _, store3, orchestrator3 = reopened_orchestrator(tmp_path, wallet_hist, now=NOW + 10)
    settled = orchestrator3.execute(intent, now=NOW + 10)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID
    assert wallet_hist.send_calls == []
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "committed"


def test_crash_after_claim_without_history_and_expired_intent_releases_budget(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-CRASH-EXP", ttl=100)
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    stack.payment_store.claim_broadcast(intent["intent_id"], now=NOW + 2)
    wallet = FaultyWallet(history=[])
    _, _, orchestrator = reopened_orchestrator(tmp_path, wallet, now=NOW + 500)
    expired = orchestrator.reconcile(intent["intent_id"], now=NOW + 500)
    assert expired.status == STATUS_EXPIRED
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "released"
    with pytest.raises(PaymentError) as exc:
        orchestrator.execute(intent, now=NOW + 501)
    assert exc.value.code == "payment_expired"
    assert wallet.send_calls == []


def test_unknown_outcome_after_restart_reconciles_once_and_commits_budget(tmp_path):
    wallet = FaultyWallet(send_behavior=TimeoutError("response lost"), history=[])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-UNKNOWN-RESTART")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 2)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    # Restart: wallet now shows the transaction in history and status; no resend.
    history_entry = {
        "category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -20_000,
        "time": NOW + 2, "memoStr": "INV-UNKNOWN-RESTART",
    }
    wallet2 = FaultyWallet(history=[history_entry], statuses=[tx_status(3)])
    _, store2, orchestrator2 = reopened_orchestrator(tmp_path, wallet2, now=NOW + 10)
    settled = orchestrator2.reconcile(intent["intent_id"], now=NOW + 10)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID and len(wallet2.send_calls) == 0
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "committed"
    # Repeated reconciliation and execute stay idempotent across further restarts.
    for now in (NOW + 11, NOW + 12):
        _, _, again = reopened_orchestrator(tmp_path, FaultyWallet(statuses=[tx_status(3)]), now=now)
        assert again.reconcile(intent["intent_id"], now=now).status == STATUS_CONFIRMED
        assert again.execute(intent, now=now).status == STATUS_CONFIRMED


def test_policy_superseded_while_process_down_prevents_broadcast_after_restart(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-POLICY-DOWN")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    # While "down", a new policy version is published.
    new_policy = TreasuryPolicy(version=2, previous_hash=stack.policy.policy_hash, max_amount_zatoshis=5 * 100_000_000)
    stack.policy_store.add_policy(new_policy, now=NOW + 2)
    wallet = FaultyWallet()
    _, store, orchestrator = reopened_orchestrator(tmp_path, wallet, now=NOW + 3)
    with pytest.raises(PaymentError) as exc:
        orchestrator.execute(intent, now=NOW + 3)
    assert exc.value.code == "policy_superseded"
    record = store.get(intent["intent_id"])
    assert record.status == STATUS_FAILED and record.txid is None
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "released"
    assert wallet.send_calls == []


def test_status_unavailable_then_recovered_does_not_lose_broadcast_or_reservation(tmp_path):
    wallet = FaultyWallet(send_behavior=None, statuses=[])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-STATUS-RECOVER")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    broadcast = stack.orchestrator.execute(intent, now=NOW + 2)
    assert broadcast.status == STATUS_BROADCAST
    # Restart with status backend unavailable: record stays broadcast, budget reserved.
    unavailable = FaultyWallet(statuses=[TimeoutError("status RPC down")])
    _, store2, orchestrator2 = reopened_orchestrator(tmp_path, unavailable, now=NOW + 5)
    with pytest.raises(PaymentError) as exc:
        orchestrator2.execute(intent, now=NOW + 5)
    assert exc.value.code == "status_unavailable"
    assert store2.get(intent["intent_id"]).status == STATUS_BROADCAST
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "reserved"
    assert unavailable.send_calls == []
    # Restart with healthy status: confirmation completes and commits the reservation.
    healthy = FaultyWallet(statuses=[tx_status(1)])
    _, _, orchestrator3 = reopened_orchestrator(tmp_path, healthy, now=NOW + 10)
    confirmed = orchestrator3.execute(intent, now=NOW + 10)
    assert confirmed.status == STATUS_CONFIRMED
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "committed"
    assert healthy.send_calls == []


# ---------------------------------------------------------------------------
# Invoice / fraud / KMS persistence recovery
# ---------------------------------------------------------------------------


def test_invoice_store_restart_preserves_duplicate_detection_and_retention(tmp_path):
    db = tmp_path / "invoices.sqlite3"
    first = InvoiceIntelligence(db, clock=lambda: NOW).process_bytes(signed_json_bytes(), "a.json", now=NOW)
    assert first.duplicates.outcome == "NO_DUPLICATE"
    # Restart: identical bytes are still recognized as an exact duplicate.
    second = InvoiceIntelligence(db, clock=lambda: NOW + 10).process_bytes(signed_json_bytes(), "b.json", now=NOW + 10)
    assert second.duplicates.outcome == "EXACT_DUPLICATE"
    # Retention purge removes only expired records with retained source text (if any).
    from cipherus.invoice_store import InvoiceStore

    store = InvoiceStore(db)
    assert store.count() == 2
    purged = store.purge_expired(now=NOW + 365 * 86400 * 30, dry_run=True)
    assert isinstance(purged, list)


def test_fraud_store_and_kms_restart_preserve_state_and_audit_chain(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    treasury_id = env["treasury"]["key"]["key_id"]
    rotate_key(service, "admin-primary", treasury_id, new_key_id="key_restart_new", reason="rotation", now=NOW + 1)
    revoke_key(service, "admin-primary", env["compliance"]["key"]["key_id"], reason="compromise", now=NOW + 2)
    checkpoint = service.audit_checkpoint()
    events_before = store.get_audit_events()
    # Restart KMS from disk with the correct passphrase.
    provider2 = LocalKeyProvider(tmp_path / "kms-keys", TEST_PASSPHRASE, scrypt_n=4096)
    service2 = KeyManagementService(KeyStore(store.path), provider2, clock=lambda: NOW + 5)
    assert service2.audit_checkpoint() == checkpoint
    verified = service2.verify_audit(expected_head=checkpoint["head_hash"], expected_count=checkpoint["event_count"])
    assert verified.valid is True
    assert [event["event_hash"] for event in service2.get_audit_events()] == [event["event_hash"] for event in events_before]
    # Revoked key remains revoked after restart.
    from cipherus.key_management import KeyManagementError

    with pytest.raises(KeyManagementError) as exc:
        service2.sign_with_key(env["compliance"]["key"]["key_id"], b"x", required_role="compliance", now=NOW + 6)
    assert exc.value.code == "key_revoked"
    # Rotated key signs after restart and audit chain extends cleanly.
    result = service2.sign_with_key("key_restart_new", b"x", required_role="treasury", now=NOW + 7)
    assert result.signature.signature
    assert service2.verify_audit(expected_head=checkpoint["head_hash"], expected_count=checkpoint["event_count"]).valid is False  # chain grew

    # Fraud store persistence across restart.
    fraud_db = tmp_path / "fraud.sqlite3"
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    prediction = intelligence.assess_features(make_context(), now=NOW)
    combined = fuse_assessment(
        RiskAssessment(
            risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(),
            verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED",
            recommended_action="PROCEED_UNDER_TREASURY_POLICY",
        ),
        prediction,
    )
    record = persist_assessment(FraudStore(fraud_db), combined, invoice_record_id="inv_restart", created_at=NOW)
    store2 = FraudStore(fraud_db)
    reopened = store2.require_assessment(record["assessment_id"])
    assert reopened["assessment_id"] == record["assessment_id"]
    assert store2.count() == 1
    store2.verify_schema()


def test_worker_process_killed_mid_payment_leaves_database_consistent(tmp_path):
    """Subprocess starts a payment transaction then exits without COMMIT; restart sees clean state."""
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-KILL")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    payment_db = tmp_path / "state-payments.sqlite3"
    script = (
        "import os, sqlite3, sys; conn = sqlite3.connect(sys.argv[1], isolation_level=None); "
        "conn.execute('BEGIN IMMEDIATE'); "
        "conn.execute(\"UPDATE payments SET status = 'broadcast', txid = '\" + 'ab' * 32 + \"' WHERE intent_id = ?\", (sys.argv[2],)); "
        "os._exit(7)"
    )
    import subprocess

    proc = subprocess.run([sys.executable, "-c", script, str(payment_db), intent["intent_id"]], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 7
    # Uncommitted update was rolled back; record is still APPROVED with no txid.
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_APPROVED and record.txid is None
    conn = sqlite3.connect(str(payment_db))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    # Fresh orchestrator can broadcast cleanly.
    wallet = FaultyWallet(statuses=[tx_status(1)])
    _, _, orchestrator = reopened_orchestrator(tmp_path, wallet, now=NOW + 5)
    executed = orchestrator.execute(intent, now=NOW + 5)
    assert executed.status == STATUS_BROADCAST and executed.txid == TXID and len(wallet.send_calls) == 1
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "reserved"
