"""Milestone 008: trust states, fail-closed gate, explicit recovery and operation permissions."""

from __future__ import annotations

import json
import shutil
import sqlite3

import pytest

from cipherus.approvals import create_approval
from cipherus.key_management import KeyManagementError
from cipherus.payments import PaymentError
from cipherus.policies import PolicyError, TreasuryPolicy
from cipherus.policy_store import PolicyStore
from cipherus.trust_anchor import (
    OUTCOME_ANCHOR_UNAVAILABLE,
    OUTCOME_ROLLBACK_DETECTED,
    OUTCOME_TRUSTED,
    collect_local_state,
    create_checkpoint_from_local_state,
    evaluate_trust,
)
from cipherus.trust_recovery import (
    STATE_DEGRADED,
    STATE_NORMAL,
    STATE_QUARANTINED,
    STATE_RECOVERED,
    STATE_RECOVERY_PENDING,
    STATE_TRUST_VERIFICATION_REQUIRED,
    STATE_OPERATION_POLICY,
    TrustError,
    TrustGate,
    TrustStateManager,
)
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from security.fault_injection import ISSUER, approval_set, make_intent


def test_trust_state_policy_and_fail_closed_gate_matrix(tmp_path):
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary",))
    gate = TrustGate(manager)
    assert manager.state() == STATE_NORMAL
    # NORMAL allows every operation.
    for op in ("payment.approve", "payment.execute", "policy.add", "key.admin", "key.sign", "read", "audit"):
        assert gate.is_allowed(op) is True
        gate.require(op)
    # Anchor unavailable -> TRUST_VERIFICATION_REQUIRED: reads/audit/reconcile and recovery begin only.
    result = manager.record_trust_failure(OUTCOME_ANCHOR_UNAVAILABLE, "anchor offline", now=NOW + 1)
    assert result["changed"] is True and manager.state() == STATE_TRUST_VERIFICATION_REQUIRED
    assert gate.is_allowed("read") and gate.is_allowed("audit") and gate.is_allowed("payment.reconcile")
    for op in ("payment.approve", "payment.execute", "policy.add", "key.admin", "key.sign"):
        assert gate.is_allowed(op) is False
        with pytest.raises(TrustError) as exc:
            gate.require(op)
        assert exc.value.code == "operation_blocked_by_trust_state"
        assert manager.state() in exc.value.message
    # Quarantine for rollback/mismatch/verification failure.
    result2 = manager.record_trust_failure(OUTCOME_ROLLBACK_DETECTED, "old database detected", now=NOW + 2)
    assert manager.state() == STATE_QUARANTINED
    assert gate.is_allowed("payment.execute") is False
    assert gate.is_allowed("read") is True and gate.is_allowed("recovery.begin") is True
    # Trusted result does not auto-clear a failure state.
    noop = manager.record_trust_failure(OUTCOME_TRUSTED, "ok", now=NOW + 3)
    assert manager.state() == STATE_QUARANTINED and noop["changed"] is False
    # Every state defines read access and blocks critical operations unless NORMAL.
    for state, policy in STATE_OPERATION_POLICY.items():
        assert policy["read_only_audit"] is True
        if state != STATE_NORMAL:
            assert policy["new_payments"] is False and policy["policy_changes"] is False
            assert policy["key_administration"] is False and policy["key_signing"] is False


def test_recovery_requires_explicit_authorized_admin_reason_checkpoint_and_verified_state(tmp_path):
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary",))
    gate = TrustGate(manager)
    manager.record_trust_failure(OUTCOME_ROLLBACK_DETECTED, "rollback", now=NOW + 1)
    cp_ref = "cp_" + "a" * 24
    # Unauthorized actor, empty reason, missing checkpoint ref all refused.
    with pytest.raises(TrustError) as exc:
        manager.begin_recovery("treasury-1", "fix", checkpoint_id=cp_ref, now=NOW + 2)
    assert exc.value.code == "recovery_not_authorized"
    with pytest.raises(TrustError) as exc:
        manager.begin_recovery("admin-primary", "   ", checkpoint_id=cp_ref, now=NOW + 2)
    assert exc.value.code == "reason_required"
    with pytest.raises(TrustError) as exc:
        manager.begin_recovery("admin-primary", "restore", checkpoint_id="", now=NOW + 2)
    assert exc.value.code == "checkpoint_reference_required"
    with pytest.raises(TrustError) as exc:
        manager.begin_recovery("admin-primary", "restore", checkpoint_id=cp_ref, checkpoint_sequence=0, now=NOW + 2)
    assert exc.value.code == "invalid_checkpoint_sequence"
    # Direct resume/complete from quarantine refused.
    with pytest.raises(TrustError):
        manager.resume("admin-primary", "skip", now=NOW + 2)
    with pytest.raises(TrustError):
        manager.complete_recovery("admin-primary", "skip", verification_outcome=OUTCOME_TRUSTED, checkpoint_id=cp_ref, now=NOW + 2)
    # Begin recovery -> RECOVERY_PENDING blocks payments; complete requires TRUSTED verification.
    begun = manager.begin_recovery(
        "admin-primary", "restore verified checkpoint", checkpoint_id=cp_ref, checkpoint_sequence=3,
        affected_records=["payments", "policy"], now=NOW + 3,
    )
    assert manager.state() == STATE_RECOVERY_PENDING
    assert gate.is_allowed("payment.execute") is False and gate.is_allowed("recovery.complete") is True
    with pytest.raises(TrustError) as exc:
        manager.complete_recovery(
            "admin-primary", "still broken", verification_outcome=OUTCOME_ROLLBACK_DETECTED,
            checkpoint_id=cp_ref, now=NOW + 4,
        )
    assert exc.value.code == "recovery_verification_required"
    assert manager.state() == STATE_RECOVERY_PENDING
    manager.complete_recovery(
        "admin-primary", "verification passed against checkpoint", verification_outcome=OUTCOME_TRUSTED,
        checkpoint_id=cp_ref, checkpoint_sequence=3, affected_records=["payments", "policy"], now=NOW + 5,
    )
    assert manager.state() == STATE_RECOVERED
    assert gate.is_allowed("payment.execute") is False and gate.is_allowed("recovery.resume") is True
    manager.resume("admin-primary", "return to normal operation", now=NOW + 6)
    assert manager.state() == STATE_NORMAL
    gate.require("payment.execute")
    # All transitions are recorded in an append-only hash-chained recovery log with the required evidence.
    events = manager.events()
    assert len(events) == 4
    assert [e["new_state"] for e in events] == [
        STATE_QUARANTINED, STATE_RECOVERY_PENDING, STATE_RECOVERED, STATE_NORMAL
    ]
    recovered_event = events[2]
    assert recovered_event["actor"] == "admin-primary"
    assert recovered_event["checkpoint_id"] == cp_ref
    assert recovered_event["reason"]
    assert recovered_event["affected_records"] == ["payments", "policy"]
    assert recovered_event["previous_state"] == STATE_RECOVERY_PENDING
    assert manager.verify_events()["valid"] is True
    # Recovery log is append-only and tamper-evident.
    conn = sqlite3.connect(str(manager.path), isolation_level=None)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE trust_recovery_events SET actor = 'attacker' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM trust_recovery_events WHERE seq = 1")
        conn.execute("DROP TRIGGER trust_recovery_events_no_update")
        conn.execute("UPDATE trust_recovery_events SET actor = 'attacker' WHERE seq = 1")
    finally:
        conn.close()
    verified = manager.verify_events()
    assert verified["valid"] is False
    assert any(error["code"] == "event_hash_mismatch" for error in verified["errors"])


def test_degraded_state_and_admin_only_transitions(tmp_path):
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary", "admin-secondary"))
    gate = TrustGate(manager)
    assert manager.state() == STATE_NORMAL
    with pytest.raises(TrustError) as exc:
        manager.degrade("treasury-1", "maintenance", now=NOW + 1)
    assert exc.value.code == "recovery_not_authorized"
    manager.degrade("admin-secondary", "maintenance", now=NOW + 1)
    assert manager.state() == STATE_DEGRADED
    with pytest.raises(TrustError) as exc2:
        manager.resume("admin-primary", "not recovered", now=NOW + 2)
    assert exc2.value.code == "invalid_transition"
    # Recovery from degraded is possible with explicit admin action.
    manager.begin_recovery("admin-primary", "degraded recovery", checkpoint_id="cp_" + "b" * 24, now=NOW + 3)
    manager.complete_recovery("admin-primary", "verified", verification_outcome=OUTCOME_TRUSTED, checkpoint_id="cp_" + "b" * 24, now=NOW + 4)
    manager.resume("admin-primary", "done", now=NOW + 5)
    assert manager.state() == STATE_NORMAL
    assert gate.is_allowed("payment.execute") is True


def test_orchestrator_policy_and_kms_gates_block_when_quarantined_and_allow_reconciliation(tmp_path):
    env = StateEnvironment(tmp_path)
    env.checkpoint()
    # Wire the gate into PaymentOrchestrator, PolicyStore and KMS.
    env.stack.orchestrator.trust_gate = env.gate
    gated_policy = PolicyStore(env.policy_db, trust_gate=env.gate)
    env.team["service"].trust_gate = env.gate
    # Normal operation: create an approved payment and start a broadcast for another one.
    intent_approved = make_intent(invoice_id="INV-M008-GATE-APPROVED")
    decision = env.stack.engine.evaluate(intent_approved, now=NOW + 20)
    env.stack.orchestrator.approve(intent_approved, approval_set(intent_approved, decision, now=NOW + 20), decision_id=decision.decision_id, now=NOW + 21)
    intent_broadcast = make_intent(invoice_id="INV-M008-GATE-BROADCAST")
    decision2 = env.stack.engine.evaluate(intent_broadcast, now=NOW + 20)
    env.stack.orchestrator.approve(intent_broadcast, approval_set(intent_broadcast, decision2, now=NOW + 20), decision_id=decision2.decision_id, now=NOW + 21)
    env.stack.orchestrator.execute(intent_broadcast, now=NOW + 22)
    assert len(env.stack.wallet.send_calls) == 2  # one from initial create_records + this one
    # Quarantine.
    env.manager.record_trust_failure(OUTCOME_ROLLBACK_DETECTED, "simulated rollback", now=NOW + 30)
    assert env.manager.state() == STATE_QUARANTINED
    # New approvals and broadcasts are blocked without touching wallet/store.
    new_intent = make_intent(invoice_id="INV-M008-GATE-NEW")
    with pytest.raises(PaymentError) as exc:
        env.stack.orchestrator.approve(new_intent, [], now=NOW + 31)
    assert exc.value.code == "operation_blocked_by_trust_state"
    with pytest.raises(PaymentError) as exc2:
        env.stack.orchestrator.execute(intent_approved, now=NOW + 32)
    assert exc2.value.code == "operation_blocked_by_trust_state"
    assert len(env.stack.wallet.send_calls) == 2
    # Reconciliation of an existing broadcast remains allowed (does not create new spend authority).
    settled = env.stack.orchestrator.reconcile(intent_broadcast["intent_id"], now=NOW + 33)
    assert settled.status == "confirmed"
    # Policy changes blocked.
    with pytest.raises(PolicyError) as exc3:
        v1 = gated_policy.get_active_policy("cipherus-treasury")
        gated_policy.add_policy(TreasuryPolicy(version=2, previous_hash=v1.policy_hash, max_amount_zatoshis=5 * 100_000_000), now=NOW + 34)
    assert exc3.value.code == "operation_blocked_by_trust_state"
    # KMS signing and admin operations blocked.
    key_id = env.team["treasury"]["key"]["key_id"]
    with pytest.raises(KeyManagementError) as exc4:
        env.team["service"].sign_with_key(key_id, b"msg", required_role="treasury", now=NOW + 35)
    assert exc4.value.code == "operation_blocked_by_trust_state"
    from cipherus.key_revocation import revoke_key

    with pytest.raises(KeyManagementError) as exc5:
        revoke_key(env.team["service"], "admin-primary", key_id, reason="test", now=NOW + 36)
    assert exc5.value.code == "operation_blocked_by_trust_state"
    # Read-only audit inspection remains available.
    assert env.gate.is_allowed("audit") and env.team["service"].get_audit_events()


def test_end_to_end_rollback_quarantine_recovery_and_resume(tmp_path):
    env = StateEnvironment(tmp_path)
    env.add_invoice_and_fraud_records()
    cp1 = env.checkpoint()
    # Clean backups at cp1.
    b = tmp_path / "backups_cp1"
    b.mkdir()
    for name, path in (("policy", env.policy_db), ("payments", env.payments_db), ("kms", env.key_db)):
        shutil.copyfile(path, b / f"{name}.sqlite3")
    # Advance state and create cp2.
    env.add_payment("INV-M008-RECOVERY", now=NOW + 40)
    env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"after", required_role="treasury", now=NOW + 41)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 900, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert env.evaluate().outcome == OUTCOME_TRUSTED
    # Clean backups at cp2.
    good = tmp_path / "backups_cp2"
    good.mkdir()
    for name, path in (("policy", env.policy_db), ("payments", env.payments_db), ("kms", env.key_db)):
        shutil.copyfile(path, good / f"{name}.sqlite3")
    # Simulate rollback to older copies.
    for name, target in (("policy", env.policy_db), ("payments", env.payments_db), ("kms", env.key_db)):
        shutil.copyfile(b / f"{name}.sqlite3", target)
    evaluation = evaluate_trust(
        collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths),
        env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
    )
    assert evaluation.outcome == OUTCOME_ROLLBACK_DETECTED
    env.manager.record_trust_failure(evaluation.outcome, evaluation.message, now=NOW + 50)
    assert env.manager.state() == STATE_QUARANTINED
    env.stack.orchestrator.trust_gate = env.gate
    intent = make_intent(invoice_id="INV-M008-BLOCKED")
    with pytest.raises(PaymentError) as exc:
        env.stack.orchestrator.approve(intent, [], now=NOW + 51)
    assert exc.value.code == "operation_blocked_by_trust_state"
    # Explicit recovery: begin, restore consistent local state, verify, complete, resume.
    env.manager.begin_recovery(
        "admin-primary", "restore databases from verified cp2 backup", checkpoint_id=cp2["checkpoint_id"],
        checkpoint_sequence=cp2["sequence"], affected_records=["policy", "payments", "kms"], now=NOW + 52,
    )
    # While recovery is pending, payments are still blocked.
    assert env.manager.state() == STATE_RECOVERY_PENDING
    assert not env.gate.is_allowed("payment.execute")
    for name, target in (("policy", env.policy_db), ("payments", env.payments_db), ("kms", env.key_db)):
        shutil.copyfile(good / f"{name}.sqlite3", target)
    # Re-open orchestrator/policy references on restored files (fresh objects as after restart).
    from cipherus.payment_intent import create_payment_intent

    restored_state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    verified = evaluate_trust(
        restored_state, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"],
    )
    assert verified.outcome == OUTCOME_TRUSTED
    assert env.verify_records()["valid"] is True
    env.manager.complete_recovery(
        "admin-primary", "cp2 verification passed after restore", verification_outcome=verified.outcome,
        checkpoint_id=cp2["checkpoint_id"], checkpoint_sequence=cp2["sequence"],
        affected_records=["policy", "payments", "kms"], now=NOW + 53,
    )
    env.manager.resume("admin-primary", "resume after verified recovery", now=NOW + 54)
    assert env.manager.state() == STATE_NORMAL
    # Evidence of the original failure/recovery is preserved and hash-chain valid.
    events = env.manager.events()
    assert any(e["new_state"] == STATE_QUARANTINED for e in events)
    assert any(e["new_state"] == STATE_RECOVERED and e["checkpoint_id"] == cp2["checkpoint_id"] for e in events)
    assert env.manager.verify_events()["valid"] is True
    # New payments work again on fresh stores (normal operation).
    from cipherus.policy import PolicyEngine
    from cipherus.payments import PaymentOrchestrator, PaymentStore
    from security.fault_injection import FaultyWallet, tx_status
    import hashlib

    wallet = FaultyWallet(
        send_behavior=lambda r, a, m: hashlib.sha256(m.encode()).hexdigest(),
        statuses=[lambda txid: tx_status(2, txid=txid)],
    )
    engine = PolicyEngine(PolicyStore(env.policy_db, trust_gate=env.gate), clock=lambda: NOW + 60)
    pay_store = PaymentStore(env.payments_db)
    orchestrator = PaymentOrchestrator(
        wallet, pay_store, policy_engine=engine, trust_gate=env.gate, clock=lambda: NOW + 60, sleep=lambda _s: None,
        min_confirmations=1, confirm_timeout_seconds=120, poll_interval_seconds=10,
    )
    new_intent = create_payment_intent(
        ISSUER,
        recipient_address=env.intent["recipient_address"], amount=20_000, invoice_id="INV-M008-AFTER-RECOVERY",
        purpose="post recovery", now=NOW + 60, ttl_seconds=3_600,
    )
    decision = engine.evaluate(new_intent, now=NOW + 61)
    orchestrator.approve(new_intent, approval_set(new_intent, decision, now=NOW + 61), decision_id=decision.decision_id, now=NOW + 62)
    assert orchestrator.execute(new_intent, now=NOW + 63).status == "broadcast"
    assert orchestrator.reconcile(new_intent["intent_id"], now=NOW + 64).status == "confirmed"
