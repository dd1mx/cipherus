"""Milestone 009: deterministic fault-injection scenarios for trust failures and payment ambiguity.

Live testnet fault injection (killing/restarting real zecd wallets or injecting RPC
outages against live testnet) was NOT executed in this run: the local zecd testnet
processes were unavailable after the environment restart and destructive live
fault injection is not run automatically. These deterministic tests exercise the
same state-machine/trust boundaries with fake backends, temporary databases and
fake anchors. No ambiguous transaction is ever automatically rebroadcast.
"""

from __future__ import annotations

import copy
import shutil

import pytest

from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.payments import PaymentError, STATUS_APPROVED, STATUS_BROADCAST, STATUS_BROADCAST_UNKNOWN, STATUS_CONFIRMED, STATUS_FAILED
from cipherus.policies import TreasuryPolicy
from cipherus.recovery_auth import RecoveryAuthorizationService
from cipherus.security_runtime import SecurityProfileConfig, SecurityProfileError, start_security_runtime
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state, evaluate_trust
from cipherus.trust_anchor_provider import DeterministicFakeAnchorProvider
from cipherus.trust_checkpoint import ZERO_HASH, checkpoint_id_for_hash, compute_checkpoint_hash, create_signed_checkpoint, verify_checkpoint_chain
from cipherus.trust_recovery import STATE_NORMAL, STATE_QUARANTINED, STATE_RECOVERED, STATE_RECOVERY_PENDING, TrustStateManager
from cipherus.zcash_backend import ZcashBackendError
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment, make_status
from infrastructure.helpers import FakeBackend, make_capabilities
from infrastructure.m009_helpers import hardened_environment, recovery_statement, setup_admins, sign_as_admin, stop_runtime
from security.fault_injection import FaultyWallet, PolicyStack, approval_set, make_intent, tx_status

TXID = "ab" * 32
KEY = bytes([7]) * 32


def _approved(tmp_path, backend, name):
    stack = PolicyStack(tmp_path, wallet=backend, name=name)
    intent = make_intent(invoice_id=f"INV-M009-{name}")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 1), decision_id=decision.decision_id, now=NOW + 2)
    return stack, intent


def test_scenario_01_rpc_unavailable_before_submission_is_ambiguous_and_never_rebroadcast(tmp_path):
    backend = FakeBackend(send_behavior=ZcashBackendError("zecd_unreachable", "wallet RPC unavailable before submission"), history=[])
    stack, intent = _approved(tmp_path, backend, "rpc_before")
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 3)
    assert exc.value.code == "broadcast_outcome_unknown"
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST_UNKNOWN and record.txid is None
    reservation = stack.policy_store.get_reservation(record.policy_decision_id)
    assert reservation["status"] == "reserved"
    # Reconciliation with empty history does not resolve or rebroadcast.
    reconciled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 4)
    assert reconciled.status == STATUS_BROADCAST_UNKNOWN and reconciled.txid is None
    with pytest.raises(PaymentError) as exc2:
        stack.orchestrator.execute(intent, now=NOW + 5)
    assert exc2.value.code == "reconciliation_required"
    assert len(backend.send_calls) == 1
    assert record.intent_id == intent["intent_id"]


def test_scenario_02_rpc_unavailable_after_submission_reconciles_from_history_once(tmp_path):
    state = {"sent": False}

    def send_then_fail(recipient, amount, memo):
        state["sent"] = True
        raise TimeoutError("RPC dropped immediately after submission")

    history = [{"category": "send", "txid": TXID, "address": "utest1x", "amountZat": -20_000, "time": NOW + 3, "memoStr": "INV-M009-rpc_after"}]
    history[0]["address"] = "utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c"
    backend = FakeBackend(send_behavior=send_then_fail, history=lambda: history if state["sent"] else [], statuses=[make_status(txid=TXID, confirmations=2)])
    stack, intent = _approved(tmp_path, backend, "rpc_after")
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 3)
    assert exc.value.code == "broadcast_outcome_unknown"
    before = stack.payment_store.get(intent["intent_id"])
    assert before.status == STATUS_BROADCAST_UNKNOWN and before.txid is None
    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 4)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID
    assert stack.policy_store.get_reservation(before.policy_decision_id)["status"] == "committed"
    assert len(backend.send_calls) == 1


def test_scenario_03_application_restart_while_broadcasting_never_resends(tmp_path):
    stack = PolicyStack(tmp_path, wallet=FaultyWallet(statuses=[tx_status(2)]), name="restart_broadcasting")
    intent = make_intent(invoice_id="INV-M009-RESTART")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    # Process claimed the broadcast slot and died before recording txid.
    claimed, owner = stack.payment_store.claim_broadcast(intent["intent_id"], now=NOW + 2)
    assert owner and claimed.status == "broadcasting" and claimed.txid is None
    wallet2 = FaultyWallet(history=[], statuses=[])
    from cipherus.payments import PaymentOrchestrator, PaymentStore
    from cipherus.policy import PolicyEngine
    from cipherus.policy_store import PolicyStore

    engine2 = PolicyEngine(PolicyStore(tmp_path / "restart_broadcasting.sqlite3"), clock=lambda: NOW + 5)
    store2 = PaymentStore(tmp_path / "restart_broadcasting-payments.sqlite3")
    orchestrator2 = PaymentOrchestrator(wallet2, store2, policy_engine=engine2, clock=lambda: NOW + 5, sleep=lambda _s: None)
    with pytest.raises(PaymentError) as exc:
        orchestrator2.execute(intent, now=NOW + 5)
    assert exc.value.code in ("broadcast_in_progress_or_unknown", "reconciliation_required")
    assert wallet2.send_calls == []
    assert store2.get(intent["intent_id"]).status in ("broadcasting", STATUS_BROADCAST_UNKNOWN)
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "reserved"
    # If history later reveals the transaction, reconciliation adopts it without resend.
    entry = {"category": "send", "txid": TXID, "address": intent["recipient_address"], "amountZat": -20_000, "time": NOW + 2, "memoStr": "INV-M009-RESTART"}
    wallet3 = FaultyWallet(history=[entry], statuses=[tx_status(2)])
    orchestrator3 = PaymentOrchestrator(wallet3, PaymentStore(tmp_path / "restart_broadcasting-payments.sqlite3"), policy_engine=engine2, clock=lambda: NOW + 6, sleep=lambda _s: None)
    settled = orchestrator3.reconcile(intent["intent_id"], now=NOW + 6)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID
    assert wallet3.send_calls == []
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "committed"


def test_scenario_04_and_05_anchor_unavailable_blocks_approval_and_execution_without_spending(tmp_path):
    ctx = hardened_environment(tmp_path)
    runtime = ctx["runtime"]
    env = ctx["env"]
    try:
        gate = runtime.gate
        time_now = ctx["clock"]
        env.stack.orchestrator.trust_gate = gate
        # Scenario 04: anchor unavailable before approval.
        intent4 = make_intent(invoice_id="INV-M009-ANCHOR-APPROVE")
        sends_before_scenario4 = len(env.stack.wallet.send_calls)
        ctx["provider"].set_available(False)
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.approve(intent4, [], now=time_now["now"])
        assert exc.value.code in ("trust_checkpoint_stale", "operation_blocked_by_trust_state")
        assert env.stack.payment_store.get(intent4["intent_id"]) is None
        assert len(env.stack.wallet.send_calls) == sends_before_scenario4
        # Restore anchor, verify, prepare an approved payment for scenario 05.
        ctx["provider"].set_available(True)
        assert runtime.verify_now(now=time_now["now"]).outcome == "TRUSTED"
        intent5 = make_intent(invoice_id="INV-M009-ANCHOR-EXECUTE")
        decision = env.stack.engine.evaluate(intent5, now=time_now["now"])
        env.stack.orchestrator.approve(intent5, approval_set(intent5, decision, now=time_now["now"]), decision_id=decision.decision_id, now=time_now["now"] + 1)
        # Anchor becomes unavailable before execution.
        ctx["provider"].set_available(False)
        before_sends = len(env.stack.wallet.send_calls)
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.execute(intent5, now=time_now["now"] + 2)
        assert exc.value.code in ("trust_checkpoint_stale", "operation_blocked_by_trust_state")
        assert len(env.stack.wallet.send_calls) == before_sends
        record = env.stack.payment_store.get(intent5["intent_id"])
        assert record.status == STATUS_APPROVED and record.txid is None
        assert env.stack.policy_store.get_reservation(decision.decision_id)["status"] == "reserved"
        # Anchor recovers + verification refresh -> execution proceeds once.
        ctx["provider"].set_available(True)
        assert runtime.verify_now(now=time_now["now"] + 3).outcome == "TRUSTED"
        executed = env.stack.orchestrator.execute(intent5, now=time_now["now"] + 3)
        assert executed.status == STATUS_BROADCAST and len(env.stack.wallet.send_calls) == before_sends + 1
    finally:
        stop_runtime(ctx)


def test_scenario_06_local_database_restored_from_older_backup_detected_and_blocked(tmp_path):
    env = StateEnvironment(tmp_path / "env")
    env.add_invoice_and_fraud_records()
    cp1 = env.checkpoint()
    backup = tmp_path / "payments-old.sqlite3"
    shutil.copyfile(env.payments_db, backup)
    env.add_payment("INV-M009-DB-RESTORE", now=NOW + 30)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 300, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert env.evaluate().outcome == "TRUSTED"
    shutil.copyfile(backup, env.payments_db)
    result = env.evaluate()
    assert result.outcome == "STALE_LOCAL_STATE" and result.valid is False
    # Quarantine blocks new financial operations; old payment evidence is preserved and not rewritten.
    env.manager.record_trust_failure(result.outcome, result.message, now=NOW + 400)
    assert env.manager.state() == STATE_QUARANTINED
    gate = env.gate
    assert gate.is_allowed("payment.execute") is False and gate.is_allowed("reconcile") is False
    assert gate.is_allowed("read") is True
    # Checkpoints remain two distinct monotonic checkpoints; the older cp1 is not silently treated as latest.
    assert cp1["sequence"] == 1 and cp2["sequence"] == 2
    assert env.provider.get_latest_checkpoint()["checkpoint_id"] == cp2["checkpoint_id"]


def test_scenario_07_and_08_older_or_conflicting_provider_checkpoint_detected(tmp_path):
    env = StateEnvironment(tmp_path / "env")
    provider = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="hardened-fake", private_key=KEY, clock=lambda: NOW + 100, independent=True, immutable_storage=True, retention_verified=True)
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp1 = create_checkpoint_from_local_state(provider, state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    cp2 = provider.publish_checkpoint({
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "hardened-fake", "created_at": NOW + 200,
        "audit_event_count": cp1["audit_event_count"], "audit_head_hash": cp1["audit_head_hash"],
        "treasury_policy_id": cp1["treasury_policy_id"], "treasury_policy_version": cp1["treasury_policy_version"],
        "treasury_policy_hash": cp1["treasury_policy_hash"], "journal_heads": cp1["journal_heads"],
    })
    # Scenario 07: provider returns older checkpoint after newer sequence was observed.
    # Make provider latest older by reordering; evaluate with remembered high-water mark detects rollback.
    provider.sequence_order = [cp1["checkpoint_id"]]
    older = evaluate_trust(
        state, provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"],
    )
    assert older.outcome == "ROLLBACK_DETECTED" and any(e["code"] == "checkpoint_regression" for e in older.errors)
    # Scenario 08: provider returns conflicting checkpoints (same sequence, different signed content).
    provider.sequence_order = [cp1["checkpoint_id"], cp2["checkpoint_id"]]
    conflict = create_signed_checkpoint(
        {"application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "hardened-fake", "created_at": NOW + 250,
         "audit_event_count": cp1["audit_event_count"] + 999, "audit_head_hash": "f" * 64,
         "treasury_policy_id": None, "treasury_policy_version": None, "treasury_policy_hash": None, "journal_heads": {}},
        KEY, sequence=2, previous_checkpoint_hash=cp1["checkpoint_hash"],
    )
    provider.inject_conflict(conflict)
    conflicts = provider.detect_conflicts(provider.list_checkpoints())
    assert any(c["code"] == "conflicting_checkpoint_sequence" for c in conflicts)
    assert verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).valid is False
    # Hardened startup fails closed against a conflicting provider.
    manager = TrustStateManager(tmp_path / "hardened_state.sqlite3", allowed_admins=("admin-primary",))
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(
            SecurityProfileConfig(profile="security_hardened", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="hardened-fake", recovery_db=str(tmp_path / "hardened_state.sqlite3")),
            provider=provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, recovery_manager=manager, now=NOW + 100, activate=False,
        )
    assert exc.value.code in ("trust_checkpoint_chain_invalid", "trust_checkpoint_conflict")


def test_scenario_09_recovery_interrupted_and_resumed_with_signed_quorum(tmp_path):
    team = setup_admins(tmp_path / "kms")
    provider = LocalAnchorProvider(tmp_path / "anchor", application_id="cipherus", network="zcash-testnet", anchor_id="recovery-anchor", private_key=KEY, clock=lambda: NOW + 100)
    cp = provider.publish_checkpoint({
        "audit_event_count": 0, "audit_head_hash": ZERO_HASH, "treasury_policy_id": None,
        "treasury_policy_version": None, "treasury_policy_hash": None, "journal_heads": {}, "created_at": NOW + 100,
    })
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary", "admin-secondary"))
    manager.record_trust_failure("ROLLBACK_DETECTED", "simulated rollback", now=NOW + 200)
    service = RecoveryAuthorizationService(manager, team["store"], provider=provider, clock=lambda: NOW + 300, auth_db_path=tmp_path / "auth.sqlite3")
    begin = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, begin, "admin-primary", now=NOW + 300), now=NOW + 300)
    service.execute(begin["request_id"], now=NOW + 301, provider=provider)
    assert manager.state() == STATE_RECOVERY_PENDING
    # Simulate process interruption/restart: new manager/service objects on the same files.
    manager2 = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary", "admin-secondary"))
    service2 = RecoveryAuthorizationService(manager2, team["store"], provider=provider, clock=lambda: NOW + 400, auth_db_path=tmp_path / "auth.sqlite3")
    assert manager2.state() == STATE_RECOVERY_PENDING
    complete = recovery_statement(operation="RECOVERY_COMPLETE", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 400)
    service2.submit_approval(sign_as_admin(team, complete, "admin-primary", now=NOW + 400), now=NOW + 400)
    service2.submit_approval(sign_as_admin(team, complete, "admin-secondary", now=NOW + 400), now=NOW + 401)
    done = service2.execute(complete["request_id"], now=NOW + 402, verification_outcome="TRUSTED", provider=provider)
    assert done["new_state"] == STATE_RECOVERED
    resume = recovery_statement(operation="RECOVERY_RESUME", actor="admin-secondary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 410)
    service2.submit_approval(sign_as_admin(team, resume, "admin-secondary", now=NOW + 410), now=NOW + 410)
    resumed = service2.execute(resume["request_id"], now=NOW + 411, provider=provider)
    assert resumed["new_state"] == STATE_NORMAL and manager2.state() == STATE_NORMAL
    assert service2.verify_execution_log()["valid"] is True
    assert manager2.verify_events()["valid"] is True
    # Replaying the already-executed completion request is rejected.
    from cipherus.recovery_auth import RecoveryAuthError

    with pytest.raises(RecoveryAuthError) as exc:
        service2.execute(complete["request_id"], now=NOW + 412, verification_outcome="TRUSTED", provider=provider)
    assert exc.value.code == "request_already_executed"
