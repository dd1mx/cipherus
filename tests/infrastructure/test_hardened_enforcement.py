"""Milestone 009: explicit security profiles, mandatory hardened TrustGate and bypass prevention."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from cipherus.approvals import ApprovalError, create_approval
from cipherus.checkpoint_scheduler import CheckpointScheduler, SchedulerConfig
from cipherus.key_management import KeyManagementError, KeyManagementService
from cipherus.payments import PaymentError, PaymentOrchestrator, PaymentStore
from cipherus.policies import PolicyError, TreasuryPolicy
from cipherus.policy_store import PolicyStore
from cipherus.record_integrity import append_record_version
from cipherus.security_runtime import (
    PROFILE_DEVELOPMENT,
    PROFILE_SECURITY_HARDENED,
    SecurityProfileConfig,
    SecurityProfileError,
    active_runtime,
    deactivate_runtime,
    hardened_active,
    start_security_runtime,
)
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state, evaluate_trust
from cipherus.trust_anchor_provider import DeterministicFakeAnchorProvider
from cipherus.trust_config import TrustConfigError, TrustConfigStore
from cipherus.trust_recovery import STATE_QUARANTINED, TrustError, TrustGate, TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from infrastructure.m009_helpers import hardened_environment, stop_runtime, setup_admins
from security.fault_injection import TREASURY, FaultyWallet, approval_set, make_intent, tx_status


def _fake_provider(clock_now=NOW + 100, **kwargs):
    params = dict(
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="hardened-fake",
        private_key=bytes([7]) * 32, clock=lambda: clock_now, independent=True, immutable_storage=True,
        retention_verified=True,
    )
    params.update(kwargs)
    return DeterministicFakeAnchorProvider(**params)


def _base_config(tmp_path, **overrides):
    data = dict(
        profile=PROFILE_SECURITY_HARDENED, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK,
        anchor_id="hardened-fake", recovery_db=str(tmp_path / "trust_state.sqlite3"),
        max_checkpoint_age_seconds=3600, max_verification_age_seconds=900,
    )
    data.update(overrides)
    return SecurityProfileConfig(**data)


def test_development_profile_is_explicit_local_only_and_allows_legacy_construction(tmp_path):
    env = StateEnvironment(tmp_path / "dev")
    runtime = start_security_runtime(
        SecurityProfileConfig(profile=PROFILE_DEVELOPMENT, recovery_db=str(tmp_path / "dev_state.sqlite3")),
        provider=env.provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db,
        now=NOW + 100, activate=True,
    )
    try:
        assert runtime.hardened is False and active_runtime() is runtime and hardened_active() is False
        health = runtime.health(now=NOW + 100)
        assert health["hardened_mode_active"] is False
        assert health["security_status"] == "development_local_only_degraded_trust"
        assert health["active_trust_provider"]["independent_trust_anchor_reported"] is False
        assert health["independent_administration_established"] is False
        assert health["external_anchor_deployed"] is False
        # In development profile legacy construction without gate remains available.
        legacy = PaymentOrchestrator(env.stack.wallet, env.stack.payment_store, policy_engine=env.stack.engine, clock=lambda: NOW, sleep=lambda _s: None)
        intent = make_intent(invoice_id="INV-M009-DEV")
        decision = env.stack.engine.evaluate(intent, now=NOW + 10)
        legacy.approve(intent, approval_set(intent, decision, now=NOW + 10), decision_id=decision.decision_id, now=NOW + 11)
        assert legacy.execute(intent, now=NOW + 12).status == "broadcast"
        # Missing provider/stale freshness do not masquerade as independent/hardened.
        snap = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
        from cipherus.trust_anchor import create_checkpoint_from_local_state

        cp = create_checkpoint_from_local_state(env.provider, snap, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
        assert env.provider.get_capabilities().independent_trust_anchor is False
        assert cp["sequence"] == 1
    finally:
        runtime.shutdown()
        assert active_runtime() is None


def test_hardened_startup_rejects_missing_or_weak_dependencies(tmp_path):
    env = StateEnvironment(tmp_path / "env")
    manager_path = tmp_path / "hardened_state.sqlite3"
    # Missing provider.
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=None, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "trust_anchor_provider_required"
    # Local provider cannot satisfy independent hardened deployment policy.
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=env.provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "independent_anchor_required"
    # Fake provider default is not independent either.
    weak = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="hardened-fake", private_key=bytes([7]) * 32)
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=weak, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "independent_anchor_required"
    # Independent but non-immutable.
    no_immutable = _fake_provider(immutable_storage=False)
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=no_immutable, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "immutable_storage_required"
    # Immutable but retention not verified.
    no_retention = _fake_provider(retention_verified=False)
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=no_retention, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "retention_verification_required"
    # Independent provider with no existing checkpoint.
    provider = _fake_provider()
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "trust_checkpoint_required"
    # Publish checkpoint at NOW+100, then attempt startup much later -> stale.
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    create_checkpoint_from_local_state(provider, state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100 + 7200, activate=False)
    assert exc.value.code == "trust_checkpoint_stale"
    # Hardened startup requires state for verification and a recovery store.
    provider2 = _fake_provider()
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    create_checkpoint_from_local_state(provider2, state2, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=provider2, now=NOW + 100, activate=False)
    assert exc.value.code == "startup_state_required"
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(SecurityProfileConfig(profile=PROFILE_SECURITY_HARDENED, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="hardened-fake", recovery_db=None), provider=provider2, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "hardened_recovery_store_required"
    assert active_runtime() is None


def test_hardened_startup_rejects_tampered_local_state(tmp_path):
    env = StateEnvironment(tmp_path / "env")
    provider = _fake_provider()
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    create_checkpoint_from_local_state(provider, state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    conn = sqlite3.connect(str(env.payments_db), isolation_level=None)
    try:
        conn.execute("UPDATE payments SET amount_zatoshis = 1 WHERE intent_id = ?", (env.intent["intent_id"],))
    finally:
        conn.close()
    with pytest.raises(SecurityProfileError) as exc:
        start_security_runtime(_base_config(tmp_path), provider=provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db, now=NOW + 100, activate=False)
    assert exc.value.code == "startup_trust_verification_failed"
    assert active_runtime() is None


def test_hardened_runtime_blocks_legacy_constructor_and_operation_bypass(tmp_path):
    context = hardened_environment(tmp_path)
    runtime = context["runtime"]
    env = context["env"]
    try:
        assert runtime.hardened is True and hardened_active() is True
        gate = runtime.gate
        assert gate is not None and runtime.owns_gate(gate)
        health = runtime.health(now=context["now"])
        assert health["hardened_mode_active"] is True and health["security_status"] == "hardened"
        assert health["trust_gate"]["configured"] is True and health["trust_gate"]["owned_by_active_runtime"] is True
        assert health["trust_gate"]["trust_state"] == "NORMAL"
        assert health["freshness"]["fresh"] is True
        assert health["external_anchor_deployed"] is False  # no external attestation/deployment claimed
        assert health["secrets_included"] is False
        # Legacy constructors without the active runtime gate fail closed.
        with pytest.raises(SecurityProfileError) as exc:
            PolicyStore(tmp_path / "legacy_policy.sqlite3")
        assert exc.value.code == "hardened_trust_gate_required"
        with pytest.raises(SecurityProfileError) as exc:
            PaymentOrchestrator(FaultyWallet(), PaymentStore(tmp_path / "legacy_payments.sqlite3"), clock=lambda: NOW, sleep=lambda _s: None)
        assert exc.value.code == "hardened_trust_gate_required"
        with pytest.raises(SecurityProfileError) as exc:
            KeyManagementService(env.team["store"], env.team["provider"])
        assert exc.value.code == "hardened_trust_gate_required"
        # A foreign gate (not owned by active runtime) is rejected.
        foreign_gate = TrustGate(TrustStateManager(tmp_path / "foreign_state.sqlite3"))
        with pytest.raises(SecurityProfileError) as exc:
            PolicyStore(tmp_path / "foreign_policy.sqlite3", trust_gate=foreign_gate)
        assert exc.value.code == "hardened_untrusted_gate"
        with pytest.raises(SecurityProfileError) as exc:
            PaymentOrchestrator(FaultyWallet(), PaymentStore(tmp_path / "foreign_payments.sqlite3"), trust_gate=foreign_gate, clock=lambda: NOW, sleep=lambda _s: None)
        assert exc.value.code == "hardened_untrusted_gate"
        # Objects constructed before activation (or whose gate is removed/altered) fail at critical operations.
        assert env.stack.orchestrator.trust_gate is None
        intent = make_intent(invoice_id="INV-M009-BYPASS")
        decision = env.stack.engine.evaluate(intent, now=NOW + 20)
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 20), decision_id=decision.decision_id, now=NOW + 21)
        assert exc.value.code == "hardened_trust_gate_required"
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.execute(intent, now=NOW + 22)
        assert exc.value.code == "hardened_trust_gate_required"
        # PolicyStore object created pre-activation has no gate; add_policy fails at operation.
        v1 = env.stack.policy_store.get_active_policy("cipherus-treasury")
        with pytest.raises(PolicyError) as exc:
            env.stack.policy_store.add_policy(TreasuryPolicy(version=2, previous_hash=v1.policy_hash, max_amount_zatoshis=5 * 100_000_000), now=NOW + 23)
        assert exc.value.code == "hardened_trust_gate_required"
        # KMS service created pre-activation has no gate; signing/admin fails at operation.
        with pytest.raises(KeyManagementError) as exc:
            env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"x", required_role="treasury", now=NOW + 24)
        assert exc.value.code == "hardened_trust_gate_required"
        # Setting a valid gate then removing it again is still blocked.
        env.stack.orchestrator.trust_gate = runtime.gate
        # This intent has no approved payment record: gate is consulted before record lookup and passes in NORMAL.
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.execute(intent, now=NOW + 25)
        assert exc.value.code == "not_approved"
        env.stack.orchestrator.trust_gate = None
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.execute(intent, now=NOW + 26)
        assert exc.value.code == "hardened_trust_gate_required"
        # Trust configuration changes without gate/runtime binding fail closed.
        config_store = TrustConfigStore(tmp_path / "bad_config.sqlite3")
        with pytest.raises(TrustConfigError) as exc:
            config_store.set_config({"profile": "development"}, actor="admin-primary", reason="downgrade", now=NOW + 27)
        assert exc.value.code == "hardened_trust_gate_required"
    finally:
        stop_runtime(context)
    assert active_runtime() is None


def test_hardened_freshness_and_quarantine_block_new_financial_operations(tmp_path):
    context = hardened_environment(tmp_path, max_verification_age_seconds=60)
    runtime = context["runtime"]
    env = context["env"]
    try:
        gate = runtime.gate
        time_now = context["clock"]
        # Prepare an approved payment in NORMAL using the owned gate.
        env.stack.orchestrator.trust_gate = gate
        wallet = env.stack.wallet
        before_sends = len(wallet.send_calls)
        intent = make_intent(invoice_id="INV-M009-STALE")
        decision = env.stack.engine.evaluate(intent, now=NOW + 100)
        env.stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 100), decision_id=decision.decision_id, now=NOW + 101)
        gate.require("payment.execute")
        # Advance clock beyond maximum verification age -> stale; new execution blocked.
        time_now["now"] = context["now"] + 120
        freshness = runtime.freshness()
        assert freshness["fresh"] is False and freshness["degraded"] is True
        assert any("verification age" in reason for reason in freshness["reasons"])
        with pytest.raises(TrustError) as exc:
            gate.require("payment.execute")
        assert exc.value.code == "trust_checkpoint_stale"
        gate.require("read")  # read/audit stays available
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.execute(intent, now=time_now["now"])
        assert exc.value.code == "trust_checkpoint_stale"
        assert len(wallet.send_calls) == before_sends
        assert env.stack.payment_store.get(intent["intent_id"]).status == "approved"
        # Fresh verification restores NORMAL operation; payment executes once.
        evaluation = runtime.verify_now(now=time_now["now"])
        assert evaluation.outcome == "TRUSTED"
        gate.require("payment.execute")
        executed = env.stack.orchestrator.execute(intent, now=time_now["now"])
        assert executed.status == "broadcast" and len(wallet.send_calls) == before_sends + 1
        # Quarantine blocks approval/execution/policy/key ops; read/audit/reconcile remain.
        context["manager"].record_trust_failure("ROLLBACK_DETECTED", "simulated rollback", now=time_now["now"])
        assert context["manager"].state() == STATE_QUARANTINED
        new_intent = make_intent(invoice_id="INV-M009-BLOCKED")
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.approve(new_intent, [], now=time_now["now"])
        assert exc.value.code == "operation_blocked_by_trust_state"
        with pytest.raises(PaymentError) as exc:
            env.stack.orchestrator.execute(intent, now=time_now["now"])
        assert exc.value.code == "operation_blocked_by_trust_state"
        assert gate.is_allowed("read") and gate.is_allowed("audit")
        # Reconciliation of already-broadcast payment remains allowed while quarantined.
        settled = env.stack.orchestrator.reconcile(intent["intent_id"], now=time_now["now"])
        assert settled.status == "confirmed"
        # Direct approval creation in quarantine is blocked by the runtime gate.
        with pytest.raises(TrustError) as exc2:
            create_approval(new_intent, TREASURY, "treasury", now=time_now["now"] + 1)
        assert exc2.value.code in ("operation_blocked_by_trust_state", "ApprovalError")
    finally:
        stop_runtime(context)


def test_hardened_untrusted_scheduler_and_legacy_pre_activation_objects(tmp_path):
    context = hardened_environment(tmp_path)
    runtime = context["runtime"]
    env = context["env"]
    try:
        # Scheduler not owned by active hardened runtime cannot publish/fail closed.
        external_scheduler = CheckpointScheduler(
            provider=context["provider"], state_provider=lambda: collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths),
            state_db_path=tmp_path / "external_scheduler.sqlite3", config=SchedulerConfig(), application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK,
            clock=lambda: context["now"],
        )
        result = external_scheduler.run_once(now=context["now"] + 10, force=True)
        assert result["ok"] is False and result["error"]["code"] == "hardened_scheduler_untrusted"
        assert context["provider"].get_latest_sequence() == 1
    finally:
        stop_runtime(context)
