"""Milestone 009: checkpoint scheduler, retry/backoff, freshness, monitoring, concurrency and shutdown."""

from __future__ import annotations

import json
import multiprocessing
import threading
import time
from pathlib import Path

import pytest

from cipherus.checkpoint_scheduler import CheckpointScheduler, SchedulerConfig, SchedulerError
from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.trust_anchor import collect_local_state, verify_local_records
from cipherus.trust_anchor_provider import DeterministicFakeAnchorProvider
from cipherus.trust_checkpoint import verify_checkpoint_chain
from cipherus.trust_recovery import STATE_NORMAL, STATE_QUARANTINED, TrustError, TrustGate, TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from infrastructure.scheduler_worker import run_scheduler_worker


def make_env(tmp_path, name="state"):
    return StateEnvironment(tmp_path / name)


def state_provider_for(env):
    existing = {name: path for name, path in env.store_paths.items() if Path(path).exists()}
    return lambda: collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)


def verifier_for(env):
    existing = {name: path for name, path in env.store_paths.items() if Path(path).exists()}
    return lambda: verify_local_records(existing, key_db=env.key_db)


def make_scheduler(tmp_path, env, *, provider=None, manager=None, gate=None, config=None, clock_value=None, name="sched"):
    provider = provider or LocalAnchorProvider(
        tmp_path / f"anchor-{name}", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="scheduler-anchor",
        private_key=bytes([7]) * 32, clock=lambda: NOW + 100,
    )
    clock = (lambda: clock_value["now"]) if clock_value is not None else (lambda: NOW + 100)
    sched = CheckpointScheduler(
        provider=provider, state_provider=state_provider_for(env), state_db_path=tmp_path / f"{name}.sqlite3",
        config=config or SchedulerConfig(interval_seconds=60, retry_base_seconds=5, retry_max_seconds=20, lock_lease_seconds=30, max_checkpoint_age_seconds=120, max_time_since_publication_seconds=120, max_verification_age_seconds=60, max_consecutive_publication_failures=2),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, manager=manager, gate=gate, record_verifier=verifier_for(env),
        clock=clock, sleep=lambda _s: None, owner_id=f"owner-{name}",
    )
    return sched, provider


def test_initial_publication_persists_state_freshness_and_monitoring(tmp_path):
    env = make_env(tmp_path)
    clock = {"now": NOW + 100}
    sched, provider = make_scheduler(tmp_path, env, clock_value=clock, name="init")
    initial = sched.freshness()
    assert initial["fresh"] is False and initial["degraded"] is True
    assert any("no successful checkpoint" in reason for reason in initial["reasons"])
    result = sched.run_once(now=clock["now"], force=True)
    assert result["ok"] is True and result["published"] is True
    cp = result["checkpoint"]
    assert cp["sequence"] == 1 and cp["previous_checkpoint_hash"] == "0" * 64
    assert provider.get_latest_sequence() == 1
    assert verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).valid is True
    fresh = sched.freshness()
    assert fresh["fresh"] is True and fresh["degraded"] is False
    assert fresh["last_checkpoint_sequence"] == 1 and fresh["checkpoint_age_seconds"] == 0
    health = sched.monitor_health()
    assert health["ok"] is True
    assert health["active_trust_provider"]["provider_type"] == "local_development_file_store"
    assert health["active_trust_provider"]["independent_trust_anchor"] is False
    assert health["latest_local_checkpoint"]["sequence"] == 1
    assert health["latest_remotely_confirmed_checkpoint"]["sequence"] == 1
    assert health["sequence_consistent"] is True
    assert health["unresolved_trust_incidents"] == []
    assert health["secrets_included"] is False
    # Restart persistence: new scheduler instance on same state DB sees fresh state and history.
    sched2, _ = make_scheduler(tmp_path, env, provider=provider, clock_value=clock, name="init")
    assert sched2.freshness()["fresh"] is True
    events = sched2.events()
    assert events and events[0]["event_type"] == "scheduler_skipped" or any(e["event_type"] == "checkpoint_published" for e in events)
    assert any(e["event_type"] == "checkpoint_published" for e in events)


def test_periodic_publication_advances_sequence_and_verifies(tmp_path):
    env = make_env(tmp_path)
    clock = {"now": NOW + 100}
    sched, provider = make_scheduler(tmp_path, env, clock_value=clock, name="periodic")
    first = sched.run_once(now=clock["now"], force=True)
    assert first["ok"] and first["checkpoint"]["sequence"] == 1
    # New local activity after first checkpoint.
    env.add_payment("INV-M009-SCHED", now=NOW + 150)
    env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"scheduler", required_role="treasury", now=NOW + 151)
    clock["now"] = NOW + 200
    second = sched.run_once(now=clock["now"])
    assert second["ok"] and second["published"] is True
    assert second["checkpoint"]["sequence"] == 2
    assert second["checkpoint"]["previous_checkpoint_hash"] == first["checkpoint"]["previous_checkpoint_hash"] or second["checkpoint"]["previous_checkpoint_hash"] != "0" * 64
    checkpoints = provider.list_checkpoints()
    assert [cp["sequence"] for cp in checkpoints] == [1, 2]
    assert checkpoints[1]["previous_checkpoint_hash"] == checkpoints[0]["checkpoint_hash"]
    chain = verify_checkpoint_chain(checkpoints, public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert chain.valid is True
    health = sched.monitor_health(now=clock["now"])
    assert health["latest_local_checkpoint"]["sequence"] == 2 and health["latest_remotely_confirmed_checkpoint"]["sequence"] == 2
    assert health["sequence_consistent"] is True


def test_provider_outage_retry_backoff_and_recovery(tmp_path):
    env = make_env(tmp_path)
    provider = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="scheduler-anchor", private_key=bytes([7]) * 32, clock=lambda: NOW + 100)
    clock = {"now": NOW + 100}
    sched, _ = make_scheduler(tmp_path, env, provider=provider, clock_value=clock, name="retry")
    assert sched.run_once(now=clock["now"], force=True)["ok"] is True
    provider.set_available(False)
    first_fail = sched.run_once(now=clock["now"] + 10)
    assert first_fail["ok"] is False and first_fail["consecutive_failures"] == 1
    assert first_fail["next_retry_at"] == clock["now"] + 15 and first_fail["backoff_seconds"] == 5
    assert first_fail["freshness"]["provider_available"] is False
    # Within backoff window the scheduler skips without hammering the provider.
    skipped = sched.run_once(now=clock["now"] + 12)
    assert skipped["ok"] is False and skipped["skipped"] == "backoff_active"
    # Next allowed attempt fails again; backoff doubles and failures increment.
    second_fail = sched.run_once(now=clock["now"] + 15)
    assert second_fail["consecutive_failures"] == 2 and second_fail["backoff_seconds"] == 10
    # Failure threshold exceeded -> freshness stale/degraded and incidents visible.
    fresh = sched.freshness(now=clock["now"] + 30)
    assert fresh["fresh"] is False and any("consecutive publication failures" in r for r in fresh["reasons"])
    # Provider recovers; after retry time next cycle succeeds and resets failures/backoff.
    provider.set_available(True)
    recovered = sched.run_once(now=clock["now"] + 30, force=True)
    assert recovered["ok"] is True and recovered["freshness"]["fresh"] is True
    assert sched.freshness(now=clock["now"] + 30)["consecutive_failures"] == 0
    assert any(event["event_type"] == "scheduler_cycle_failed" for event in sched.events())
    assert any(event["outcome"] == "failed" for event in sched.events())


def test_freshness_staleness_blocks_gate_critical_ops_and_scheduler_republishes(tmp_path):
    env = make_env(tmp_path)
    manager = env.manager
    gate = TrustGate(manager)
    clock = {"now": NOW + 100}
    config = SchedulerConfig(interval_seconds=60, retry_base_seconds=5, retry_max_seconds=20, lock_lease_seconds=30, max_checkpoint_age_seconds=40, max_time_since_publication_seconds=40, max_verification_age_seconds=30, max_consecutive_publication_failures=2)
    sched, provider = make_scheduler(tmp_path, env, manager=manager, gate=gate, config=config, clock_value=clock, name="stale")
    assert sched.run_once(now=clock["now"], force=True)["ok"] is True
    gate.require("payment.execute")  # fresh at publication time
    # Advance beyond verification/checkpoint age: stale state blocks critical ops but not reads.
    clock["now"] = NOW + 100 + 35
    assert sched.freshness()["fresh"] is False
    with pytest.raises(TrustError) as exc:
        gate.require("payment.execute")
    assert exc.value.code == "trust_checkpoint_stale"
    gate.require("read"); gate.require("audit")
    health = sched.monitor_health(now=clock["now"])
    assert health["ok"] is False and health["freshness"]["degraded"] is True
    assert health["unresolved_trust_incidents"]
    # Scheduler publishes a fresh checkpoint at the new time; freshness returns and gate allows critical ops.
    republished = sched.run_once(now=clock["now"], force=True)
    assert republished["ok"] is True and republished["published"] is True
    assert sched.freshness()["fresh"] is True
    gate.require("payment.execute")
    assert provider.get_latest_sequence() == 2


def test_scheduler_refuses_to_publish_when_quarantined_tampered_or_regressed(tmp_path):
    env = make_env(tmp_path)
    manager = env.manager
    gate = TrustGate(manager)
    clock = {"now": NOW + 100}
    sched, provider = make_scheduler(tmp_path, env, manager=manager, gate=gate, clock_value=clock, name="refuse")
    assert sched.run_once(now=clock["now"], force=True)["ok"] is True
    # 1. Quarantined state: skip publication, do not extend chain.
    manager.record_trust_failure("ROLLBACK_DETECTED", "test rollback", now=clock["now"] + 1)
    skipped = sched.run_once(now=clock["now"] + 2)
    assert skipped["ok"] is False and skipped["skipped"] == "trust_state_quarantined"
    assert provider.get_latest_sequence() == 1
    # Reset trust state via a fresh env/manager/scheduler for tamper and regression checks.
    env2 = make_env(tmp_path, name="state2")
    manager2 = env2.manager
    gate2 = TrustGate(manager2)
    clock2 = {"now": NOW + 100}
    sched2, provider2 = make_scheduler(tmp_path, env2, manager=manager2, gate=gate2, clock_value=clock2, name="refuse2")
    assert sched2.run_once(now=clock2["now"], force=True)["ok"] is True
    # 2. Local financial record tampering: record_verifier fails, no publication.
    import sqlite3

    conn = sqlite3.connect(str(env2.payments_db), isolation_level=None)
    try:
        conn.execute("UPDATE payments SET amount_zatoshis = 1 WHERE intent_id = ?", (env2.intent["intent_id"],))
    finally:
        conn.close()
    tampered = sched2.run_once(now=clock2["now"] + 10, force=True)
    assert tampered["ok"] is False and tampered["error"]["code"] == "local_record_integrity_failed"
    assert provider2.get_latest_sequence() == 1
    # 3. Provider regression: build a fresh clean environment (tamper is never repaired automatically).
    env3 = make_env(tmp_path, name="state3")
    manager3 = env3.manager
    gate3 = TrustGate(manager3)
    clock3 = {"now": NOW + 100}
    fake3 = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="scheduler-anchor", private_key=bytes([7]) * 32, clock=lambda: NOW + 100)
    sched3, provider3 = make_scheduler(tmp_path, env3, provider=fake3, manager=manager3, gate=gate3, clock_value=clock3, name="refuse3")
    cp1_result = sched3.run_once(now=clock3["now"], force=True)
    assert cp1_result["ok"] is True
    cp1 = provider3.get_latest_checkpoint()
    # Publish a second valid checkpoint via the scheduler; then force provider to present cp1 as latest.
    clock3["now"] = NOW + 200
    cp2_result = sched3.run_once(now=clock3["now"], force=True)
    assert cp2_result["ok"] is True and provider3.get_latest_sequence() == 2
    provider3.sequence_order = [cp1["checkpoint_id"]]
    regressed = sched3.run_once(now=clock3["now"] + 10, force=True)
    assert regressed["ok"] is False and regressed["error"]["code"] == "provider_checkpoint_regression"
    assert manager3.state() == STATE_QUARANTINED
    # 4. Provider with conflicting checkpoint list fails closed.
    env4 = make_env(tmp_path, name="state4")
    fake = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="scheduler-anchor", private_key=bytes([7]) * 32, clock=lambda: NOW + 100)
    clock4 = {"now": NOW + 100}
    sched4, _ = make_scheduler(tmp_path, env4, provider=fake, clock_value=clock4, name="refuse4")
    assert sched4.run_once(now=clock4["now"], force=True)["ok"] is True
    cp_first = fake.get_latest_checkpoint()
    # Inject a different checkpoint with the same sequence as a conflicting provider listing.
    from cipherus.trust_checkpoint import compute_checkpoint_hash, checkpoint_id_for_hash, create_signed_checkpoint

    conflict = create_signed_checkpoint(
        {"application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "scheduler-anchor", "created_at": NOW + 100,
         "audit_event_count": 999999, "audit_head_hash": "f" * 64, "treasury_policy_id": None, "treasury_policy_version": None,
         "treasury_policy_hash": None, "journal_heads": {}},
        bytes([7]) * 32, sequence=1, previous_checkpoint_hash="0" * 64,
    )
    fake.inject_conflict(conflict)
    clock4["now"] = NOW + 110
    conflict_result = sched4.run_once(now=clock4["now"], force=True)
    assert conflict_result["ok"] is False
    assert conflict_result["error"]["code"] in ("provider_chain_invalid", "provider_conflicting_checkpoints")


def test_concurrent_schedulers_threads_and_processes_do_not_conflict(tmp_path):
    env = make_env(tmp_path)
    clock = {"now": NOW + 100}
    # Thread-level overlap with a deliberately slow provider publication.
    class SlowProvider(DeterministicFakeAnchorProvider):
        def publish_checkpoint(self, fields):
            time.sleep(0.2)
            return super().publish_checkpoint(fields)

    provider = SlowProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="scheduler-anchor", private_key=bytes([7]) * 32, clock=lambda: NOW + 100)
    sched_a, _ = make_scheduler(tmp_path, env, provider=provider, clock_value=clock, name="conc_thread")
    sched_b, _ = make_scheduler(tmp_path, env, provider=provider, clock_value=clock, name="conc_thread")
    barrier = threading.Barrier(2)
    results: dict[str, dict] = {}

    def run(name, sched):
        barrier.wait(timeout=10)
        results[name] = sched.run_once(now=clock["now"], force=True)

    ta = threading.Thread(target=run, args=("a", sched_a)); tb = threading.Thread(target=run, args=("b", sched_b))
    ta.start(); tb.start(); ta.join(timeout=15); tb.join(timeout=15)
    assert not ta.is_alive() and not tb.is_alive()
    statuses = sorted(result["ok"] for result in results.values())
    assert statuses == [False, True]
    assert any(result.get("skipped") == "overlapping_execution_locked" for result in results.values())
    assert provider.get_latest_sequence() == 1
    assert len(provider.list_checkpoints()) == 1
    # Process-level concurrency using spawn workers, a shared scheduler state DB and shared local file anchor.
    env_p = make_env(tmp_path, name="proc_state")
    anchor_dir = tmp_path / "proc-anchor"
    config = {
        "anchor_dir": str(anchor_dir), "state_paths": {name: str(path) for name, path in env_p.store_paths.items()},
        "key_db": str(env_p.key_db), "now": NOW + 100, "state_db": str(tmp_path / "proc-scheduler.sqlite3"),
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "scheduler-anchor",
        "private_key_hex": (bytes([7]) * 32).hex(),
    }
    ctx = multiprocessing.get_context("spawn")
    processes = [ctx.Process(target=run_scheduler_worker, args=({**config, "owner_id": f"proc-{i}"},)) for i in range(2)]
    for proc in processes:
        proc.start()
    for proc in processes:
        proc.join(timeout=60)
        assert proc.exitcode == 0
    reopened = LocalAnchorProvider(anchor_dir, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="scheduler-anchor", private_key=bytes([7]) * 32)
    checkpoints = reopened.list_checkpoints()
    assert [cp["sequence"] for cp in checkpoints] == list(range(1, len(checkpoints) + 1))
    assert 1 <= len(checkpoints) <= 2
    assert verify_checkpoint_chain(checkpoints, public_key_b64=reopened.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).valid is True


def test_graceful_shutdown_status_file_and_config_validation(tmp_path):
    env = make_env(tmp_path)
    status_file = tmp_path / "monitor" / "status.json"
    config = SchedulerConfig(interval_seconds=1, retry_base_seconds=1, retry_max_seconds=2, lock_lease_seconds=10, max_checkpoint_age_seconds=3600, max_time_since_publication_seconds=3600, max_verification_age_seconds=3600, max_consecutive_publication_failures=3, status_file=str(status_file))
    sched, provider = make_scheduler(tmp_path, env, config=config, clock_value={"now": NOW + 100}, name="serve")
    thread = sched.start_background()
    deadline = time.time() + 8
    while time.time() < deadline and provider.get_latest_sequence() < 1:
        time.sleep(0.05)
    assert provider.get_latest_sequence() == 1
    sched.stop(timeout=5)
    assert not thread.is_alive()
    time.sleep(0.05)
    assert status_file.exists()
    status = json.loads(status_file.read_text(encoding="utf-8"))
    assert status["secrets_included"] is False
    assert status["active_trust_provider"]["provider_type"] == "local_development_file_store"
    assert status["latest_local_checkpoint"]["sequence"] >= 1
    # stop is idempotent; invalid configs are rejected.
    sched.stop(timeout=1)
    for bad in ({"interval_seconds": 0}, {"retry_base_seconds": 10, "retry_max_seconds": 5}, {"unknown": 1}):
        with pytest.raises(SchedulerError):
            SchedulerConfig.from_mapping(bad)
    with pytest.raises(SchedulerError):
        CheckpointScheduler(provider=None, state_provider=lambda: None, state_db_path=tmp_path / "bad.sqlite3")
