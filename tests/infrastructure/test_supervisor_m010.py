"""Milestone 010: scheduler worker process supervision tests (real child process on Windows/portable)."""

from __future__ import annotations

import json
import os
import time

from cipherus.alerts import AlertManager
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.supervisor import ProcessSupervisor, SupervisorConfig, _pid_alive, _terminate_pid
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK
from infrastructure.m010_helpers import KEY, PUBLIC, make_full_environment, publish_checkpoint, runtime_config_for
from infrastructure.remote_anchor_stub import RemoteAnchorStub


def _prepare_worker(tmp_path, monkeypatch, *, name="worker"):
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-supervisor-remote").start()
    token_file = tmp_path / f"{name}-token.txt"
    token_file.write_text(stub.token + "\n", encoding="utf-8")
    signing_file = tmp_path / f"{name}-signing.hex"
    signing_file.write_text(KEY.hex(), encoding="utf-8")
    monkeypatch.setenv("CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE", str(signing_file))
    provider = HttpTrustAnchorProvider(
        RemoteAnchorConfig(
            base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
            expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01,
        ),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
    )
    state = make_full_environment(tmp_path / f"{name}-full", provider)
    now_real = int(time.time())
    publish_checkpoint(provider, state["env"], created_at=now_real)
    provider_spec = {
        "type": "http", "base_url": stub.base_url, "provider_id": stub.provider_id,
        "token_file": str(token_file), "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "publish": True, "require_https": False, "timeout_seconds": 2.0, "max_retries": 1, "retry_backoff_seconds": 0.01,
    }
    alert_store = tmp_path / f"{name}-alerts.sqlite3"
    runtime_config = runtime_config_for(state, provider_spec=provider_spec, alert_store=alert_store)
    runtime_config["scheduler"]["interval_seconds"] = 1
    runtime_config["scheduler"]["max_checkpoint_age_seconds"] = 300
    runtime_config["scheduler"]["max_time_since_publication_seconds"] = 300
    runtime_config["scheduler"]["max_verification_age_seconds"] = 120
    runtime_config["scheduler"]["lock_lease_seconds"] = 10
    runtime_config["security_profile"]["max_checkpoint_age_seconds"] = 300
    runtime_config["security_profile"]["max_verification_age_seconds"] = 120
    runtime_config_path = tmp_path / f"{name}-runtime.json"
    runtime_config_path.write_text(json.dumps(runtime_config), encoding="utf-8")
    return stub, provider, state, runtime_config_path, alert_store


def _supervisor_config(tmp_path, runtime_config_path, *, name="sup", **overrides):
    data = {
        "runtime_config": str(runtime_config_path), "state_dir": str(tmp_path / f"{name}-state"),
        "max_restarts": 2, "restart_window_seconds": 60, "restart_backoff_seconds": 0.1,
        "startup_wait_seconds": 8, "heartbeat_stale_seconds": 10, "stop_timeout_seconds": 8,
    }
    data.update(overrides)
    return SupervisorConfig.from_mapping(data)


def _wait_for(predicate, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_worker_process_startup_cycle_health_and_graceful_shutdown(tmp_path, monkeypatch):
    stub, provider, state, runtime_config, alert_store = _prepare_worker(tmp_path, monkeypatch)
    supervisor = ProcessSupervisor(_supervisor_config(tmp_path, runtime_config))
    try:
        status = supervisor.start()
        assert status["state"] == "running" and status["ok"] is True
        assert status["process_liveness"]["alive"] is True and status["pid"]
        assert status["heartbeat"]["status"] == "running"
        assert status["total_startups"] == 1 and status["secrets_included"] is False
        # Worker performs a scheduler cycle and publishes monotonic checkpoint 2 remotely.
        assert _wait_for(lambda: len(provider.list_checkpoints()) >= 2, timeout=8.0)
        chain = provider.list_checkpoints()
        assert [cp["sequence"] for cp in chain] == [1, 2]
        assert chain[1]["previous_checkpoint_hash"] == chain[0]["checkpoint_hash"]
        assert _wait_for(lambda: (supervisor.status().get("heartbeat") or {}).get("last_cycle_at") is not None, timeout=5.0)
        hb = supervisor.status()["heartbeat"]
        assert hb["last_ok"] is True and hb["last_published"] is True
        # Graceful stop via stop file, process exits and is not alive.
        pid = status["pid"]
        stopped = supervisor.stop(timeout=8.0)
        assert stopped["state"] == "stopped" and stopped["pid"] is None
        assert stopped["process_liveness"]["alive"] is False
        assert _wait_for(lambda: not _pid_alive(pid), timeout=3.0)
        events = [item.get("event") for item in stopped["recent_events"]]
        assert "graceful_shutdown" in events and "worker_stopped_gracefully" in events
        # No secrets in status/config output.
        rendered = json.dumps(supervisor.status())
        assert stub.token not in rendered and KEY.hex() not in rendered
    finally:
        supervisor.stop(timeout=3.0)
        stub.stop()


def test_failed_hardened_startup_is_visible_incident_and_not_automatically_restarted(tmp_path, monkeypatch):
    stub, provider, state, runtime_config_path, alert_store = _prepare_worker(tmp_path, monkeypatch, name="bad")
    # Replace provider with a test fake that cannot satisfy hardened profile requirements.
    bad_config = json.loads(runtime_config_path.read_text(encoding="utf-8"))
    bad_config["provider"] = {"type": "fake", "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "fake"}
    bad_path = tmp_path / "bad-runtime.json"
    bad_path.write_text(json.dumps(bad_config), encoding="utf-8")
    supervisor = ProcessSupervisor(_supervisor_config(tmp_path, bad_path, name="bad-sup", max_restarts=3))
    try:
        status = supervisor.start()
        assert status["state"] == "startup_failed" and status["ok"] is False
        assert status["startup_failure"]["exit_code"] == 78
        assert status["startup_failure"]["code"] in ("independent_anchor_required", "trust_checkpoint_required", "trust_anchor_provider_unavailable")
        assert status["last_exit_code"] == 78 and status["pid"] is None
        assert status["total_startups"] == 1 and status["restarts_in_window"] == 0
        # Repeated supervision ticks never restart a failed hardened startup.
        for _ in range(4):
            ticked = supervisor.tick()
            assert ticked["state"] == "startup_failed" and ticked["total_startups"] == 1
        assert [item.get("event") for item in status["recent_events"]].count("startup_failed") >= 1
        # Local alert incident was preserved even though no external channel exists.
        alerts = AlertManager(alert_store, None).alerts()
        assert any(item["event_type"] == "hardened_startup_failure" for item in alerts)
        # Explicit operator restart is possible after fixing config, but with same broken config fails visibly again.
        explicit = supervisor.restart()
        assert explicit["state"] == "startup_failed" and explicit["total_startups"] == 2
        rendered = json.dumps(explicit)
        assert stub.token not in rendered and KEY.hex() not in rendered
    finally:
        supervisor.stop(timeout=2.0)
        stub.stop()


def test_worker_crash_triggers_bounded_restart_and_budget_exhaustion(tmp_path, monkeypatch):
    stub, provider, state, runtime_config, alert_store = _prepare_worker(tmp_path, monkeypatch, name="crash")
    supervisor = ProcessSupervisor(_supervisor_config(
        tmp_path, runtime_config, name="crash-sup", max_restarts=2, restart_backoff_seconds=0.05, restart_window_seconds=60,
    ))
    try:
        status = supervisor.start()
        assert status["state"] == "running"
        first_pid = status["pid"]
        # Crash #1.
        _terminate_pid(first_pid)
        assert _wait_for(lambda: not _pid_alive(first_pid), timeout=5.0)
        after_crash = supervisor.tick()
        assert after_crash["state"] == "restart_scheduled" and after_crash["next_restart_at"] is not None
        assert after_crash["restarts_in_window"] == 0
        time.sleep(0.15)
        restarted = supervisor.tick()
        assert restarted["state"] == "running" and restarted["pid"] != first_pid
        assert restarted["total_startups"] == 2 and restarted["restarts_in_window"] == 1
        second_pid = restarted["pid"]
        # Crash #2.
        _terminate_pid(second_pid)
        assert _wait_for(lambda: not _pid_alive(second_pid), timeout=5.0)
        scheduled = supervisor.tick()
        assert scheduled["state"] == "restart_scheduled"
        time.sleep(0.2)
        restarted2 = supervisor.tick()
        assert restarted2["state"] == "running" and restarted2["pid"] not in (first_pid, second_pid)
        assert restarted2["total_startups"] == 3 and restarted2["restarts_in_window"] == 2
        third_pid = restarted2["pid"]
        # Crash #3 exceeds max_restarts=2 -> terminal visible incident, no further restarts.
        _terminate_pid(third_pid)
        assert _wait_for(lambda: not _pid_alive(third_pid), timeout=5.0)
        exhausted = supervisor.tick()
        assert exhausted["state"] == "restart_budget_exhausted" and exhausted["ok"] is False
        assert exhausted["last_error"] == "restart_budget_exhausted" and exhausted["pid"] is None
        assert exhausted["total_startups"] == 3
        for _ in range(3):
            again = supervisor.tick()
            assert again["state"] == "restart_budget_exhausted" and again["total_startups"] == 3
        assert any(item.get("event") == "restart_budget_exhausted" for item in exhausted["recent_events"])
        # Restart resets the incident state and starts a fresh worker explicitly.
        recovered = supervisor.restart()
        assert recovered["state"] == "running" and recovered["total_startups"] == 4
        assert recovered["restarts_in_window"] == 0
    finally:
        supervisor.stop(timeout=4.0)
        stub.stop()
