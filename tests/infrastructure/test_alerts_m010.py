"""Milestone 010: alert provider abstraction, delivery tracking, retries, dedup, storm and redaction."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cipherus.alerts import (
    EVENT_HARDENED_STARTUP_FAILURE,
    EVENT_REMOTE_ANCHOR_UNAVAILABLE,
    EVENT_SCHEDULER_FAILURE,
    EVENT_STALE_CHECKPOINT,
    AlertConfig,
    AlertManager,
    DeterministicFakeAlertProvider,
    WebhookAlertProvider,
    build_alert_manager_from_spec,
    sanitize_alert_details,
)
from cipherus.checkpoint_scheduler import CheckpointScheduler, SchedulerConfig
from cipherus.operational_config import build_runtime_from_config, build_scheduler_from_config
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state
from cipherus.trust_anchor_provider import DeterministicFakeAnchorProvider
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from infrastructure.m009_helpers import hardened_environment, stop_runtime
from infrastructure.remote_anchor_stub import RemoteAnchorStub


def test_alert_creation_success_and_cli_status(tmp_path):
    provider = DeterministicFakeAlertProvider()
    manager = AlertManager(tmp_path / "alerts.sqlite3", provider, clock=lambda: NOW)
    result = manager.emit(
        "stale_checkpoint", subject_id="scheduler", now=NOW + 1,
        details={"reason": "checkpoint age exceeds maximum", "sequence": 4, "checkpoint_id": "cp_" + "a" * 24},
    )
    assert result["delivery_status"] == "delivered" and result["local_incident_preserved"] is True
    assert result["delivery_attempts"] == 1 and result["alert_delivery_failed"] is False
    assert len(provider.delivered) == 1
    payload = provider.delivered[0]
    assert payload["event_type"] == "stale_checkpoint" and payload["severity"] == "high"
    assert payload["schema"] == "cipherus-alert-v1" and payload["subject_id"] == "scheduler"
    stored = manager.alerts()
    assert len(stored) == 1 and stored[0]["status"] == "delivered"
    assert manager.deliveries()[0]["status"] == "delivered"
    status = manager.status(now=NOW + 2)
    assert status["external_alerting_deployed"] is False and status["secrets_included"] is False
    assert status["by_status"] == {"delivered": 1} and status["undelivered_alerts"] == 0


def test_failed_delivery_retry_and_local_incident_preservation(tmp_path):
    sleeps: list[float] = []
    provider = DeterministicFakeAlertProvider(fail_next=2)
    manager = AlertManager(
        tmp_path / "alerts.sqlite3", provider, config=AlertConfig(max_attempts=3, retry_base_seconds=1, retry_max_seconds=10),
        clock=lambda: NOW, sleep=lambda seconds: sleeps.append(seconds),
    )
    result = manager.emit("checkpoint_publication_failure", subject_id="provider", now=NOW + 1)
    assert result["delivery_status"] == "delivered" and result["delivery_attempts"] == 3
    assert len(provider.attempts) == 3 and len(provider.delivered) == 1
    assert sleeps == [1.0, 2.0]
    # Permanent failure: incident preserved locally, delivery failure separate.
    failing = AlertManager(tmp_path / "alerts-fail.sqlite3", DeterministicFakeAlertProvider(always_fail=True),
                           config=AlertConfig(max_attempts=2, retry_base_seconds=0, retry_max_seconds=0), clock=lambda: NOW)
    failed = failing.emit("scheduler_failure", subject_id="scheduler", now=NOW + 5)
    assert failed["delivery_status"] == "delivery_failed" and failed["delivery_attempts"] == 2
    assert failed["local_incident_preserved"] is True and failed["alert_delivery_failed"] is True
    status = failing.status(now=NOW + 6)
    assert status["total_alerts"] == 1 and status["by_status"].get("delivery_failed") == 1
    assert status["undelivered_alerts"] == 1
    assert failing.alerts()[0]["event_type"] == "scheduler_failure"
    assert len(failing.deliveries()) == 2
    # Later retry mechanism can deliver after provider recovers.
    failing.provider = DeterministicFakeAlertProvider()
    retried = failing.retry_pending(now=NOW + 7)
    assert len(retried) == 1 and retried[0]["delivery_status"] == "delivered"
    assert failing.status(now=NOW + 8)["undelivered_alerts"] == 0


def test_duplicate_suppression_and_notification_storm_prevention(tmp_path):
    provider = DeterministicFakeAlertProvider()
    manager = AlertManager(
        tmp_path / "alerts.sqlite3", provider,
        config=AlertConfig(dedup_window_seconds=100, storm_window_seconds=60, max_per_type_in_storm_window=2, max_attempts=1),
        clock=lambda: NOW,
    )
    first = manager.emit("stale_checkpoint", subject_id="scheduler", now=NOW + 1)
    duplicate = manager.emit("stale_checkpoint", subject_id="scheduler", now=NOW + 2)
    assert first["delivery_status"] == "delivered"
    assert duplicate["delivery_status"] == "suppressed_duplicate" and duplicate["occurrence_count"] == 2
    assert duplicate["event_id"] == first["event_id"]
    assert len(provider.attempts) == 1
    # Different subjects within the storm window: first two deliver, third is suppressed.
    d1 = manager.emit("checkpoint_conflict", subject_id="provider-a", now=NOW + 10)
    d2 = manager.emit("checkpoint_conflict", subject_id="provider-b", now=NOW + 11)
    storm = manager.emit("checkpoint_conflict", subject_id="provider-c", now=NOW + 12)
    assert d1["delivery_status"] == d2["delivery_status"] == "delivered"
    assert storm["delivery_status"] == "suppressed_storm" and storm["storm_prevented"] is True
    assert len(provider.delivered) == 3  # stale + 2 conflicts
    assert manager.status(now=NOW + 20)["by_status"].get("suppressed_storm") == 1
    # After dedup window a new incident can be created and delivered.
    later = manager.emit("stale_checkpoint", subject_id="scheduler", now=NOW + 200)
    assert later["delivery_status"] == "delivered" and later["event_id"] != first["event_id"]


def test_secret_redaction_in_alerts_and_details(tmp_path):
    provider = DeterministicFakeAlertProvider()
    manager = AlertManager(tmp_path / "alerts.sqlite3", provider, clock=lambda: NOW)
    details = {
        "password": "super-secret-password", "bearer_token": "tok-123456", "private_key": "seed-material",
        "wallet_seed": "mnemonic words", "viewing_key": "vk-secret", "reason": "token=abc123 password=hunter2",
        "note": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "sequence": 7,
        "nested": {"secret": "drop-me"}, "safe_list": ["ok", "password=zzz"],
    }
    result = manager.emit("remote_anchor_unavailable", subject_id="token=in-subject", details=details, now=NOW + 1)
    assert result["delivery_status"] == "delivered"
    serialized = json.dumps(provider.delivered[0]) + json.dumps(manager.alerts()) + json.dumps(manager.status(now=NOW + 2))
    for secret in ("super-secret-password", "tok-123456", "seed-material", "mnemonic words", "vk-secret", "abc123", "hunter2", "eyJhbGciOiJIUzI1NiJ9", "drop-me", "zzz", "in-subject"):
        assert secret not in serialized
    payload = provider.delivered[0]
    assert payload["details"]["sequence"] == 7
    assert "REDACTED" in payload["details"]["reason"]
    assert "password" not in payload["details"] and "private_key" not in payload["details"]
    cleaned = sanitize_alert_details({"token": "x", "normal": "Bearer abc", "empty": None})
    assert cleaned == {"normal": "Bearer [REDACTED]", "empty": None}


def test_webhook_provider_real_transport_loopback_with_retry_and_auth(tmp_path):
    received: list[dict] = []
    state = {"fail_first": True}
    token = "m010-webhook-loopback-token-not-real"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if state["fail_first"]:
                state["fail_first"] = False
                self.send_response(503)
                self.end_headers()
                return
            received.append({"auth": self.headers.get("Authorization"), "body": body})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Request-Id", "req-1")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/alerts"
        provider = WebhookAlertProvider(url, token=token, allow_loopback_http=True, timeout_seconds=2.0)
        assert token not in repr(provider)
        sleeps: list[float] = []
        manager = AlertManager(
            tmp_path / "alerts.sqlite3", provider,
            config=AlertConfig(max_attempts=2, retry_base_seconds=0.01, retry_max_seconds=0.1),
            clock=lambda: NOW, sleep=lambda s: sleeps.append(s),
        )
        result = manager.emit("checkpoint_verification_failure", subject_id="scheduler", now=NOW + 1, details={"sequence": 3})
        assert result["delivery_status"] == "delivered" and result["delivery_attempts"] == 2
        assert len(received) == 1 and received[0]["auth"] == f"Bearer {token}"
        assert received[0]["body"]["event_type"] == "checkpoint_verification_failure"
        assert token not in json.dumps(manager.status(now=NOW + 2))
        assert len(sleeps) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_alert_config_validation_fake_and_redaction_builder(tmp_path):
    with pytest.raises(Exception) as exc:
        build_alert_manager_from_spec({"provider": "none", "required": True}, store_path=str(tmp_path / "alerts.sqlite3"))
    assert getattr(exc.value, "code", None) == "alerting_required_unconfigured"
    with pytest.raises(Exception):
        build_alert_manager_from_spec({"provider": "webhook", "webhook_url": "http://example.com/hook"}, store_path=str(tmp_path / "alerts.sqlite3"))
    with pytest.raises(Exception):
        build_alert_manager_from_spec({"provider": "fake", "password": "inline-secret"}, store_path=str(tmp_path / "alerts.sqlite3"))
    manager = build_alert_manager_from_spec({"provider": "fake", "enabled": True}, store_path=str(tmp_path / "unused.sqlite3"))
    assert manager is not None
    assert build_alert_manager_from_spec({"enabled": False}, store_path=str(tmp_path / "unused.sqlite3")) is None


def test_scheduler_emits_operational_alerts_on_provider_outage_and_storm_suppression(tmp_path):
    env = StateEnvironment(tmp_path / "state")
    provider = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="alert-fake")
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    create_checkpoint_from_local_state(provider, state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    alert_provider = DeterministicFakeAlertProvider()
    alerts = AlertManager(
        tmp_path / "alerts.sqlite3", alert_provider,
        config=AlertConfig(dedup_window_seconds=100, storm_window_seconds=60, max_per_type_in_storm_window=5, max_attempts=1),
        clock=lambda: NOW,
    )
    scheduler = CheckpointScheduler(
        provider=provider,
        state_provider=lambda: collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths),
        state_db_path=tmp_path / "scheduler.sqlite3",
        config=SchedulerConfig(interval_seconds=60, retry_base_seconds=5, retry_max_seconds=30, lock_lease_seconds=30, max_checkpoint_age_seconds=3600, max_time_since_publication_seconds=3600, max_verification_age_seconds=900, max_consecutive_publication_failures=2),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, manager=env.manager, alert_manager=alerts, clock=lambda: NOW,
    )
    provider.set_available(False)
    result = scheduler.run_once(now=NOW + 100, force=True)
    assert result["ok"] is False and result["error"]["code"] == "provider_unavailable"
    stored = alerts.alerts()
    types = [item["event_type"] for item in stored]
    assert EVENT_REMOTE_ANCHOR_UNAVAILABLE in types and EVENT_SCHEDULER_FAILURE in types
    assert all(item["status"] == "delivered" for item in stored)
    # Repeated failure within dedup window suppresses duplicate provider/scheduler alerts, not the local incident.
    # The second failure crosses the configured repeated-failure threshold, which is emitted once.
    attempts_before = len(alert_provider.attempts)
    result2 = scheduler.run_once(now=NOW + 110, force=True)
    assert result2["ok"] is False
    assert len(alert_provider.attempts) == attempts_before + 1
    assert "repeated_failed_verification" in [item["event_type"] for item in alerts.alerts()]
    # A third failure inside the dedup window causes no new notification storm.
    attempts_before_third = len(alert_provider.attempts)
    result3 = scheduler.run_once(now=NOW + 120, force=True)
    assert result3["ok"] is False
    assert len(alert_provider.attempts) == attempts_before_third


def test_hardened_startup_failure_alert_and_runtime_quarantine_alert(tmp_path):
    # Invalid hardened config (fake provider) emits a visible startup failure incident via alerts config.
    config = {
        "provider": {"type": "fake", "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "fake"},
        "security_profile": {"profile": "security_hardened", "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "fake", "recovery_db": str(tmp_path / "state.sqlite3")},
        "alerts": {"provider": "fake", "store_path": str(tmp_path / "alerts-startup.sqlite3"), "max_attempts": 1},
    }
    with pytest.raises(Exception) as exc:
        build_runtime_from_config(config, now=NOW + 100, activate=False)
    assert getattr(exc.value, "code", None) in ("independent_anchor_required", "trust_checkpoint_required", "trust_anchor_provider_unavailable")
    from cipherus.alerts import AlertManager as AM

    manager = AM(tmp_path / "alerts-startup.sqlite3", None, clock=lambda: NOW)
    stored = manager.alerts()
    assert len(stored) == 1
    assert stored[0]["event_type"] == EVENT_HARDENED_STARTUP_FAILURE and stored[0]["severity"] == "critical"
    # Runtime verification failure -> quarantine alert.
    ctx = hardened_environment(tmp_path / "hardened")
    try:
        alert_manager = AlertManager(tmp_path / "alerts-runtime.sqlite3", DeterministicFakeAlertProvider(), clock=lambda: NOW + 100)
        ctx["runtime"].alert_manager = alert_manager
        ctx["provider"].set_available(False)
        evaluation = ctx["runtime"].verify_now(now=NOW + 110)
        assert evaluation.outcome == "ANCHOR_UNAVAILABLE"
        types = [item["event_type"] for item in alert_manager.alerts()]
        assert "remote_anchor_unavailable" in types
    finally:
        stop_runtime(ctx)
