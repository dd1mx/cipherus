"""Milestone 011: external alert delivery hardening tests (loopback fixture only, NOT external alerting)."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cipherus.alerts import (
    AlertConfig,
    AlertManager,
    WebhookAlertProvider,
    build_alert_manager_from_spec,
)
from infrastructure.helpers import NOW


class _Server:
    def __init__(self, state: dict, *, expected_token: str = "m011-loopback-token-not-real"):
        self.state = state
        self.expected_token = expected_token
        self.received: list[dict] = []
        self.failed_attempts = 0
        self.lock = threading.Lock()
        server_state = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except Exception:
                    body = None
                with server_state.lock:
                    mode = server_state.state.get("mode", "ok")
                    server_state.state["calls"] = server_state.state.get("calls", 0) + 1
                    call_no = server_state.state["calls"]
                    if mode == "auth" and self.headers.get("Authorization") != f"Bearer {server_state.expected_token}":
                        server_state.failed_attempts += 1
                        self.send_response(401)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if mode == "timeout":
                        server_state.failed_attempts += 1
                        delay = float(server_state.state.get("delay", 0.3))
                    else:
                        delay = 0.0
                if delay > 0:
                    time.sleep(delay)
                    try:
                        self.send_response(200)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    except OSError:
                        pass
                    return
                with server_state.lock:
                    if mode == "http_500_then_ok" and call_no == 1:
                        server_state.failed_attempts += 1
                        status, headers = 500, {}
                    elif mode == "rate_limit_then_ok" and call_no == 1:
                        server_state.failed_attempts += 1
                        status, headers = 429, {"Retry-After": "0.2"}
                    elif mode == "outage":
                        server_state.failed_attempts += 1
                        status, headers = 503, {}
                    else:
                        status, headers = 200, {"X-Request-Id": "loopback-request-1"}
                        server_state.received.append({"auth": self.headers.get("Authorization"), "body": body})
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                return

        self.server = Quiet(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/alerts"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class _FakeSession:
    def __init__(self):
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})

        class Response:
            status_code = 200
            headers = {"X-Request-Id": "fake-session-1"}

        return Response()


def test_webhook_uses_tls_verification_and_rejects_disabling_it():
    with pytest.raises(Exception) as exc:
        WebhookAlertProvider("https://alerts.example.invalid/hook", token="secret-token", verify=False)
    assert getattr(exc.value, "code", None) == "invalid_alert_config"
    session = _FakeSession()
    provider = WebhookAlertProvider("https://alerts.example.invalid/hook", token="secret-token", session=session)
    result = provider.send({"event_id": "al_1", "event_type": "stale_checkpoint"})
    assert result["delivered"] is True and result["http_status"] == 200
    assert session.calls[0]["verify"] is True
    assert session.calls[0]["headers"]["Authorization"] == "Bearer secret-token"
    assert "secret-token" not in repr(provider)
    # HTTP config builder requires HTTPS outside loopback and secrets only via env/file references.
    with pytest.raises(Exception):
        build_alert_manager_from_spec({"provider": "webhook", "webhook_url": "http://alerts.example.invalid/hook"}, store_path="x.sqlite3")


def test_invalid_credentials_is_non_retryable_and_preserves_local_incident(tmp_path):
    server = _Server({"mode": "auth"}, expected_token="correct-token")
    try:
        provider = WebhookAlertProvider(server.url, token="wrong-token", allow_loopback_http=True, timeout_seconds=1.0)
        sleeps: list[float] = []
        manager = AlertManager(
            tmp_path / "alerts.sqlite3", provider,
            config=AlertConfig(max_attempts=3, retry_base_seconds=0.1, retry_max_seconds=1.0),
            clock=lambda: NOW, sleep=lambda s: sleeps.append(s),
        )
        result = manager.emit("remote_anchor_unavailable", subject_id="provider", now=NOW + 1, details={"note": "token=wrong-token"})
        assert result["delivery_status"] == "delivery_failed" and result["delivery_attempts"] == 1
        assert result["delivery_error"] == "alert_auth_failed"
        assert result["local_incident_preserved"] is True and result["alert_delivery_failed"] is True
        assert sleeps == []  # non-retryable auth failure does not hammer the endpoint
        assert server.failed_attempts == 1 and len(server.received) == 0
        assert manager.status(now=NOW + 2)["undelivered_alerts"] == 1
        stored = json.dumps(manager.alerts()) + json.dumps(manager.status(now=NOW + 2))
        assert "wrong-token" not in stored and "correct-token" not in stored
    finally:
        server.close()


def test_alert_provider_timeout_retries_bounded_and_preserves_incident(tmp_path):
    server = _Server({"mode": "timeout", "delay": 0.35})
    try:
        provider = WebhookAlertProvider(server.url, token="t", allow_loopback_http=True, timeout_seconds=0.05)
        sleeps: list[float] = []
        manager = AlertManager(
            tmp_path / "alerts.sqlite3", provider,
            config=AlertConfig(max_attempts=2, retry_base_seconds=0.01, retry_max_seconds=0.1),
            clock=lambda: NOW, sleep=lambda s: sleeps.append(s),
        )
        result = manager.emit("checkpoint_publication_failure", subject_id="provider", now=NOW + 1)
        assert result["delivery_status"] == "delivery_failed" and result["delivery_attempts"] == 2
        assert result["delivery_error"] == "alert_delivery_timeout"
        assert result["local_incident_preserved"] is True
        assert len(sleeps) == 1
        assert manager.alerts()[0]["status"] == "delivery_failed"
        assert len(manager.deliveries()) == 2
    finally:
        server.close()


def test_http_error_500_then_success_and_rate_limit_retry_after(tmp_path):
    state = {"mode": "http_500_then_ok"}
    server = _Server(state)
    try:
        provider = WebhookAlertProvider(server.url, token="t", allow_loopback_http=True, timeout_seconds=1.0)
        manager = AlertManager(
            tmp_path / "alerts-500.sqlite3", provider,
            config=AlertConfig(max_attempts=2, retry_base_seconds=0.01, retry_max_seconds=0.1),
            clock=lambda: NOW, sleep=lambda _s: None,
        )
        result = manager.emit("scheduler_failure", subject_id="scheduler", now=NOW + 1)
        assert result["delivery_status"] == "delivered" and result["delivery_attempts"] == 2
        assert server.failed_attempts == 1 and len(server.received) == 1
        # Rate limiting: 429 with Retry-After is retried after max(exponential, Retry-After), bounded by retry_max.
        state2 = {"mode": "rate_limit_then_ok"}
        server2 = _Server(state2)
        try:
            provider2 = WebhookAlertProvider(server2.url, token="t", allow_loopback_http=True, timeout_seconds=1.0)
            sleeps: list[float] = []
            manager2 = AlertManager(
                tmp_path / "alerts-429.sqlite3", provider2,
                config=AlertConfig(max_attempts=2, retry_base_seconds=0.01, retry_max_seconds=1.0),
                clock=lambda: NOW, sleep=lambda s: sleeps.append(s),
            )
            result2 = manager2.emit("checkpoint_conflict", subject_id="provider", now=NOW + 2)
            assert result2["delivery_status"] == "delivered" and result2["delivery_attempts"] == 2
            assert sleeps == [0.2]
            assert server2.failed_attempts == 1 and len(server2.received) == 1
        finally:
            server2.close()
    finally:
        server.close()


def test_duplicate_incident_and_secret_redaction_with_loopback_webhook(tmp_path):
    server = _Server({"mode": "ok"})
    token = "m011-loopback-token-not-real"
    try:
        provider = WebhookAlertProvider(server.url, token=token, allow_loopback_http=True, timeout_seconds=1.0)
        manager = AlertManager(
            tmp_path / "alerts.sqlite3", provider,
            config=AlertConfig(dedup_window_seconds=60, storm_window_seconds=60, max_per_type_in_storm_window=10, max_attempts=1),
            clock=lambda: NOW,
        )
        details = {
            "password": "super-secret-password", "wallet_seed": "seed words", "private_key": "private-key-value",
            "reason": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig password=hunter2", "sequence": 9,
        }
        first = manager.emit("checkpoint_verification_failure", subject_id="scheduler", now=NOW + 1, details=details)
        duplicate = manager.emit("checkpoint_verification_failure", subject_id="scheduler", now=NOW + 2, details=details)
        assert first["delivery_status"] == "delivered"
        assert duplicate["delivery_status"] == "suppressed_duplicate" and duplicate["occurrence_count"] == 2
        assert len(server.received) == 1
        received = server.received[0]
        assert received["auth"] == f"Bearer {token}"
        body_text = json.dumps(received["body"])
        for secret in ("super-secret-password", "seed words", "private-key-value", "eyJhbGciOiJIUzI1NiJ9", "hunter2", token):
            assert secret not in body_text
        assert received["body"]["details"]["sequence"] == 9
        stored = json.dumps(manager.alerts()) + json.dumps(manager.status(now=NOW + 3))
        for secret in ("super-secret-password", "seed words", "private-key-value", "hunter2", token):
            assert secret not in stored
    finally:
        server.close()


def test_recovery_after_temporary_outage_via_retry_pending(tmp_path):
    state = {"mode": "outage"}
    server = _Server(state)
    try:
        provider = WebhookAlertProvider(server.url, token="t", allow_loopback_http=True, timeout_seconds=1.0)
        manager = AlertManager(
            tmp_path / "alerts.sqlite3", provider,
            config=AlertConfig(max_attempts=1, retry_base_seconds=0.01, retry_max_seconds=0.1),
            clock=lambda: NOW,
        )
        first = manager.emit("checkpoint_publication_failure", subject_id="provider", now=NOW + 1)
        assert first["delivery_status"] == "delivery_failed" and first["delivery_error"] == "alert_delivery_http_error"
        assert len(server.received) == 0
        state["mode"] = "ok"  # temporary outage recovered
        retried = manager.retry_pending(now=NOW + 10)
        assert len(retried) == 1 and retried[0]["delivery_status"] == "delivered"
        assert retried[0]["delivery_attempts"] == 2
        assert len(server.received) == 1
        status = manager.status(now=NOW + 11)
        assert status["undelivered_alerts"] == 0 and status["by_status"].get("delivered") == 1
        assert len(manager.alerts()) == 1  # local incident retained, no duplicate incident row
    finally:
        server.close()
