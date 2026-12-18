"""Operational alerting abstraction, delivery tracking and storm protection (Milestone 010).

Alert delivery is deliberately separated from security decisions: a delivery
failure never erases the local incident record, and delivery failure is
reported as its own status distinct from the original security incident.

No real external alerting provider is configured/deployed by default. The
webhook provider is a real configurable implementation but is only exercised
against a loopback receiver in tests; ``external_alerting_deployed`` therefore
remains false unless an operator configures and verifies an external channel.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

import requests

EVENT_REMOTE_ANCHOR_UNAVAILABLE = "remote_anchor_unavailable"
EVENT_CHECKPOINT_PUBLICATION_FAILURE = "checkpoint_publication_failure"
EVENT_CHECKPOINT_VERIFICATION_FAILURE = "checkpoint_verification_failure"
EVENT_STALE_CHECKPOINT = "stale_checkpoint"
EVENT_SEQUENCE_ROLLBACK = "sequence_rollback"
EVENT_CHECKPOINT_CONFLICT = "checkpoint_conflict"
EVENT_TRUSTGATE_QUARANTINE = "trustgate_quarantine"
EVENT_HARDENED_STARTUP_FAILURE = "hardened_startup_failure"
EVENT_RECOVERY_INITIATED = "recovery_initiated"
EVENT_RECOVERY_COMPLETED = "recovery_completed"
EVENT_SCHEDULER_FAILURE = "scheduler_failure"
EVENT_REPEATED_FAILED_VERIFICATION = "repeated_failed_verification"

ALERT_EVENT_TYPES: dict[str, str] = {
    EVENT_REMOTE_ANCHOR_UNAVAILABLE: "critical",
    EVENT_CHECKPOINT_PUBLICATION_FAILURE: "high",
    EVENT_CHECKPOINT_VERIFICATION_FAILURE: "critical",
    EVENT_STALE_CHECKPOINT: "high",
    EVENT_SEQUENCE_ROLLBACK: "critical",
    EVENT_CHECKPOINT_CONFLICT: "critical",
    EVENT_TRUSTGATE_QUARANTINE: "critical",
    EVENT_HARDENED_STARTUP_FAILURE: "critical",
    EVENT_RECOVERY_INITIATED: "high",
    EVENT_RECOVERY_COMPLETED: "high",
    EVENT_SCHEDULER_FAILURE: "high",
    EVENT_REPEATED_FAILED_VERIFICATION: "critical",
}

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passphrase|token|secret|seed|private|viewing|mnemonic|credential|authorization|api[_-]?key|wallet[_-]?key)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(?i)\b(password|passphrase|token|secret|seed|private[_ -]?key|viewing[_ -]?key|mnemonic|authorization)\b\s*[:=]\s*([^\s,;]+)"
)
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+")
MAX_DETAIL_STRING = 300
MAX_DETAIL_ITEMS = 20

_ALERT_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    delivery_attempts INTEGER NOT NULL DEFAULT 0,
    delivered_at INTEGER,
    last_delivery_error TEXT,
    provider_name TEXT,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    status TEXT NOT NULL,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_type_seen ON alerts(event_type, first_seen_at);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, first_seen_at);
CREATE TABLE IF NOT EXISTS alert_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class AlertError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class AlertDeliveryError(AlertError):
    def __init__(self, code: str, message: str, *, retryable: bool = True, retry_after_seconds: float | None = None, http_status: int | None = None):
        super().__init__(code, message)
        self.retryable = bool(retryable)
        self.retry_after_seconds = retry_after_seconds
        self.http_status = http_status


class AlertProvider:
    """Provider interface. Implementations must not log payloads or credentials."""

    name = "abstract"

    def send(self, alert: Mapping[str, Any]) -> dict[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError

    def health(self) -> dict[str, Any]:  # pragma: no cover - interface
        return {"provider": self.name, "available": True}


class DeterministicFakeAlertProvider(AlertProvider):
    """Test double with deterministic failure injection (NOT an external channel)."""

    name = "deterministic_fake_test_only"

    def __init__(self, *, fail_next: int = 0, always_fail: bool = False, fail_code: str = "simulated_delivery_failure"):
        self.delivered: list[dict[str, Any]] = []
        self.attempts: list[dict[str, Any]] = []
        self.fail_next = int(fail_next)
        self.always_fail = bool(always_fail)
        self.fail_code = fail_code

    def send(self, alert: Mapping[str, Any]) -> dict[str, Any]:
        self.attempts.append(dict(alert))
        if self.always_fail or self.fail_next > 0:
            if self.fail_next > 0:
                self.fail_next -= 1
            raise AlertDeliveryError(self.fail_code, "simulated alert delivery failure")
        self.delivered.append(dict(alert))
        return {"delivered": True, "provider_message_id": f"fake-{len(self.delivered)}"}

    def health(self) -> dict[str, Any]:
        return {
            "provider": self.name, "available": not self.always_fail, "external": False,
            "delivered_count": len(self.delivered), "attempt_count": len(self.attempts),
            "note": "Deterministic test provider; not an external alerting channel.",
        }


class WebhookAlertProvider(AlertProvider):
    """Generic HTTPS webhook alert provider (real transport; loopback-tested only here)."""

    name = "webhook"

    def __init__(
        self,
        url: str,
        *,
        token: str = "",
        token_env: str = "CIPHERUS_ALERT_WEBHOOK_TOKEN",
        token_file: str | None = None,
        timeout_seconds: float = 5.0,
        allow_loopback_http: bool = False,
        session: Any = None,
        verify: bool | str = True,
    ):
        from urllib.parse import urlparse

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise AlertError("invalid_alert_config", "webhook url must be http(s)")
        if parsed.scheme == "http" and not (allow_loopback_http and parsed.hostname in ("127.0.0.1", "localhost", "::1")):
            raise AlertError("invalid_alert_config", "alert webhook must use HTTPS outside loopback tests")
        if type(timeout_seconds) not in (int, float) or not (0 < float(timeout_seconds) <= 60):
            raise AlertError("invalid_alert_config", "alert webhook timeout must be in (0, 60]")
        if verify is False:
            raise AlertError("invalid_alert_config", "TLS certificate verification cannot be disabled")
        if not isinstance(verify, (bool, str)) or (isinstance(verify, str) and not verify):
            raise AlertError("invalid_alert_config", "verify must be True or a CA bundle path")
        self._verify = verify
        self._url = url
        self._token_env = token_env
        self._token_file = token_file
        self._token_inline = token
        self.timeout_seconds = float(timeout_seconds)
        self._session = session or requests.Session()

    def _resolve_token(self) -> str:
        if self._token_inline:
            return self._token_inline
        if self._token_file:
            try:
                return Path(self._token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise AlertDeliveryError("alert_auth_config", "cannot read alert webhook token file") from exc
        return os.environ.get(self._token_env, "").strip()

    def send(self, alert: Mapping[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        token = self._resolve_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = self._session.post(
                self._url, json=dict(alert), headers=headers, timeout=self.timeout_seconds, verify=self._verify,
            )
        except requests.Timeout as exc:
            raise AlertDeliveryError("alert_delivery_timeout", "alert webhook timed out", retryable=True) from exc
        except requests.RequestException as exc:
            raise AlertDeliveryError("alert_delivery_unavailable", f"alert webhook unreachable: {type(exc).__name__}", retryable=True) from exc
        status = int(response.status_code)
        if 200 <= status < 300:
            return {"delivered": True, "http_status": status, "provider_message_id": response.headers.get("X-Request-Id")}
        if status in (401, 403):
            raise AlertDeliveryError("alert_auth_failed", f"alert webhook rejected credentials (HTTP {status})", retryable=False, http_status=status)
        if status == 429:
            retry_after = _parse_retry_after(response.headers.get("Retry-After"))
            raise AlertDeliveryError("alert_rate_limited", "alert webhook rate limited delivery (HTTP 429)", retryable=True, retry_after_seconds=retry_after, http_status=status)
        if status == 408 or status >= 500:
            raise AlertDeliveryError("alert_delivery_http_error", f"alert webhook returned HTTP {status}", retryable=True, http_status=status)
        if 400 <= status < 500:
            raise AlertDeliveryError("alert_delivery_http_error", f"alert webhook returned HTTP {status}", retryable=False, http_status=status)
        raise AlertDeliveryError("alert_delivery_http_error", f"alert webhook returned unexpected HTTP {status}", retryable=False, http_status=status)

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "available": True, "external": True, "note": "Webhook transport configured; delivery is verified per event."}

    def __repr__(self) -> str:  # never expose URL/token
        return "WebhookAlertProvider(configured=True)"


def _parse_retry_after(value: Any) -> float | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        seconds = float(text)
        return max(0.0, min(seconds, 300.0))
    except ValueError:
        pass
    try:
        from datetime import datetime, timezone
        from email.utils import parsedate_to_datetime

        parsed = parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(0.0, min((parsed - datetime.now(timezone.utc)).total_seconds(), 300.0))
    except Exception:  # noqa: BLE001
        return None


def redact_text(value: str) -> str:
    text = _BEARER_RE.sub("Bearer [REDACTED]", str(value))
    text = _SENSITIVE_VALUE_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    return text[:MAX_DETAIL_STRING]


def sanitize_alert_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    """Drop/redact sensitive keys and values; bound size."""
    if not isinstance(details, Mapping):
        return {}
    clean: dict[str, Any] = {}
    for key, value in list(details.items())[:MAX_DETAIL_ITEMS]:
        if not isinstance(key, str) or _SENSITIVE_KEY_RE.search(key):
            continue
        if isinstance(value, bool) or value is None:
            clean[key] = value
        elif isinstance(value, int):
            clean[key] = value
        elif isinstance(value, float):
            clean[key] = round(value, 6)
        elif isinstance(value, str):
            clean[key] = redact_text(value)
        elif isinstance(value, (list, tuple)):
            clean[key] = [redact_text(item) if isinstance(item, str) else item for item in list(value)[:10] if isinstance(item, (str, int, bool))]
        # nested mappings/objects are intentionally dropped
    return clean


def _event_id(event_type: str, timestamp: int, dedup_key: str, occurrence: int) -> str:
    raw = f"{event_type}|{timestamp}|{dedup_key}|{occurrence}".encode("utf-8")
    return "al_" + hashlib.sha256(raw).hexdigest()[:24]


@dataclass(frozen=True)
class AlertConfig:
    dedup_window_seconds: int = 300
    storm_window_seconds: int = 60
    max_per_type_in_storm_window: int = 5
    max_attempts: int = 3
    retry_base_seconds: float = 1.0
    retry_max_seconds: float = 30.0

    def validate(self) -> None:
        for name in ("dedup_window_seconds", "storm_window_seconds", "max_per_type_in_storm_window"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise AlertError("invalid_alert_config", f"{name} must be a positive integer")
        if type(self.max_attempts) is not int or not (1 <= self.max_attempts <= 10):
            raise AlertError("invalid_alert_config", "max_attempts must be an integer in 1..10")
        if type(self.retry_base_seconds) not in (int, float) or self.retry_base_seconds < 0:
            raise AlertError("invalid_alert_config", "retry_base_seconds must be non-negative")
        if type(self.retry_max_seconds) not in (int, float) or self.retry_max_seconds < self.retry_base_seconds:
            raise AlertError("invalid_alert_config", "retry_max_seconds must be >= retry_base_seconds")


class AlertManager:
    """Persist incidents locally, suppress duplicates/storms, deliver with bounded retry."""

    def __init__(
        self,
        store_path: str | Path,
        provider: AlertProvider | None = None,
        *,
        config: AlertConfig | Mapping[str, Any] | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if isinstance(config, Mapping):
            allowed = set(AlertConfig.__dataclass_fields__)
            unknown = set(config) - allowed
            if unknown:
                raise AlertError("invalid_alert_config", f"unknown alert config field(s): {sorted(unknown)}")
            cfg = AlertConfig(**dict(config))
        elif config is None:
            cfg = AlertConfig()
        elif isinstance(config, AlertConfig):
            cfg = config
        else:
            raise TypeError("config must be AlertConfig, mapping or None")
        cfg.validate()
        self.config = cfg
        self.provider = provider
        self._clock = clock
        self._sleep = sleep
        self.store_path = Path(store_path)
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.store_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_ALERT_SCHEMA)
        finally:
            conn.close()

    def _now(self, now: int | None) -> int:
        if now is None:
            return int(self._clock())
        if type(now) is not int or now < 0:
            raise AlertError("invalid_timestamp", "now must be a non-negative integer")
        return now

    def emit(
        self, event_type: str, *, subject_id: str | None = None, details: Mapping[str, Any] | None = None,
        now: int | None = None, source: str = "cipherus",
    ) -> dict[str, Any]:
        if event_type not in ALERT_EVENT_TYPES:
            raise AlertError("invalid_alert_event", f"unsupported alert event type {event_type!r}")
        current = self._now(now)
        severity = ALERT_EVENT_TYPES[event_type]
        clean_details = sanitize_alert_details(details)
        subject = redact_text(subject_id)[:128] if subject_id else "global"
        dedup_key = f"{event_type}:{subject}"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT * FROM alerts WHERE dedup_key = ? AND last_seen_at >= ? ORDER BY last_seen_at DESC LIMIT 1",
                (dedup_key, current - self.config.dedup_window_seconds),
            ).fetchone()
            if existing is not None:
                occurrence = int(existing["occurrence_count"]) + 1
                conn.execute(
                    "UPDATE alerts SET last_seen_at = ?, occurrence_count = ?, payload_json = ? WHERE event_id = ?",
                    (current, occurrence, json.dumps({"event_type": event_type, "severity": severity, "subject_id": subject, "details": clean_details, "source": source, "occurrences": occurrence}, sort_keys=True), existing["event_id"]),
                )
                conn.execute("COMMIT")
                return {
                    "ok": True, "event_id": existing["event_id"], "event_type": event_type, "severity": severity,
                    "local_incident_preserved": True, "delivery_status": "suppressed_duplicate",
                    "delivery_attempts": int(existing["delivery_attempts"]), "occurrence_count": occurrence,
                    "original_status": existing["status"], "secrets_included": False,
                }
            recent_count = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE event_type = ? AND first_seen_at >= ?",
                (event_type, current - self.config.storm_window_seconds),
            ).fetchone()["c"]
            storm = int(recent_count) >= self.config.max_per_type_in_storm_window
            event_id = _event_id(event_type, current, dedup_key, int(recent_count) + 1)
            payload = {
                "event_id": event_id, "event_type": event_type, "severity": severity,
                "occurred_at": current, "source": source, "subject_id": subject,
                "details": clean_details, "occurrences": 1, "schema": "cipherus-alert-v1",
            }
            status = "suppressed_storm" if storm else "pending"
            conn.execute(
                "INSERT INTO alerts (event_id, event_type, severity, dedup_key, first_seen_at, last_seen_at, occurrence_count, status, delivery_attempts, provider_name, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, 1, ?, 0, ?, ?)",
                (event_id, event_type, severity, dedup_key, current, current, status, getattr(self.provider, "name", None), json.dumps(payload, sort_keys=True)),
            )
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        if storm:
            return {
                "ok": True, "event_id": event_id, "event_type": event_type, "severity": severity,
                "local_incident_preserved": True, "delivery_status": "suppressed_storm",
                "delivery_attempts": 0, "occurrence_count": 1, "storm_prevented": True, "secrets_included": False,
            }
        return self._deliver(event_id, current, payload)

    def _deliver(self, event_id: str, current: int, payload: Mapping[str, Any], *, prior_attempts: int = 0) -> dict[str, Any]:
        provider = self.provider
        attempts = 0
        delivered = False
        error_code: str | None = None
        if provider is None:
            error_code = "no_alert_provider_configured"
        else:
            for attempt in range(1, self.config.max_attempts + 1):
                attempts += 1
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    cursor = conn.execute(
                        "INSERT INTO alert_deliveries (event_id, timestamp, attempt, status, error) VALUES (?, ?, ?, 'attempting', NULL)",
                        (event_id, current, attempt),
                    )
                    delivery_row_id = int(cursor.lastrowid)
                    conn.execute("COMMIT")
                finally:
                    conn.close()
                retryable = True
                retry_after: float | None = None
                try:
                    provider.send(payload)
                    delivered = True
                    error_code = None
                    final_status = "delivered"
                    final_error = None
                except AlertError as exc:
                    error_code = exc.code
                    final_status = "failed"
                    final_error = redact_text(exc.code)
                    retryable = bool(getattr(exc, "retryable", True))
                    retry_after = getattr(exc, "retry_after_seconds", None)
                except Exception as exc:  # noqa: BLE001
                    error_code = f"alert_provider_error:{type(exc).__name__}"
                    final_status = "failed"
                    final_error = redact_text(error_code)
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        "UPDATE alert_deliveries SET status = ?, error = ? WHERE id = ?",
                        (final_status, final_error, delivery_row_id),
                    )
                    conn.execute("COMMIT")
                finally:
                    conn.close()
                if delivered or not retryable:
                    break
                if attempt < self.config.max_attempts:
                    delay = min(float(self.config.retry_base_seconds) * (2 ** (attempt - 1)), float(self.config.retry_max_seconds))
                    if retry_after is not None:
                        delay = min(max(delay, float(retry_after)), float(self.config.retry_max_seconds))
                    if delay > 0:
                        self._sleep(delay)
        total_attempts = int(prior_attempts) + attempts
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if delivered:
                status = "delivered"
                conn.execute(
                    "UPDATE alerts SET status = ?, delivery_attempts = ?, delivered_at = ?, last_delivery_error = NULL WHERE event_id = ?",
                    (status, total_attempts, current, event_id),
                )
            else:
                status = "delivery_failed"
                safe_error = redact_text(error_code or "delivery_failed")
                conn.execute(
                    "UPDATE alerts SET status = ?, delivery_attempts = ?, last_delivery_error = ? WHERE event_id = ?",
                    (status, total_attempts, safe_error, event_id),
                )
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        return {
            "ok": True, "event_id": event_id, "event_type": payload["event_type"], "severity": payload["severity"],
            "local_incident_preserved": True, "delivery_status": status,
            "alert_delivery_failed": not delivered, "delivery_attempts": total_attempts,
            "delivery_error": None if delivered else redact_text(error_code or "delivery_failed"),
            "occurrence_count": 1, "secrets_included": False,
        }

    def retry_pending(self, *, now: int | None = None) -> list[dict[str, Any]]:
        """Retry locally recorded non-delivered alerts (bounded attempts per call)."""
        current = self._now(now)
        conn = self._connect()
        try:
            rows = conn.execute("SELECT event_id, payload_json, delivery_attempts FROM alerts WHERE status IN ('pending', 'delivery_failed') ORDER BY first_seen_at").fetchall()
        finally:
            conn.close()
        results = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            results.append(self._deliver(row["event_id"], current, payload, prior_attempts=int(row["delivery_attempts"] or 0)))
        return results

    def alerts(self, *, limit: int = 100) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM alerts ORDER BY first_seen_at DESC LIMIT ?", (int(limit),)).fetchall()
        finally:
            conn.close()
        result = []
        for row in rows:
            item = dict(row)
            try:
                payload = json.loads(item.pop("payload_json"))
            except (json.JSONDecodeError, TypeError):
                payload = {}
            item["payload"] = payload
            result.append(item)
        return result

    def deliveries(self, event_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if event_id:
                rows = conn.execute("SELECT * FROM alert_deliveries WHERE event_id = ? ORDER BY id", (event_id,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM alert_deliveries ORDER BY id").fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def status(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        conn = self._connect()
        try:
            rows = conn.execute("SELECT status, COUNT(*) AS c FROM alerts GROUP BY status").fetchall()
            by_status = {row["status"]: int(row["c"]) for row in rows}
            total = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
        finally:
            conn.close()
        recent = self.alerts(limit=20)
        provider_health = self.provider.health() if self.provider is not None else {"provider": None, "available": False, "external": False}
        return {
            "ok": True, "checked_at": current, "provider": provider_health,
            "external_alerting_deployed": False,
            "external_alerting_note": "No externally administered alert channel is deployed/verified in this repository; webhook transport is configurable and loopback-tested only.",
            "total_alerts": int(total), "by_status": by_status,
            "undelivered_alerts": sum(count for status, count in by_status.items() if status in ("pending", "delivery_failed")),
            "recent_alerts": [
                {key: item[key] for key in ("event_id", "event_type", "severity", "status", "occurrence_count", "first_seen_at", "last_seen_at", "delivery_attempts", "last_delivery_error", "payload")}
                for item in recent
            ],
            "secrets_included": False,
        }


def build_alert_manager_from_spec(spec: Mapping[str, Any] | None, *, store_path: str | Path, clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep) -> AlertManager | None:
    """Build alert manager from non-secret config. Secrets are referenced by env/file only."""
    if spec is None:
        return None
    if not isinstance(spec, Mapping):
        raise AlertError("invalid_alert_config", "alerts config must be an object")
    allowed_top = {"enabled", "required", "provider", "store_path", "dedup_window_seconds", "storm_window_seconds", "max_per_type_in_storm_window", "max_attempts", "retry_base_seconds", "retry_max_seconds", "webhook_url", "webhook_url_env", "webhook_token_env", "webhook_token_file", "webhook_timeout_seconds", "allow_loopback_http", "fake_fail_next", "fake_always_fail"}
    unknown = set(spec) - allowed_top
    if unknown:
        raise AlertError("invalid_alert_config", f"unknown alert config field(s): {sorted(unknown)}")
    if spec.get("enabled", True) is False:
        return None
    provider_type = spec.get("provider", "none")
    provider: AlertProvider | None
    if provider_type == "none":
        provider = None
    elif provider_type == "fake":
        provider = DeterministicFakeAlertProvider(fail_next=int(spec.get("fake_fail_next", 0)), always_fail=bool(spec.get("fake_always_fail", False)))
    elif provider_type == "webhook":
        url = spec.get("webhook_url")
        if not url and spec.get("webhook_url_env"):
            url = os.environ.get(str(spec["webhook_url_env"]), "")
        if not isinstance(url, str) or not url:
            raise AlertError("invalid_alert_config", "webhook provider requires webhook_url or webhook_url_env")
        provider = WebhookAlertProvider(
            url,
            token_env=str(spec.get("webhook_token_env", "CIPHERUS_ALERT_WEBHOOK_TOKEN")),
            token_file=spec.get("webhook_token_file") if isinstance(spec.get("webhook_token_file"), str) else None,
            timeout_seconds=float(spec.get("webhook_timeout_seconds", 5.0)),
            allow_loopback_http=bool(spec.get("allow_loopback_http", False)),
        )
    else:
        raise AlertError("invalid_alert_config", f"unsupported alert provider type {provider_type!r}")
    config = AlertConfig(
        dedup_window_seconds=int(spec.get("dedup_window_seconds", 300)),
        storm_window_seconds=int(spec.get("storm_window_seconds", 60)),
        max_per_type_in_storm_window=int(spec.get("max_per_type_in_storm_window", 5)),
        max_attempts=int(spec.get("max_attempts", 3)),
        retry_base_seconds=float(spec.get("retry_base_seconds", 1.0)),
        retry_max_seconds=float(spec.get("retry_max_seconds", 30.0)),
    )
    path = spec.get("store_path") or store_path
    manager = AlertManager(path, provider, config=config, clock=clock, sleep=sleep)
    if bool(spec.get("required", False)) and provider is None:
        raise AlertError("alerting_required_unconfigured", "alerts.required is true but no alert provider is configured")
    return manager
