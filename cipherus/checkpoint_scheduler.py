"""Operational trust-checkpoint scheduler, freshness policy and monitoring (Milestone 009).

* Publishes signed monotonic checkpoints periodically or explicitly.
* Verifies local record integrity and local-vs-trusted state before publication.
* Never publishes while trust state is quarantined / recovery-pending / verification-required.
* Persists last successful publication/verification, provider availability, retry backoff,
  consecutive failures and structured errors in a SQLite state DB.
* Serializes executions across threads/processes using a SQLite lease lock so concurrent
  scheduler instances do not create conflicting checkpoints.
* Bounded exponential retry backoff; graceful shutdown; no secrets in state/status output.
* Freshness policy: maximum checkpoint age, time since successful publication, verification
  age and maximum consecutive publication failures. Stale state is reported as degraded and
  blocks critical operations through TrustGate/security runtime when configured.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .record_integrity import ZERO_HASH
from .trust_anchor import (
    OUTCOME_ANCHOR_UNAVAILABLE,
    OUTCOME_CHECKPOINT_MISMATCH,
    OUTCOME_ROLLBACK_DETECTED,
    OUTCOME_STALE_LOCAL_STATE,
    OUTCOME_TRUSTED,
    OUTCOME_VERIFICATION_FAILED,
    LocalStateSnapshot,
    checkpoint_fields_from_state,
    collect_local_state,
    evaluate_trust,
    verify_local_records,
)
from .trust_anchor_provider import TrustAnchorProvider
from .trust_checkpoint import checkpoint_summary, verify_checkpoint_chain
from .trust_recovery import STATE_NORMAL, STATE_QUARANTINED, STATE_RECOVERY_PENDING, STATE_TRUST_VERIFICATION_REQUIRED, TrustGate, TrustStateManager

_SCHEDULER_SCHEMA = """
CREATE TABLE IF NOT EXISTS scheduler_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    lock_owner TEXT,
    lock_expires_at INTEGER,
    last_run_at INTEGER,
    last_success_at INTEGER,
    last_publication_at INTEGER,
    last_checkpoint_id TEXT,
    last_checkpoint_sequence INTEGER,
    last_checkpoint_created_at INTEGER,
    last_verification_at INTEGER,
    last_verified_checkpoint_id TEXT,
    last_verified_sequence INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER,
    last_error TEXT,
    last_error_code TEXT,
    provider_available INTEGER,
    last_skipped_reason TEXT
);
CREATE TABLE IF NOT EXISTS scheduler_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS scheduler_events_no_update
BEFORE UPDATE ON scheduler_events
BEGIN
    SELECT RAISE(ABORT, 'scheduler events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS scheduler_events_no_delete
BEFORE DELETE ON scheduler_events
BEGIN
    SELECT RAISE(ABORT, 'scheduler events are append-only');
END;
"""


class SchedulerError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SchedulerConfig:
    interval_seconds: int = 300
    retry_base_seconds: int = 5
    retry_max_seconds: int = 300
    lock_lease_seconds: int = 120
    max_checkpoint_age_seconds: int = 3600
    max_time_since_publication_seconds: int = 3600
    max_verification_age_seconds: int = 900
    max_consecutive_publication_failures: int = 3
    publish_enabled: bool = True
    status_file: str | None = None

    def validate(self) -> None:
        for name in (
            "interval_seconds", "retry_base_seconds", "retry_max_seconds", "lock_lease_seconds",
            "max_checkpoint_age_seconds", "max_time_since_publication_seconds",
            "max_verification_age_seconds", "max_consecutive_publication_failures",
        ):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise SchedulerError("invalid_config", f"{name} must be a positive integer")
        if self.retry_max_seconds < self.retry_base_seconds:
            raise SchedulerError("invalid_config", "retry_max_seconds must be >= retry_base_seconds")
        if self.status_file is not None and (not isinstance(self.status_file, str) or not self.status_file):
            raise SchedulerError("invalid_config", "status_file must be None or a non-empty path string")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "SchedulerConfig":
        allowed = {field for field in cls.__dataclass_fields__}
        unknown = set(data) - allowed
        if unknown:
            raise SchedulerError("invalid_config", f"unknown scheduler config field(s): {sorted(unknown)}")
        config = cls(**dict(data))
        config.validate()
        return config


class CheckpointScheduler:
    """Single-active periodic/explicit checkpoint publisher + verifier + health monitor."""

    def __init__(
        self,
        *,
        provider: TrustAnchorProvider,
        state_provider: Callable[[], LocalStateSnapshot],
        state_db_path: str | Path,
        config: SchedulerConfig | Mapping[str, Any] | None = None,
        application_id: str = "cipherus",
        network: str = "zcash-testnet",
        manager: TrustStateManager | None = None,
        gate: TrustGate | None = None,
        record_verifier: Callable[[], Mapping[str, Any]] | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        owner_id: str | None = None,
        alert_manager: Any = None,
    ):
        if provider is None:
            raise SchedulerError("provider_required", "a trust anchor provider is required")
        if not callable(state_provider):
            raise SchedulerError("invalid_config", "state_provider must be callable")
        if isinstance(config, Mapping):
            config_obj = SchedulerConfig.from_mapping(config)
        elif config is None:
            config_obj = SchedulerConfig()
        elif isinstance(config, SchedulerConfig):
            config_obj = config
        else:
            raise TypeError("config must be SchedulerConfig, mapping or None")
        config_obj.validate()
        self.provider = provider
        self._state_provider = state_provider
        self._record_verifier = record_verifier
        self.application_id = application_id
        self.network = network
        self.manager = manager
        self.gate = gate
        self.config = config_obj
        self._clock = clock
        self._sleep = sleep
        self.alert_manager = alert_manager
        self.owner_id = owner_id or f"scheduler-{os.getpid()}-{secrets.token_hex(8)}"
        self.state_db_path = Path(state_db_path)
        self.state_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._local_lock = threading.Lock()
        self._init_db()
        if gate is not None:
            gate.set_freshness_check(self.freshness)

    # -- storage ----------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.state_db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_SCHEDULER_SCHEMA)
            if conn.execute("SELECT 1 FROM scheduler_state WHERE id = 1").fetchone() is None:
                conn.execute(
                    "INSERT INTO scheduler_state (id, consecutive_failures) VALUES (1, 0)"
                )
        finally:
            conn.close()

    def _now(self, now: int | None) -> int:
        if now is None:
            return int(self._clock())
        if type(now) is not int or now < 0:
            raise SchedulerError("invalid_timestamp", "now must be a non-negative integer")
        return now

    def _row(self, conn: sqlite3.Connection) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM scheduler_state WHERE id = 1").fetchone()
        if row is None:
            raise SchedulerError("scheduler_state_corrupt", "scheduler state row is missing")
        return dict(row)

    def _append_event(self, conn: sqlite3.Connection, *, now: int, event_type: str, outcome: str, detail: Mapping[str, Any]) -> None:
        try:
            encoded = json.dumps(dict(detail), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        except (TypeError, ValueError):
            encoded = json.dumps({"detail": "unserializable"})
        conn.execute(
            "INSERT INTO scheduler_events (timestamp, event_type, outcome, detail_json) VALUES (?, ?, ?, ?)",
            (now, event_type, outcome, encoded),
        )

    def events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM scheduler_events ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
            result = []
            for row in reversed(rows):
                item = dict(row)
                try:
                    item["detail"] = json.loads(item.pop("detail_json"))
                except (json.JSONDecodeError, TypeError):
                    item["detail"] = {}
                result.append(item)
            return result
        finally:
            conn.close()

    def _acquire_lock(self, now: int) -> bool:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._row(conn)
            owner = row.get("lock_owner")
            expires = row.get("lock_expires_at")
            if owner and type(expires) is int and expires > now:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                "UPDATE scheduler_state SET lock_owner = ?, lock_expires_at = ? WHERE id = 1",
                (self.owner_id, now + self.config.lock_lease_seconds),
            )
            conn.execute("COMMIT")
            return True
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _release_lock(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE scheduler_state SET lock_owner = NULL, lock_expires_at = NULL WHERE id = 1 AND lock_owner = ?",
                (self.owner_id,),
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

    # -- freshness / health ----------------------------------------------

    def freshness(self, now: int | None = None) -> dict[str, Any]:
        """Return freshness/degraded status without performing network calls."""
        current = self._now(now)
        conn = self._connect()
        try:
            state = self._row(conn)
        finally:
            conn.close()
        reasons: list[str] = []
        if not state.get("last_success_at") or not state.get("last_checkpoint_id"):
            reasons.append("no successful checkpoint publication recorded")
        if state.get("provider_available") in (0, None):
            reasons.append("trust anchor provider unavailable or not yet verified")
        checkpoint_age = None
        if state.get("last_checkpoint_created_at") is not None:
            checkpoint_age = max(0, current - int(state["last_checkpoint_created_at"]))
            if checkpoint_age > self.config.max_checkpoint_age_seconds:
                reasons.append(f"checkpoint age {checkpoint_age}s exceeds maximum {self.config.max_checkpoint_age_seconds}s")
        since_publication = None
        if state.get("last_publication_at") is not None:
            since_publication = max(0, current - int(state["last_publication_at"]))
            if since_publication > self.config.max_time_since_publication_seconds:
                reasons.append(f"time since last successful publication {since_publication}s exceeds maximum {self.config.max_time_since_publication_seconds}s")
        verification_age = None
        if state.get("last_verification_at") is not None:
            verification_age = max(0, current - int(state["last_verification_at"]))
            if verification_age > self.config.max_verification_age_seconds:
                reasons.append(f"verification age {verification_age}s exceeds maximum {self.config.max_verification_age_seconds}s")
        else:
            reasons.append("no successful trust verification recorded")
        failures = int(state.get("consecutive_failures") or 0)
        if failures >= self.config.max_consecutive_publication_failures:
            reasons.append(f"consecutive publication failures {failures} reached maximum {self.config.max_consecutive_publication_failures}")
        if self.manager is not None and self.manager.state() != STATE_NORMAL:
            reasons.append(f"trust state is {self.manager.state()}")
        fresh = not reasons
        return {
            "fresh": fresh,
            "degraded": not fresh,
            "reasons": reasons,
            "now": current,
            "checkpoint_age_seconds": checkpoint_age,
            "time_since_publication_seconds": since_publication,
            "verification_age_seconds": verification_age,
            "consecutive_failures": failures,
            "max_checkpoint_age_seconds": self.config.max_checkpoint_age_seconds,
            "max_time_since_publication_seconds": self.config.max_time_since_publication_seconds,
            "max_verification_age_seconds": self.config.max_verification_age_seconds,
            "max_consecutive_publication_failures": self.config.max_consecutive_publication_failures,
            "provider_available": bool(state.get("provider_available")),
            "last_checkpoint_id": state.get("last_checkpoint_id"),
            "last_checkpoint_sequence": state.get("last_checkpoint_sequence"),
            "next_retry_at": state.get("next_retry_at"),
            "last_error_code": state.get("last_error_code"),
        }

    def monitor_health(self, now: int | None = None) -> dict[str, Any]:
        """Structured monitoring report without secrets/sensitive wallet metadata."""
        current = self._now(now)
        provider_health = self.provider.health()
        conn = self._connect()
        try:
            state = self._row(conn)
        finally:
            conn.close()
        freshness = self.freshness(current)
        latest_local = None
        if state.get("last_checkpoint_id"):
            latest_local = {
                "checkpoint_id": state.get("last_checkpoint_id"),
                "sequence": state.get("last_checkpoint_sequence"),
                "created_at": state.get("last_checkpoint_created_at"),
            }
        latest_remote = None
        if provider_health.available and provider_health.latest_checkpoint_id:
            latest_remote = {
                "checkpoint_id": provider_health.latest_checkpoint_id,
                "sequence": provider_health.latest_sequence,
            }
        sequence_consistent = (
            provider_health.available
            and (state.get("last_checkpoint_sequence") == provider_health.latest_sequence)
        )
        capabilities = self.provider.get_capabilities().to_dict() if provider_health.available else None
        return {
            "ok": freshness["fresh"] and provider_health.available,
            "checked_at": current,
            "active_trust_provider": {
                "provider_type": provider_health.provider_type,
                "provider_identity": provider_health.provider_identity,
                "independent_trust_anchor": provider_health.independent_trust_anchor,
                "immutable_storage": provider_health.immutable_storage,
                "rollback_protected": provider_health.rollback_protected,
                "available": provider_health.available,
                "detail": provider_health.detail,
                "anchor_public_key": self.provider.anchor_public_key_b64 if provider_health.available else None,
                "capabilities": capabilities,
            },
            "latest_local_checkpoint": latest_local,
            "latest_remotely_confirmed_checkpoint": latest_remote,
            "sequence_consistent": bool(sequence_consistent),
            "last_successful_publication_at": state.get("last_publication_at"),
            "last_successful_verification_at": state.get("last_verification_at"),
            "last_run_at": state.get("last_run_at"),
            "consecutive_failures": int(state.get("consecutive_failures") or 0),
            "last_error": {"code": state.get("last_error_code"), "message": state.get("last_error")} if state.get("last_error_code") else None,
            "next_retry_at": state.get("next_retry_at"),
            "freshness": freshness,
            "trust_gate": {
                "configured": self.gate is not None,
                "trust_state": self.manager.state() if self.manager is not None else (self.gate.state if self.gate is not None else None),
            },
            "recovery_state": self.manager.current() if self.manager is not None else None,
            "unresolved_trust_incidents": self._unresolved_incidents(freshness, provider_health.available),
            "secrets_included": False,
        }

    def _unresolved_incidents(self, freshness: Mapping[str, Any], provider_available: bool) -> list[dict[str, Any]]:
        incidents: list[dict[str, Any]] = []
        if self.manager is not None and self.manager.state() != STATE_NORMAL:
            incidents.append({"code": "trust_state_not_normal", "state": self.manager.state()})
        if not provider_available:
            incidents.append({"code": "provider_unavailable"})
        if not freshness.get("fresh"):
            for reason in freshness.get("reasons", []):
                if "trust state" in str(reason):
                    continue
                incidents.append({"code": "freshness_policy", "reason": reason})
        return incidents

    def _write_status_file(self, payload: Mapping[str, Any]) -> None:
        if not self.config.status_file:
            return
        path = Path(self.config.status_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + f".tmp-{os.getpid()}-{threading.get_ident()}")
        temp.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        deadline = time.monotonic() + 2.0
        while True:
            try:
                os.replace(temp, path)
                return
            except PermissionError:
                if time.monotonic() >= deadline:
                    try:
                        temp.unlink()
                    except OSError:
                        pass
                    return
                time.sleep(0.01)

    # -- verification/publication ----------------------------------------

    def _verify_provider_chain(self) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        latest = self.provider.get_latest_checkpoint()
        checkpoints = self.provider.list_checkpoints()
        if latest is None and not checkpoints:
            return None, {"valid": True, "code": "ok", "count": 0, "message": "no checkpoint published yet"}
        chain = verify_checkpoint_chain(
            checkpoints, public_key_b64=self.provider.anchor_public_key_b64,
            expected_application_id=self.application_id, expected_network=self.network,
        )
        if not chain.valid:
            raise SchedulerError("provider_chain_invalid", f"checkpoint chain verification failed: {chain.code}: {chain.message}")
        conflicts = self.provider.detect_conflicts(checkpoints)
        if conflicts:
            raise SchedulerError("provider_conflicting_checkpoints", f"provider reported conflicting checkpoints: {conflicts[0]['code']}")
        if latest is not None:
            verification = self.provider.verify_checkpoint(
                latest, expected_application_id=self.application_id, expected_network=self.network
            )
            if not verification.valid:
                raise SchedulerError("provider_checkpoint_invalid", f"latest checkpoint failed verification: {verification.code}")
        return latest, chain.to_dict()

    def run_once(self, *, now: int | None = None, force: bool = False, publish: bool | None = None) -> dict[str, Any]:
        """Perform one serialized verification/publication cycle (safe to call repeatedly)."""
        current = self._now(now)
        from .security_runtime import active_runtime
        runtime = active_runtime()
        if runtime is not None and runtime.hardened and getattr(self, "_runtime_owner", None) is not runtime:
            return self._record_failure(current, SchedulerError("hardened_scheduler_untrusted", "scheduler is not owned by the active hardened security runtime"))
        publish_enabled = self.config.publish_enabled if publish is None else bool(publish)
        with self._local_lock:
            if not self._acquire_lock(current):
                return {"ok": False, "skipped": "overlapping_execution_locked", "lock_owner": self.owner_id, "now": current}
            try:
                conn = self._connect()
                try:
                    state = self._row(conn)
                    if not force and state.get("next_retry_at") is not None and current < int(state["next_retry_at"]):
                        reason = "backoff_active"
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute("UPDATE scheduler_state SET last_run_at = ?, last_skipped_reason = ? WHERE id = 1", (current, reason))
                        conn.execute("COMMIT")
                        return {"ok": False, "skipped": reason, "next_retry_at": state.get("next_retry_at"), "now": current}
                finally:
                    conn.close()
                current_freshness = self.freshness(current)
                if not current_freshness.get("fresh") and any(
                    "exceeds maximum" in str(reason) or "time since last successful publication" in str(reason)
                    for reason in current_freshness.get("reasons", [])
                ):
                    self._emit_alert("stale_checkpoint", subject_id="scheduler", details={"reasons": current_freshness.get("reasons", [])[:5]}, now=current)
                if self.manager is not None and self.manager.state() in (
                    STATE_QUARANTINED, STATE_RECOVERY_PENDING, STATE_TRUST_VERIFICATION_REQUIRED,
                ):
                    reason = f"trust_state_{self.manager.state().lower()}"
                    self._record_skip(current, reason)
                    return {"ok": False, "skipped": reason, "now": current}
                return self._run_cycle(current, publish_enabled=publish_enabled)
            except Exception as exc:  # noqa: BLE001 - failures are persisted and retried with backoff
                return self._record_failure(current, exc)
            finally:
                self._release_lock()

    def _emit_alert(self, event_type: str, *, subject_id: str | None = None, details: Mapping[str, Any] | None = None, now: int | None = None) -> dict[str, Any] | None:
        manager = getattr(self, "alert_manager", None)
        if manager is None:
            return None
        try:
            return manager.emit(event_type, subject_id=subject_id or self.owner_id, details=details, now=now)
        except Exception:  # noqa: BLE001 - alert delivery/recording must never break scheduler safety logic
            return None

    def _record_skip(self, current: int, reason: str) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE scheduler_state SET last_run_at = ?, last_skipped_reason = ? WHERE id = 1", (current, reason))
            self._append_event(conn, now=current, event_type="scheduler_skipped", outcome="skipped", detail={"reason": reason})
            conn.execute("COMMIT")
            if "quarantined" in reason or "recovery_pending" in reason or "verification_required" in reason:
                self._emit_alert("trustgate_quarantine", subject_id="scheduler", details={"reason": reason}, now=current)
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _run_cycle(self, current: int, *, publish_enabled: bool) -> dict[str, Any]:
        provider_health = self.provider.health()
        if not provider_health.available:
            raise SchedulerError("provider_unavailable", provider_health.detail or "trust anchor provider is unavailable")
        latest, chain_info = self._verify_provider_chain()
        # Detect provider rollback/replacement relative to the last verified high-water mark.
        state_conn = self._connect()
        try:
            prior = self._row(state_conn)
        finally:
            state_conn.close()
        if latest is not None and prior.get("last_verified_sequence") is not None:
            prior_seq = int(prior["last_verified_sequence"])
            if int(latest["sequence"]) < prior_seq:
                if self.manager is not None:
                    try:
                        self.manager.record_trust_failure(OUTCOME_ROLLBACK_DETECTED, "provider returned an older checkpoint than previously verified", now=current)
                    except Exception:  # noqa: BLE001
                        pass
                raise SchedulerError("provider_checkpoint_regression", f"provider latest sequence {latest['sequence']} is older than previously verified sequence {prior_seq}")
            if int(latest["sequence"]) == prior_seq and prior.get("last_verified_checkpoint_id") and latest["checkpoint_id"] != prior["last_verified_checkpoint_id"]:
                if self.manager is not None:
                    try:
                        self.manager.record_trust_failure(OUTCOME_CHECKPOINT_MISMATCH, "provider replaced checkpoint at a previously verified sequence", now=current)
                    except Exception:  # noqa: BLE001
                        pass
                raise SchedulerError("provider_checkpoint_replaced", "provider returned a different checkpoint at a previously verified sequence")
        snapshot = self._state_provider()
        if snapshot is None or not isinstance(snapshot, LocalStateSnapshot):
            raise SchedulerError("invalid_local_state", "state provider did not return a LocalStateSnapshot")
        if self._record_verifier is not None:
            report = dict(self._record_verifier())
            if not report.get("valid", False):
                raise SchedulerError("local_record_integrity_failed", "local financial record integrity verification failed")
        # Compare current local state with the latest trusted checkpoint before publishing.
        if latest is not None:
            evaluation = evaluate_trust(
                snapshot, self.provider, expected_application_id=self.application_id, expected_network=self.network
            )
            if evaluation.outcome in (OUTCOME_ROLLBACK_DETECTED, OUTCOME_CHECKPOINT_MISMATCH, OUTCOME_VERIFICATION_FAILED, OUTCOME_STALE_LOCAL_STATE):
                if self.manager is not None:
                    try:
                        self.manager.record_trust_failure(evaluation.outcome, evaluation.message, now=current)
                    except Exception:  # noqa: BLE001
                        pass
                raise SchedulerError(
                    "trust_verification_failed",
                    f"local state check returned {evaluation.outcome}; publication refused",
                )
        published = None
        if publish_enabled:
            fields = checkpoint_fields_from_state(
                snapshot, created_at=current, application_id=self.application_id, network=self.network
            )
            try:
                published = self.provider.publish_checkpoint(fields)
            except Exception as exc:  # noqa: BLE001
                code = getattr(exc, "code", type(exc).__name__)
                if code == "conflicting_checkpoint":
                    # Another publisher won the race: re-read provider state and verify chain; do not fork.
                    latest_after, _ = self._verify_provider_chain()
                    evaluation = evaluate_trust(
                        snapshot, self.provider, expected_application_id=self.application_id, expected_network=self.network,
                        last_seen_checkpoint_id=latest_after.get("checkpoint_id") if latest_after else None,
                        last_seen_checkpoint_sequence=latest_after.get("sequence") if latest_after else None,
                    )
                    if evaluation.outcome != OUTCOME_TRUSTED:
                        raise SchedulerError("publication_conflict", "conflicting checkpoint detected and local state diverges from provider") from exc
                    published = latest_after
                else:
                    raise
            assert published is not None
            verification = self.provider.verify_checkpoint(
                published, expected_application_id=self.application_id, expected_network=self.network
            )
            if not verification.valid:
                raise SchedulerError("published_checkpoint_invalid", f"published checkpoint failed verification: {verification.code}")
            if latest is not None:
                monotonic = self.provider.verify_monotonic_progression(published, reference=latest)
                if not monotonic.valid:
                    raise SchedulerError("published_checkpoint_not_monotonic", f"published checkpoint is not monotonic: {monotonic.code}")
            elif published.get("sequence") != 1 or published.get("previous_checkpoint_hash") != ZERO_HASH:
                raise SchedulerError("published_checkpoint_not_monotonic", "initial checkpoint must have sequence 1 and zero previous hash")
        latest_after = self.provider.get_latest_checkpoint()
        evaluation_after = evaluate_trust(
            snapshot, self.provider, expected_application_id=self.application_id, expected_network=self.network,
            last_seen_checkpoint_id=latest_after["checkpoint_id"] if latest_after else None,
            last_seen_checkpoint_sequence=latest_after["sequence"] if latest_after else None,
        )
        if evaluation_after.outcome != OUTCOME_TRUSTED:
            raise SchedulerError("post_verification_failed", f"post-publication verification returned {evaluation_after.outcome}")
        checkpoint = latest_after
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE scheduler_state SET last_run_at = ?, last_success_at = ?, last_publication_at = ?, "
                "last_checkpoint_id = ?, last_checkpoint_sequence = ?, last_checkpoint_created_at = ?, "
                "last_verification_at = ?, last_verified_checkpoint_id = ?, last_verified_sequence = ?, "
                "consecutive_failures = 0, next_retry_at = NULL, last_error = NULL, last_error_code = NULL, "
                "provider_available = 1, last_skipped_reason = NULL WHERE id = 1",
                (
                    current, current, current if published is not None else state_value(conn, "last_publication_at"),
                    checkpoint["checkpoint_id"] if checkpoint else state_value(conn, "last_checkpoint_id"),
                    checkpoint["sequence"] if checkpoint else state_value(conn, "last_checkpoint_sequence"),
                    checkpoint["created_at"] if checkpoint else state_value(conn, "last_checkpoint_created_at"),
                    current, checkpoint["checkpoint_id"] if checkpoint else None,
                    checkpoint["sequence"] if checkpoint else None,
                ),
            )
            self._append_event(
                conn, now=current, event_type="cycle_verified" if published is None else "checkpoint_published",
                outcome="ok",
                detail={
                    "checkpoint_id": checkpoint["checkpoint_id"] if checkpoint else None,
                    "sequence": checkpoint["sequence"] if checkpoint else None,
                    "published": published is not None,
                    "trust_outcome": evaluation_after.outcome,
                    "chain_count": chain_info.get("count"),
                },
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
        result = {
            "ok": True,
            "now": current,
            "published": published is not None,
            "checkpoint": checkpoint_summary(checkpoint) if checkpoint else None,
            "evaluation": evaluation_after.to_dict(),
            "freshness": self.freshness(current),
            "provider_available": True,
        }
        if self.config.status_file:
            try:
                self._write_status_file(self.monitor_health(current))
            except Exception:  # noqa: BLE001 - status file write must not corrupt scheduler result
                pass
        return result

    def _record_failure(self, current: int, exc: Exception) -> dict[str, Any]:
        code = getattr(exc, "code", type(exc).__name__)
        message = str(getattr(exc, "message", str(exc)))[:500]
        if self.manager is not None:
            outcome = None
            if code == "provider_checkpoint_regression":
                outcome = OUTCOME_ROLLBACK_DETECTED
            elif code in ("provider_checkpoint_replaced", "provider_chain_invalid", "provider_conflicting_checkpoints", "provider_checkpoint_invalid", "trust_verification_failed", "published_checkpoint_invalid", "published_checkpoint_not_monotonic", "post_verification_failed", "publication_conflict"):
                outcome = OUTCOME_CHECKPOINT_MISMATCH if code != "published_checkpoint_invalid" else OUTCOME_VERIFICATION_FAILED
            if outcome is not None:
                try:
                    self.manager.record_trust_failure(outcome, message, now=current)
                except Exception:  # noqa: BLE001
                    pass
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            state = self._row(conn)
            failures = int(state.get("consecutive_failures") or 0) + 1
            delay = min(self.config.retry_base_seconds * (2 ** (failures - 1)), self.config.retry_max_seconds)
            next_retry = current + delay
            provider_available = 0 if code in ("provider_unavailable", "provider_timeout", "provider_http_error") else state.get("provider_available")
            conn.execute(
                "UPDATE scheduler_state SET last_run_at = ?, consecutive_failures = ?, next_retry_at = ?, "
                "last_error = ?, last_error_code = ?, provider_available = ?, last_skipped_reason = NULL WHERE id = 1",
                (current, failures, next_retry, message, str(code), provider_available),
            )
            self._append_event(
                conn, now=current, event_type="scheduler_cycle_failed", outcome="failed",
                detail={"code": str(code), "message": message, "consecutive_failures": failures, "next_retry_at": next_retry},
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
        # Operational alerting is best-effort and separate from persisted scheduler truth.
        alert_details = {"code": str(code), "message": message, "consecutive_failures": failures}
        if code in ("provider_unavailable", "provider_timeout", "provider_http_error"):
            self._emit_alert("remote_anchor_unavailable", subject_id="provider", details=alert_details, now=current)
        if code == "provider_checkpoint_regression":
            self._emit_alert("sequence_rollback", subject_id="provider", details=alert_details, now=current)
        if code in ("provider_checkpoint_replaced", "provider_conflicting_checkpoints", "provider_chain_invalid", "publication_conflict"):
            self._emit_alert("checkpoint_conflict", subject_id="provider", details=alert_details, now=current)
        if code in ("provider_checkpoint_invalid", "trust_verification_failed", "published_checkpoint_invalid", "published_checkpoint_not_monotonic", "post_verification_failed", "local_record_integrity_failed"):
            self._emit_alert("checkpoint_verification_failure", subject_id="scheduler", details=alert_details, now=current)
        if "publish" in str(code) or code in ("provider_http_error", "provider_invalid_response", "provider_auth_failed"):
            self._emit_alert("checkpoint_publication_failure", subject_id="provider", details=alert_details, now=current)
        self._emit_alert("scheduler_failure", subject_id="scheduler", details=alert_details, now=current)
        if failures >= self.config.max_consecutive_publication_failures:
            self._emit_alert("repeated_failed_verification", subject_id="scheduler", details=alert_details, now=current)
        result = {
            "ok": False,
            "now": current,
            "error": {"code": str(code), "message": message},
            "consecutive_failures": failures,
            "next_retry_at": next_retry,
            "backoff_seconds": delay,
            "freshness": self.freshness(current),
        }
        if self.config.status_file:
            try:
                self._write_status_file(self.monitor_health(current))
            except Exception:  # noqa: BLE001
                pass
        return result

    # -- serve/shutdown ---------------------------------------------------

    def serve(self, stop_event: threading.Event | None = None) -> None:
        """Foreground loop until ``stop_event`` is set or ``stop()`` is called (graceful)."""
        event = stop_event or self._stop_event
        while not event.is_set():
            self.run_once()
            event.wait(min(self.config.interval_seconds, 60))
        self._stop_event.set()

    def start_background(self) -> threading.Thread:
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self.serve, args=(self._stop_event,), name="cipherus-checkpoint-scheduler", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self, timeout: float = 10.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)


def state_value(conn: sqlite3.Connection, column: str) -> Any:
    row = conn.execute(f"SELECT {column} FROM scheduler_state WHERE id = 1").fetchone()
    return row[0] if row is not None else None
