"""Security profiles, hardened TrustGate enforcement and runtime composition (Milestone 009).

Two explicit profiles:

* ``development`` — local testing; may use local/fake anchors; visibly reports
  local-only/degraded trust and never claims independent rollback protection.
  Legacy constructors without a TrustGate remain available only in this mode.
* ``security_hardened`` — requires a configured trust-anchor provider satisfying
  the deployment policy (by default independent administration, immutable
  storage with verified retention), a valid non-stale checkpoint chain,
  successful startup verification of local state against the trusted checkpoint,
  and mandatory TrustGate enforcement on every critical operation.

When a hardened runtime is active in the process, legacy constructors that omit
a TrustGate (or pass a gate not owned by the active runtime) fail closed at
construction and again at every critical operation. A developer cannot bypass
hardened mode by forgetting to pass ``trust_gate``. Development behavior is
never silently selected in hardened mode.

No real independently administered external anchor is deployed in this
repository; the runtime reports that honestly.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .trust_anchor import (
    OUTCOME_TRUSTED,
    LocalStateSnapshot,
    collect_local_state,
    evaluate_trust,
    verify_local_records,
)
from .trust_anchor_provider import ProviderHealth, TrustAnchorError
from .trust_checkpoint import verify_checkpoint_chain
from .trust_config import TrustConfigError, TrustConfigStore
from .trust_recovery import TrustError, TrustGate, TrustStateManager

PROFILE_DEVELOPMENT = "development"
PROFILE_SECURITY_HARDENED = "security_hardened"
PROFILES = (PROFILE_DEVELOPMENT, PROFILE_SECURITY_HARDENED)
_RUNTIME_LOCK = threading.RLock()
_ACTIVE_RUNTIME: "SecurityRuntime | None" = None
_INTERNAL_CONTEXT = threading.local()


class SecurityProfileError(TrustError):
    pass


from contextlib import contextmanager as _contextmanager


@_contextmanager
def internal_trusted_context():
    """Bounded internal context for read-only/verification components opened by the runtime itself."""
    depth = getattr(_INTERNAL_CONTEXT, "depth", 0)
    _INTERNAL_CONTEXT.depth = depth + 1
    try:
        yield
    finally:
        _INTERNAL_CONTEXT.depth = depth


def _internal_context_active() -> bool:
    return getattr(_INTERNAL_CONTEXT, "depth", 0) > 0


@dataclass(frozen=True)
class SecurityProfileConfig:
    profile: str = PROFILE_DEVELOPMENT
    application_id: str = "cipherus"
    network: str = "zcash-testnet"
    anchor_id: str = "local-dev-anchor"
    require_independent_anchor: bool = True
    require_immutable_storage: bool = True
    require_retention_verified: bool = True
    require_startup_checkpoint: bool = True
    require_startup_verification: bool = True
    require_fresh_checkpoint_at_startup: bool = True
    startup_clock_skew_seconds: int = 300
    max_checkpoint_age_seconds: int = 3600
    max_verification_age_seconds: int = 900
    recovery_db: str | None = None
    config_store_db: str | None = None
    status_file: str | None = None
    external_administration_attestation: str | None = None

    def validate(self) -> None:
        if self.profile not in PROFILES:
            raise SecurityProfileError("invalid_security_profile", f"profile must be one of {PROFILES}")
        for name in ("application_id", "network", "anchor_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > 128:
                raise SecurityProfileError("invalid_security_profile", f"{name} must be a non-empty string")
        for name in (
            "require_independent_anchor", "require_immutable_storage", "require_retention_verified",
            "require_startup_checkpoint", "require_startup_verification", "require_fresh_checkpoint_at_startup",
        ):
            if type(getattr(self, name)) is not bool:
                raise SecurityProfileError("invalid_security_profile", f"{name} must be boolean")
        for name in ("startup_clock_skew_seconds", "max_checkpoint_age_seconds", "max_verification_age_seconds"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise SecurityProfileError("invalid_security_profile", f"{name} must be a non-negative integer")
        for name in ("recovery_db", "config_store_db", "status_file", "external_administration_attestation"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value or len(value) > 512):
                raise SecurityProfileError("invalid_security_profile", f"{name} must be None or a non-empty path/string")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "SecurityProfileConfig":
        allowed = set(cls.__dataclass_fields__)
        unknown = set(data) - allowed
        if unknown:
            raise SecurityProfileError("invalid_security_profile", f"unknown profile config field(s): {sorted(unknown)}")
        config = cls(**dict(data))
        config.validate()
        return config

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "SecurityProfileConfig":
        env = dict(os.environ if environ is None else environ)

        def flag(name: str, default: bool) -> bool:
            raw = env.get(name)
            if raw is None:
                return default
            lowered = raw.strip().lower()
            if lowered in ("1", "true", "yes", "on"):
                return True
            if lowered in ("0", "false", "no", "off"):
                return False
            raise SecurityProfileError("invalid_security_profile", f"{name} must be a boolean value")

        def integer(name: str, default: int) -> int:
            raw = env.get(name)
            if raw is None:
                return default
            try:
                return int(raw)
            except ValueError as exc:
                raise SecurityProfileError("invalid_security_profile", f"{name} must be an integer") from exc

        config = cls(
            profile=env.get("CIPHERUS_SECURITY_PROFILE", PROFILE_DEVELOPMENT),
            application_id=env.get("CIPHERUS_APPLICATION_ID", "cipherus"),
            network=env.get("CIPHERUS_NETWORK", "zcash-testnet"),
            anchor_id=env.get("CIPHERUS_ANCHOR_ID", "local-dev-anchor"),
            require_independent_anchor=flag("CIPHERUS_REQUIRE_INDEPENDENT_ANCHOR", True),
            require_immutable_storage=flag("CIPHERUS_REQUIRE_IMMUTABLE_STORAGE", True),
            require_retention_verified=flag("CIPHERUS_REQUIRE_RETENTION_VERIFIED", True),
            require_startup_checkpoint=flag("CIPHERUS_REQUIRE_STARTUP_CHECKPOINT", True),
            require_startup_verification=flag("CIPHERUS_REQUIRE_STARTUP_VERIFICATION", True),
            require_fresh_checkpoint_at_startup=flag("CIPHERUS_REQUIRE_FRESH_STARTUP", True),
            startup_clock_skew_seconds=integer("CIPHERUS_STARTUP_CLOCK_SKEW_SECONDS", 300),
            max_checkpoint_age_seconds=integer("CIPHERUS_MAX_CHECKPOINT_AGE_SECONDS", 3600),
            max_verification_age_seconds=integer("CIPHERUS_MAX_VERIFICATION_AGE_SECONDS", 900),
            recovery_db=env.get("CIPHERUS_TRUST_RECOVERY_DB"),
            config_store_db=env.get("CIPHERUS_TRUST_CONFIG_DB"),
            status_file=env.get("CIPHERUS_TRUST_STATUS_FILE"),
            external_administration_attestation=env.get("CIPHERUS_EXTERNAL_ADMIN_ATTESTATION"),
        )
        config.validate()
        return config


class _SafeFreshness:
    def __init__(self, runtime: "SecurityRuntime"):
        self._runtime = runtime

    def __call__(self) -> dict[str, Any]:
        return self._runtime.freshness()


class SecurityRuntime:
    """Active process security context; owned TrustGate is mandatory in hardened mode."""

    def __init__(
        self,
        *,
        config: SecurityProfileConfig,
        provider: Any = None,
        manager: TrustStateManager | None = None,
        gate: TrustGate | None = None,
        scheduler: Any = None,
        config_store: TrustConfigStore | None = None,
        recovery_auth: Any = None,
        state_paths: Mapping[str, Path] | None = None,
        policy_db: str | Path | None = None,
        key_db: str | Path | None = None,
        clock: Callable[[], float] = time.time,
        startup_evaluation: Any = None,
        last_verified_at: int | None = None,
        alert_manager: Any = None,
    ):
        self.config = config
        self.profile = config.profile
        self.hardened = self.profile == PROFILE_SECURITY_HARDENED
        self.provider = provider
        self.manager = manager
        self.gate = gate
        self.scheduler = scheduler
        self.config_store = config_store
        self.recovery_auth = recovery_auth
        self.state_paths = dict(state_paths or {})
        self.policy_db = Path(policy_db) if policy_db is not None else self.state_paths.get("policy")
        self.key_db = Path(key_db) if key_db is not None else None
        self._clock = clock
        self.alert_manager = alert_manager
        self.startup_evaluation = startup_evaluation
        self.last_verified_at = last_verified_at
        self.last_verification_outcome: str | None = startup_evaluation.outcome if startup_evaluation is not None else None
        self.activated_at: int | None = None
        self._stopped = False

    def owns_gate(self, gate: Any) -> bool:
        return self.gate is not None and gate is self.gate

    def freshness(self, now: int | None = None) -> dict[str, Any]:
        current = int(self._clock()) if now is None else now
        if self.scheduler is not None:
            status = self.scheduler.freshness(current)
            if self.manager is not None and self.manager.state() != "NORMAL":
                # Scheduler already includes manager state when linked, but keep the runtime authoritative.
                reasons = list(status.get("reasons", []))
                state_reason = f"trust state is {self.manager.state()}"
                if state_reason not in reasons:
                    reasons.append(state_reason)
                status = {**status, "fresh": False, "degraded": True, "reasons": reasons}
            return status
        reasons: list[str] = []
        if self.manager is not None and self.manager.state() != "NORMAL":
            reasons.append(f"trust state is {self.manager.state()}")
        provider_info: dict[str, Any] = {"available": False, "detail": "no provider configured"}
        latest = None
        if self.provider is not None:
            health = self.provider.health()
            provider_info = {"available": health.available, "detail": health.detail, "latest_sequence": health.latest_sequence}
            if not health.available:
                reasons.append(f"provider unavailable: {health.detail or 'unknown'}")
            else:
                try:
                    latest = self.provider.get_latest_checkpoint()
                except Exception as exc:  # noqa: BLE001
                    reasons.append(f"provider error: {type(exc).__name__}")
        else:
            reasons.append("no trust anchor provider configured")
        checkpoint_age = None
        if latest is not None:
            checkpoint_age = max(0, current - int(latest["created_at"]))
            if checkpoint_age > self.config.max_checkpoint_age_seconds:
                reasons.append(f"checkpoint age {checkpoint_age}s exceeds maximum {self.config.max_checkpoint_age_seconds}s")
        elif self.provider is not None:
            reasons.append("no trusted checkpoint available")
        verification_age = None
        if self.last_verified_at is not None:
            verification_age = max(0, current - int(self.last_verified_at))
            if verification_age > self.config.max_verification_age_seconds:
                reasons.append(f"verification age {verification_age}s exceeds maximum {self.config.max_verification_age_seconds}s")
        else:
            reasons.append("no successful trust verification recorded")
        return {
            "fresh": not reasons,
            "degraded": bool(reasons),
            "reasons": reasons,
            "now": current,
            "checkpoint_age_seconds": checkpoint_age,
            "verification_age_seconds": verification_age,
            "provider_available": bool(provider_info.get("available")),
            "last_checkpoint_id": latest.get("checkpoint_id") if latest is not None else None,
            "last_checkpoint_sequence": latest.get("sequence") if latest is not None else None,
            "max_checkpoint_age_seconds": self.config.max_checkpoint_age_seconds,
            "max_verification_age_seconds": self.config.max_verification_age_seconds,
        }

    def _emit_alert(self, event_type: str, *, subject_id: str | None = None, details: Mapping[str, Any] | None = None, now: int | None = None) -> None:
        manager = self.alert_manager
        if manager is None:
            return
        try:
            manager.emit(event_type, subject_id=subject_id, details=details, now=now)
        except Exception:  # noqa: BLE001 - alerting must not alter trust decisions
            return

    def verify_now(self, *, now: int | None = None, record_failure: bool = True) -> Any:
        current = int(self._clock()) if now is None else now
        if self.provider is None:
            raise SecurityProfileError("trust_anchor_provider_required", "no trust-anchor provider is configured")
        snapshot = collect_local_state(
            policy_db=self.policy_db, key_db=self.key_db, store_paths=self.state_paths,
            policy_id="cipherus-treasury",
        )
        evaluation = evaluate_trust(
            snapshot, self.provider,
            expected_application_id=self.config.application_id,
            expected_network=self.config.network,
            last_seen_checkpoint_id=self.manager.current().get("checkpoint_id") if self.manager is not None else None,
            last_seen_checkpoint_sequence=self.manager.current().get("checkpoint_sequence") if self.manager is not None else None,
        )
        self.last_verification_outcome = evaluation.outcome
        if evaluation.outcome == OUTCOME_TRUSTED:
            self.last_verified_at = current
        elif record_failure and self.manager is not None:
            self.manager.record_trust_failure(evaluation.outcome, evaluation.message, now=current)
            details = {"outcome": evaluation.outcome, "message": evaluation.message}
            if evaluation.outcome == "ANCHOR_UNAVAILABLE":
                self._emit_alert("remote_anchor_unavailable", subject_id="runtime", details=details, now=current)
            if evaluation.outcome == "ROLLBACK_DETECTED":
                self._emit_alert("sequence_rollback", subject_id="runtime", details=details, now=current)
            if evaluation.outcome == "CHECKPOINT_MISMATCH":
                self._emit_alert("checkpoint_conflict", subject_id="runtime", details=details, now=current)
            if evaluation.outcome in ("VERIFICATION_FAILED", "STALE_LOCAL_STATE"):
                self._emit_alert("checkpoint_verification_failure", subject_id="runtime", details=details, now=current)
            try:
                state = self.manager.state()
            except Exception:  # noqa: BLE001
                state = None
            if state == "QUARANTINED":
                self._emit_alert("trustgate_quarantine", subject_id="runtime", details={**details, "state": state}, now=current)
        return evaluation

    def health(self, *, now: int | None = None) -> dict[str, Any]:
        current = int(self._clock()) if now is None else now
        provider_health = self.provider.health() if self.provider is not None else ProviderHealth(
            provider_type="none", provider_identity=None, available=False,
            independent_trust_anchor=False, immutable_storage=False, rollback_protected=False,
            detail="no provider configured",
        )
        caps = self.provider.get_capabilities() if self.provider is not None and provider_health.available else None
        independent_established = bool(
            self.hardened and caps is not None and caps.independent_trust_anchor and caps.immutable_storage
            and caps.retention_verified and self.config.external_administration_attestation
        )
        freshness = self.freshness(current)
        base: dict[str, Any] = {
            "checked_at": current,
            "profile": self.profile,
            "hardened_mode_active": self.hardened,
            "security_status": "hardened" if self.hardened else "development_local_only_degraded_trust",
            "active_trust_provider": {
                "provider_type": provider_health.provider_type,
                "provider_identity": provider_health.provider_identity,
                "available": provider_health.available,
                "independent_trust_anchor_reported": provider_health.independent_trust_anchor,
                "immutable_storage_reported": provider_health.immutable_storage,
                "rollback_protected_reported": provider_health.rollback_protected,
                "retention_verified_reported": bool(getattr(caps, "retention_verified", False)) if caps is not None else False,
                "anchor_public_key": self.provider.anchor_public_key_b64 if self.provider is not None and provider_health.available else None,
                "detail": provider_health.detail,
            },
            "independent_administration_established": independent_established,
            "external_anchor_deployed": independent_established,
            "trust_gate": {
                "configured": self.gate is not None,
                "owned_by_active_runtime": self.gate is not None and self.owns_gate(self.gate),
                "trust_state": self.manager.state() if self.manager is not None else (self.gate.state if self.gate is not None else None),
                "freshness": freshness,
            },
            "recovery_state": self.manager.current() if self.manager is not None else None,
            "config_store": self.config_store.verify_integrity().to_dict() if self.config_store is not None else None,
            "alerting": self.alert_manager.status(now=current) if self.alert_manager is not None else {
                "configured": False, "external_alerting_deployed": False, "detail": "no alert manager attached to runtime",
            },
            "secrets_included": False,
        }
        if self.scheduler is not None:
            scheduler_health = self.scheduler.monitor_health(current)
            base["scheduler"] = scheduler_health
            base["latest_local_checkpoint"] = scheduler_health.get("latest_local_checkpoint")
            base["latest_remotely_confirmed_checkpoint"] = scheduler_health.get("latest_remotely_confirmed_checkpoint")
            base["freshness"] = scheduler_health.get("freshness", freshness)
            base["unresolved_trust_incidents"] = scheduler_health.get("unresolved_trust_incidents", [])
        else:
            base["freshness"] = freshness
            base["unresolved_trust_incidents"] = [] if freshness["fresh"] else [{"code": "freshness_or_state", "reasons": freshness["reasons"]}]
        return base

    def scheduler_status(self, *, now: int | None = None) -> dict[str, Any]:
        if self.scheduler is None:
            return {"configured": False, "ok": False, "detail": "no checkpoint scheduler attached to the runtime"}
        return {"configured": True, **self.scheduler.monitor_health(now)}

    def recovery_status(self, *, now: int | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "configured": self.manager is not None,
            "state": self.manager.current() if self.manager is not None else None,
            "events": self.manager.events() if self.manager is not None else [],
            "events_valid": self.manager.verify_events() if self.manager is not None else None,
            "recovery_auth_configured": self.recovery_auth is not None,
        }
        if self.recovery_auth is not None:
            try:
                result["pending_requests"] = self.recovery_auth.pending_requests(now=now)
                result["execution_log"] = self.recovery_auth.verify_execution_log()
            except Exception as exc:  # noqa: BLE001
                result["recovery_auth_error"] = f"{type(exc).__name__}: {getattr(exc, 'code', '')}"
        return result

    def incidents(self, *, now: int | None = None) -> list[dict[str, Any]]:
        return list(self.health(now=now).get("unresolved_trust_incidents", []))

    def shutdown(self) -> None:
        self._stopped = True
        if self.scheduler is not None:
            try:
                self.scheduler.stop()
            except Exception:  # noqa: BLE001
                pass
        deactivate_runtime(self)


def active_runtime() -> SecurityRuntime | None:
    return _ACTIVE_RUNTIME


def hardened_active() -> bool:
    runtime = _ACTIVE_RUNTIME
    return runtime is not None and runtime.hardened


def activate_runtime(runtime: SecurityRuntime) -> SecurityRuntime:
    global _ACTIVE_RUNTIME
    if not isinstance(runtime, SecurityRuntime):
        raise TypeError("runtime must be a SecurityRuntime")
    with _RUNTIME_LOCK:
        if _ACTIVE_RUNTIME is not None and _ACTIVE_RUNTIME is not runtime:
            raise SecurityProfileError(
                "security_runtime_already_active",
                "another security runtime is already active in this process; shutdown/deactivate it explicitly first",
            )
        runtime.activated_at = int(runtime._clock())
        _ACTIVE_RUNTIME = runtime
        return runtime


def deactivate_runtime(runtime: SecurityRuntime | None = None) -> None:
    global _ACTIVE_RUNTIME
    with _RUNTIME_LOCK:
        if runtime is None or _ACTIVE_RUNTIME is runtime:
            _ACTIVE_RUNTIME = None


def require_constructor_gate(trust_gate: Any, target: str) -> None:
    """Fail closed when a hardened runtime is active and the constructor lacks its owned gate."""
    runtime = _ACTIVE_RUNTIME
    if runtime is None or not runtime.hardened or _internal_context_active():
        return
    if trust_gate is None:
        raise SecurityProfileError(
            "hardened_trust_gate_required",
            f"{target} cannot be constructed without the active hardened runtime TrustGate",
        )
    if not runtime.owns_gate(trust_gate):
        raise SecurityProfileError(
            "hardened_untrusted_gate",
            f"{target} received a TrustGate that is not owned by the active hardened security runtime",
        )


def runtime_operation_guard(trust_gate: Any, operation: str) -> None:
    """Enforce hardened gate binding + state/freshness before a protected operation.

    In development profile or when no runtime is active, a supplied gate is
    still used normally; omitting it preserves legacy development behavior.
    """
    runtime = _ACTIVE_RUNTIME
    if runtime is not None and runtime.hardened:
        if trust_gate is None:
            raise SecurityProfileError(
                "hardened_trust_gate_required",
                f"operation {operation!r} requires the active hardened runtime TrustGate",
            )
        if not runtime.owns_gate(trust_gate):
            raise SecurityProfileError(
                "hardened_untrusted_gate",
                f"operation {operation!r} received a TrustGate not owned by the active hardened runtime",
            )
        runtime.gate.require(operation)
        return
    if trust_gate is not None:
        trust_gate.require(operation)


def runtime_global_gate_operation(operation: str) -> None:
    """For operations without a constructor gate parameter (e.g. direct approval creation)."""
    runtime = _ACTIVE_RUNTIME
    if runtime is not None and runtime.hardened:
        runtime.gate.require(operation)


def _evaluate_startup_trust(snapshot: LocalStateSnapshot, provider: Any, config: SecurityProfileConfig) -> Any:
    return evaluate_trust(
        snapshot, provider,
        expected_application_id=config.application_id, expected_network=config.network,
        public_key_b64=getattr(provider, "anchor_public_key_b64", None),
    )


def start_security_runtime(
    config: SecurityProfileConfig | Mapping[str, Any],
    *,
    provider: Any = None,
    state_paths: Mapping[str, str | Path] | None = None,
    policy_db: str | Path | None = None,
    key_db: str | Path | None = None,
    recovery_manager: TrustStateManager | None = None,
    scheduler: Any = None,
    config_store: TrustConfigStore | None = None,
    clock: Callable[[], float] = time.time,
    now: int | None = None,
    activate: bool = True,
    record_verifier: Callable[[], Mapping[str, Any]] | None = None,
    alert_manager: Any = None,
) -> SecurityRuntime:
    """Validate explicit profile/dependencies and (optionally) activate the process runtime."""
    if isinstance(config, Mapping):
        config_obj = SecurityProfileConfig.from_mapping(config)
    elif isinstance(config, SecurityProfileConfig):
        config_obj = config
    else:
        raise TypeError("config must be SecurityProfileConfig or mapping")
    config_obj.validate()
    current = int(clock()) if now is None else now
    if type(current) is not int or current < 0:
        raise SecurityProfileError("invalid_timestamp", "now must be a non-negative integer")
    paths = {name: Path(path) for name, path in (state_paths or {}).items()}
    if policy_db is not None:
        paths.setdefault("policy", Path(policy_db))
    key_path = Path(key_db) if key_db is not None else None

    if not config_obj.profile == PROFILE_SECURITY_HARDENED:
        # Explicit development profile: local testing only, visibly degraded/local-only.
        manager = recovery_manager
        if manager is None and config_obj.recovery_db:
            manager = TrustStateManager(config_obj.recovery_db, allowed_admins=("admin-primary",))
        gate = TrustGate(manager, freshness_check=None) if manager is not None else None
        runtime = SecurityRuntime(
            config=config_obj, provider=provider, manager=manager, gate=gate, scheduler=scheduler,
            config_store=config_store, state_paths=paths, policy_db=policy_db, key_db=key_path, clock=clock,
            alert_manager=alert_manager,
        )
        if scheduler is not None and alert_manager is not None and getattr(scheduler, "alert_manager", None) is None:
            scheduler.alert_manager = alert_manager
        if manager is not None:
            manager.disable_authenticated_recovery()
        if gate is not None:
            gate.set_freshness_check(runtime.freshness)
        if scheduler is not None:
            scheduler._runtime_owner = runtime
            scheduler.manager = scheduler.manager or manager
            scheduler.gate = scheduler.gate or gate
        return activate_runtime(runtime) if activate else runtime

    # ---- security_hardened ----
    if provider is None:
        raise SecurityProfileError("trust_anchor_provider_required", "security_hardened profile requires a configured trust anchor provider")
    try:
        caps = provider.get_capabilities()
    except Exception as exc:  # noqa: BLE001
        raise SecurityProfileError("trust_anchor_provider_unavailable", f"cannot read provider capabilities: {type(exc).__name__}") from exc
    if config_obj.require_independent_anchor and not caps.independent_trust_anchor:
        raise SecurityProfileError("independent_anchor_required", "security_hardened profile requires an independently administered anchor provider (local/fake provider rejected)")
    if config_obj.require_immutable_storage and not caps.immutable_storage:
        raise SecurityProfileError("immutable_storage_required", "security_hardened profile requires verified immutable/retention-controlled anchor storage")
    if config_obj.require_retention_verified and not caps.retention_verified:
        raise SecurityProfileError("retention_verification_required", "security_hardened profile requires verified retention/immutability controls")
    provider_health = provider.health()
    if not provider_health.available:
        raise SecurityProfileError("trust_anchor_provider_unavailable", f"trust anchor provider health check failed: {provider_health.detail or 'unavailable'}")
    try:
        checkpoints = provider.list_checkpoints()
        latest = provider.get_latest_checkpoint()
    except Exception as exc:  # noqa: BLE001
        raise SecurityProfileError("trust_anchor_provider_unavailable", f"cannot read trust checkpoints: {type(exc).__name__}") from exc
    if config_obj.require_startup_checkpoint and latest is None:
        raise SecurityProfileError("trust_checkpoint_required", "security_hardened profile requires an existing trusted checkpoint at startup")
    if checkpoints:
        chain = verify_checkpoint_chain(
            checkpoints, public_key_b64=getattr(provider, "anchor_public_key_b64", None),
            expected_application_id=config_obj.application_id, expected_network=config_obj.network,
        )
        if not chain.valid:
            raise SecurityProfileError("trust_checkpoint_chain_invalid", f"startup checkpoint chain verification failed: {chain.code}: {chain.message}")
        if latest is not None:
            if latest.get("checkpoint_id") != chain.head_hash and latest.get("checkpoint_hash") != chain.head_hash:
                raise SecurityProfileError("trust_checkpoint_mismatch", "provider latest checkpoint is not the verified chain head")
        conflicts = provider.detect_conflicts(checkpoints)
        if conflicts:
            raise SecurityProfileError("trust_checkpoint_conflict", f"provider has conflicting checkpoints: {conflicts[0].get('code')}")
    elif latest is not None:  # pragma: no cover - defensive
        raise SecurityProfileError("trust_checkpoint_chain_invalid", "provider returned latest checkpoint without a chain listing")
    if latest is not None:
        if latest["sequence"] != len(checkpoints):
            raise SecurityProfileError("trust_checkpoint_chain_invalid", "checkpoint chain is not contiguous at startup")
        verification = provider.verify_checkpoint(latest, expected_application_id=config_obj.application_id, expected_network=config_obj.network)
        if not verification.valid:
            raise SecurityProfileError("trust_checkpoint_invalid", f"latest checkpoint verification failed: {verification.code}")
        if config_obj.require_fresh_checkpoint_at_startup:
            age = current - int(latest["created_at"])
            if age > config_obj.max_checkpoint_age_seconds:
                raise SecurityProfileError("trust_checkpoint_stale", f"latest checkpoint age {age}s exceeds hardened startup maximum {config_obj.max_checkpoint_age_seconds}s")
            if int(latest["created_at"]) > current + config_obj.startup_clock_skew_seconds:
                raise SecurityProfileError("trust_checkpoint_future_timestamp", "latest checkpoint timestamp is in the future beyond allowed skew")
    # Recovery/trust state manager is mandatory in hardened mode.
    manager = recovery_manager
    if manager is None:
        if not config_obj.recovery_db:
            raise SecurityProfileError("hardened_recovery_store_required", "security_hardened profile requires a persistent recovery/trust state store path")
        manager = TrustStateManager(config_obj.recovery_db, allowed_admins=("admin-primary",))
    if manager.state() not in ("NORMAL", "RECOVERED"):
        raise SecurityProfileError("hardened_startup_trust_state_invalid", f"cannot start hardened profile in trust state {manager.state()}")
    # Startup local state verification against trusted checkpoint.
    snapshot = None
    startup_eval = None
    if paths or key_path is not None:
        if record_verifier is not None:
            report = dict(record_verifier())
            if not report.get("valid", False):
                raise SecurityProfileError("startup_record_integrity_failed", "local financial record integrity verification failed at hardened startup")
        snapshot = collect_local_state(policy_db=paths.get("policy"), key_db=key_path, store_paths=paths)
        startup_eval = _evaluate_startup_trust(snapshot, provider, config_obj)
        if startup_eval.outcome != OUTCOME_TRUSTED:
            raise SecurityProfileError(
                "startup_trust_verification_failed",
                f"hardened startup requires local state consistent with the trusted checkpoint; got {startup_eval.outcome}: {startup_eval.message}",
            )
    elif config_obj.require_startup_verification:
        raise SecurityProfileError("startup_state_required", "security_hardened profile requires local state paths/state provider for startup verification")
    if scheduler is not None:
        if getattr(scheduler, "provider", None) is not provider:
            raise SecurityProfileError("hardened_scheduler_provider_mismatch", "scheduler must use the same trust anchor provider as the hardened runtime")
        if scheduler.manager is None:
            scheduler.manager = manager
    # Authenticated recovery token + gate.
    manager.enable_authenticated_recovery()
    gate = TrustGate(manager, freshness_check=None)
    runtime = SecurityRuntime(
        config=config_obj, provider=provider, manager=manager, gate=gate, scheduler=scheduler,
        config_store=config_store, state_paths=paths, policy_db=paths.get("policy", policy_db), key_db=key_path,
        clock=clock, startup_evaluation=startup_eval, last_verified_at=current, alert_manager=alert_manager,
    )
    if scheduler is not None and alert_manager is not None and getattr(scheduler, "alert_manager", None) is None:
        scheduler.alert_manager = alert_manager
    if scheduler is not None:
        scheduler.manager = manager
        scheduler.gate = gate
        scheduler._runtime_owner = runtime
        gate.set_freshness_check(scheduler.freshness)
    else:
        gate.set_freshness_check(runtime.freshness)
    # Trusted config store: no silent downgrade; config changes are journaled + gated.
    store = config_store
    if store is None and config_obj.config_store_db:
        store = TrustConfigStore(config_obj.config_store_db)
        existing = store.current()
        if existing is not None:
            integrity = store.verify_integrity()
            if not integrity.valid:
                raise SecurityProfileError("trust_config_integrity_failed", "trust configuration store failed integrity verification")
            if existing["config"].get("profile") != PROFILE_SECURITY_HARDENED:
                raise SecurityProfileError("security_profile_downgrade_rejected", "persisted trust configuration profile is not security_hardened")
        if existing is None:
            store.set_config(config_obj.to_dict(), actor="system:startup", reason="initial validated hardened profile configuration", now=current)
        store.set_trust_gate(gate)
        runtime.config_store = store
    elif store is not None:
        store.set_trust_gate(gate)
        try:
            existing = store.current()
            if existing is not None:
                if not store.verify_integrity().valid:
                    raise SecurityProfileError("trust_config_integrity_failed", "trust configuration store failed integrity verification")
                if existing["config"].get("profile") != PROFILE_SECURITY_HARDENED:
                    raise SecurityProfileError("security_profile_downgrade_rejected", "persisted trust configuration profile is not security_hardened")
        except TrustConfigError as exc:
            raise SecurityProfileError(exc.code, exc.message) from exc
    # Authenticated recovery service (signed admin statements + quorum + replay protection).
    from .recovery_auth import RecoveryAuthorizationService
    if key_path is not None and key_path.exists():
        recovery_auth = RecoveryAuthorizationService(
            manager, key_path, clock=clock, provider=provider, auth_db_path=manager.path,
            expected_application_id=config_obj.application_id, expected_network=config_obj.network,
        )
        recovery_auth._runtime_owner = runtime
        recovery_auth.alert_manager = alert_manager
        runtime.recovery_auth = recovery_auth
    if getattr(runtime, "scheduler", None) is not None and getattr(runtime.scheduler, "config", None) is not None:
        if runtime.scheduler.config.status_file is None and config_obj.status_file:
            object.__setattr__(runtime.scheduler.config, "status_file", config_obj.status_file)
    return activate_runtime(runtime) if activate else runtime
