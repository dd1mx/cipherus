"""Explicit operational configuration builders for hardened runtime/scheduler (Milestone 009).

Configuration JSON contains only non-secret paths/identifiers and thresholds.
Provider bearer tokens and anchor signing keys are read from token/key files or
environment variables, never embedded in config/status outputs.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .checkpoint_scheduler import CheckpointScheduler, SchedulerConfig, SchedulerError
from .local_anchor_provider import LocalAnchorProvider
from .remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from .security_runtime import (
    PROFILE_SECURITY_HARDENED,
    SecurityProfileConfig,
    SecurityProfileError,
    SecurityRuntime,
    start_security_runtime,
)
from .trust_anchor import collect_local_state, verify_local_records
from .trust_anchor_provider import DeterministicFakeAnchorProvider, TrustAnchorError, TrustAnchorProvider
from .trust_config import TrustConfigStore
from .trust_recovery import TrustStateManager


def load_json_config(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise SecurityProfileError("config_unreadable", f"cannot read config file: {type(exc).__name__}") from exc
    except json.JSONDecodeError as exc:
        raise SecurityProfileError("invalid_config", f"config file is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise SecurityProfileError("invalid_config", "config file must contain a JSON object")
    return data


def load_anchor_signing_key_from_env(environ: Mapping[str, str] | None = None) -> Any:
    env = os.environ if environ is None else environ
    path = env.get("CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE")
    if not path:
        return None
    try:
        raw_text = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise TrustAnchorError("anchor_signing_key_unreadable", "cannot read trust anchor signing key file") from exc
    try:
        # Accept a 64-hex seed or unpadded base64url seed; never log/echo the value.
        if len(raw_text) == 64:
            raw = bytes.fromhex(raw_text)
        else:
            raw = base64.urlsafe_b64decode((raw_text + "=" * (-len(raw_text) % 4)).encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise TrustAnchorError("anchor_signing_key_invalid", "trust anchor signing key file is invalid") from exc
    if len(raw) != 32:
        raise TrustAnchorError("anchor_signing_key_invalid", "trust anchor signing key must be a 32-byte Ed25519 seed")
    return Ed25519PrivateKey.from_private_bytes(raw)


def build_provider_from_spec(spec: Mapping[str, Any]) -> TrustAnchorProvider:
    if not isinstance(spec, Mapping):
        raise TrustAnchorError("invalid_provider_config", "provider config must be an object")
    provider_type = spec.get("type")
    application_id = spec.get("application_id", "cipherus")
    network = spec.get("network", "zcash-testnet")
    anchor_id = spec.get("anchor_id", "local-dev-anchor")
    if provider_type == "local":
        directory = spec.get("directory")
        if not isinstance(directory, str) or not directory:
            raise TrustAnchorError("invalid_provider_config", "local provider requires directory")
        return LocalAnchorProvider(directory, application_id=application_id, network=network, anchor_id=anchor_id)
    if provider_type == "fake":
        return DeterministicFakeAnchorProvider(application_id=application_id, network=network, anchor_id=anchor_id)
    if provider_type == "http":
        base_url = spec.get("base_url")
        provider_id = spec.get("provider_id")
        if not isinstance(base_url, str) or not isinstance(provider_id, str):
            raise TrustAnchorError("invalid_provider_config", "http provider requires base_url and provider_id")
        token_file = spec.get("token_file")
        token = os.environ.get(str(spec.get("token_env", "CIPHERUS_TRUST_ANCHOR_TOKEN")), "")
        config = RemoteAnchorConfig(
            base_url=base_url,
            provider_id=provider_id,
            token=token,
            token_file=token_file if isinstance(token_file, str) else None,
            timeout_seconds=float(spec.get("timeout_seconds", 10.0)),
            max_retries=int(spec.get("max_retries", 2)),
            retry_backoff_seconds=float(spec.get("retry_backoff_seconds", 0.2)),
            expected_public_key_b64=spec.get("expected_public_key_b64"),
            require_https=bool(spec.get("require_https", True)),
        )
        return HttpTrustAnchorProvider(
            config, application_id=application_id, network=network, anchor_id=anchor_id,
            private_key=load_anchor_signing_key_from_env() if spec.get("publish", False) else None,
        )
    raise TrustAnchorError("invalid_provider_config", f"unsupported provider type {provider_type!r}")


def _state_paths(config: Mapping[str, Any]) -> dict[str, Path]:
    raw = config.get("state_paths") or {}
    if not isinstance(raw, Mapping):
        raise SecurityProfileError("invalid_config", "state_paths must be an object")
    paths: dict[str, Path] = {}
    for name, value in raw.items():
        if name not in ("policy", "payments", "invoice", "fraud", "keys"):
            raise SecurityProfileError("invalid_config", f"unsupported state store name {name!r}")
        if not isinstance(value, str) or not value:
            raise SecurityProfileError("invalid_config", f"state path for {name!r} must be a non-empty string")
        paths[name] = Path(value)
    return paths


def build_scheduler_from_config(
    config: Mapping[str, Any], *, clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
    manager: TrustStateManager | None = None, provider: TrustAnchorProvider | None = None,
    gate: Any = None, alert_manager: Any = None,
) -> tuple[CheckpointScheduler, dict[str, Any]]:
    if not isinstance(config, Mapping):
        raise SchedulerError("invalid_config", "config must be an object")
    provider_spec = config.get("provider")
    provider = provider if provider is not None else build_provider_from_spec(provider_spec)  # type: ignore[arg-type]
    paths = _state_paths(config)
    key_path = paths.get("keys")
    policy_path = paths.get("policy")
    sched_cfg_raw = dict(config.get("scheduler") or {})
    state_db = sched_cfg_raw.pop("state_db", None)
    if not isinstance(state_db, str) or not state_db:
        raise SchedulerError("invalid_config", "scheduler.state_db path is required")
    application_id = config.get("application_id") or (provider_spec or {}).get("application_id", "cipherus")
    network = config.get("network") or (provider_spec or {}).get("network", "zcash-testnet")
    sched_config = SchedulerConfig.from_mapping(
        {**sched_cfg_raw, **({"status_file": config.get("status_file")} if config.get("status_file") else {})}
    )
    snapshot_paths = {name: path for name, path in paths.items()}
    scheduler = CheckpointScheduler(
        provider=provider,
        state_provider=lambda: collect_local_state(policy_db=policy_path, key_db=key_path, store_paths=snapshot_paths),
        state_db_path=state_db,
        config=sched_config,
        application_id=application_id,
        network=network,
        manager=manager,
        gate=gate,
        record_verifier=lambda: verify_local_records(snapshot_paths, key_db=key_path),
        clock=clock,
        sleep=sleep,
        alert_manager=alert_manager,
    )
    return scheduler, {"provider": provider, "state_paths": paths, "key_db": key_path, "policy_db": policy_path, "application_id": application_id, "network": network}


def build_runtime_from_config(
    config: Mapping[str, Any],
    *,
    clock: Callable[[], float] = time.time,
    now: int | None = None,
    activate: bool = False,
) -> SecurityRuntime:
    if not isinstance(config, Mapping):
        raise SecurityProfileError("invalid_config", "runtime config must be an object")
    from .alerts import build_alert_manager_from_spec
    from .deployment_profile import validate_kms_config

    profile_mapping = dict(config.get("security_profile") or {})
    # Convenience overrides from top-level fields (explicit, never implicit downgrade).
    for top_key in ("profile", "application_id", "network", "anchor_id", "require_independent_anchor", "require_immutable_storage", "require_retention_verified", "recovery_db", "config_store_db", "status_file", "external_administration_attestation"):
        if top_key in config and top_key not in profile_mapping:
            profile_mapping[top_key] = config[top_key]
    profile_config = SecurityProfileConfig.from_mapping(profile_mapping)
    validate_kms_config(config.get("kms"))
    alert_manager = None
    alerts_spec = config.get("alerts")
    if alerts_spec is not None:
        if not isinstance(alerts_spec, Mapping):
            raise SecurityProfileError("invalid_alert_config", "alerts config must be an object")
        store_path = alerts_spec.get("store_path")
        if not store_path:
            if profile_config.status_file:
                store_path = str(Path(profile_config.status_file).with_name("alerts.sqlite3"))
            else:
                store_path = str(Path("alerts.sqlite3"))
        alert_manager = build_alert_manager_from_spec(alerts_spec, store_path=store_path, clock=clock)
    try:
        provider = build_provider_from_spec(config.get("provider") or {}) if config.get("provider") is not None else None
        paths = _state_paths(config)
        key_path = paths.get("keys")
        policy_path = paths.get("policy")
        manager = None
        if profile_config.recovery_db or config.get("recovery_db"):
            recovery_db = profile_config.recovery_db or config.get("recovery_db")
            manager = TrustStateManager(recovery_db, allowed_admins=tuple(config.get("allowed_admins") or ("admin-primary",)))
        scheduler = None
        scheduler_cfg = config.get("scheduler")
        if isinstance(scheduler_cfg, Mapping) and scheduler_cfg.get("state_db"):
            merged = {**config}
            scheduler, _ = build_scheduler_from_config(
                merged, clock=clock, manager=manager, provider=provider, alert_manager=alert_manager
            )
        config_store = None
        if profile_config.config_store_db:
            config_store = TrustConfigStore(profile_config.config_store_db)
        return start_security_runtime(
            profile_config, provider=provider, state_paths=paths, policy_db=policy_path, key_db=key_path,
            recovery_manager=manager, scheduler=scheduler, config_store=config_store, clock=clock, now=now,
            activate=activate, alert_manager=alert_manager,
        )
    except Exception as exc:  # noqa: BLE001 - preserve and report hardened startup failure as a visible incident
        if alert_manager is not None and profile_config.profile == PROFILE_SECURITY_HARDENED:
            try:
                alert_manager.emit(
                    "hardened_startup_failure", subject_id=profile_config.application_id,
                    details={"code": getattr(exc, "code", type(exc).__name__), "message": str(getattr(exc, "message", str(exc)))[:300]},
                    now=now,
                )
            except Exception:  # noqa: BLE001 - never mask the startup failure
                pass
        raise
