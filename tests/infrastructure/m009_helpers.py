"""Shared deterministic helpers for Milestone 009 tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cipherus.key_management import KeyManagementService
from cipherus.key_store import KeyStore
from cipherus.local_key_provider import LocalKeyProvider
from cipherus.recovery_auth import build_recovery_statement, sign_recovery_statement
from cipherus.security_runtime import SecurityProfileConfig, SecurityRuntime, start_security_runtime
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state
from cipherus.trust_anchor_provider import DeterministicFakeAnchorProvider
from cipherus.trust_recovery import TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from key_fixtures import NOW as KMS_NOW, setup_team


def setup_admins(root: Path) -> dict[str, Any]:
    """Setup KMS team with admin-primary plus a second independent administrator."""
    team = setup_team(root)
    service: KeyManagementService = team["service"]
    identity = service.create_identity("admin-primary", "admin-secondary", "Second Administrator", now=KMS_NOW)
    key = service.generate_key("admin-primary", "admin-secondary", now=KMS_NOW)
    service.assign_role("admin-primary", "admin-secondary", "administrator", reason="second recovery administrator", now=KMS_NOW)
    team["admin_secondary"] = {"identity": identity, "key": key}
    return team


def admin_private_seed(team: dict[str, Any], key_id: str) -> bytes:
    provider: LocalKeyProvider = team["provider"]
    raw = bytes(provider._decrypt_private(key_id)[0])
    return raw


def admin_signer_seed(team: dict[str, Any], identity_id: str) -> tuple[str, bytes]:
    if identity_id == "admin-primary":
        key_id = team["admin"]["key"]["key_id"]
    elif identity_id == "admin-secondary":
        key_id = team["admin_secondary"]["key"]["key_id"]
    else:
        raise KeyError(identity_id)
    return key_id, admin_private_seed(team, key_id)


def sign_as_admin(
    team: dict[str, Any], statement: dict[str, Any], identity_id: str, *, now: int,
) -> dict[str, Any]:
    key_id, seed = admin_signer_seed(team, identity_id)
    signer = Ed25519PrivateKey.from_private_bytes(seed)
    return sign_recovery_statement(
        statement, signer=signer, key_store=team["store"], identity_id=identity_id, key_id=key_id, now=now,
    )


def recovery_statement(
    *, operation: str, actor: str, checkpoint_id: str, expected_sequence: int, now: int,
    reason: str = "incident recovery", incident_ref: str = "INC-009", affected_records: list[str] | None = None,
    ttl_seconds: int = 1800, request_id: str | None = None,
) -> dict[str, Any]:
    return build_recovery_statement(
        operation, actor_identity_id=actor, incident_ref=incident_ref, reason=reason,
        checkpoint_id=checkpoint_id, expected_sequence=expected_sequence, now=now,
        affected_records=affected_records or ["payments", "policy"], ttl_seconds=ttl_seconds, request_id=request_id,
    )


def hardened_environment(tmp_path: Path, *, with_records: bool = True, require_fresh_at_startup: bool = True,
                         max_verification_age_seconds: int = 900, manager_admins: tuple[str, ...] = ("admin-primary", "admin-secondary"),
                         enable_config_store: bool = False, now: int = NOW + 100) -> dict[str, Any]:
    """State environment + fake provider marked independent/immutable/retention for hardened tests."""
    env = StateEnvironment(tmp_path / "state", with_records=with_records)
    provider = DeterministicFakeAnchorProvider(
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="hardened-fake",
        private_key=bytes([7]) * 32, clock=lambda: now, independent=True, immutable_storage=True,
        retention_verified=True,
    )
    # Seed the checkpoint through create_checkpoint_from_local_state (uses provider signing).
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    checkpoint = create_checkpoint_from_local_state(
        provider, state, created_at=now, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK
    )
    manager = TrustStateManager(tmp_path / "hardened_trust_state.sqlite3", allowed_admins=manager_admins)
    config = SecurityProfileConfig(
        profile="security_hardened",
        application_id=ANCHOR_APP_ID,
        network=ANCHOR_NETWORK,
        anchor_id="hardened-fake",
        recovery_db=str(tmp_path / "hardened_trust_state.sqlite3"),
        config_store_db=str(tmp_path / "trust_config.sqlite3") if enable_config_store else None,
        require_fresh_checkpoint_at_startup=require_fresh_at_startup,
        max_verification_age_seconds=max_verification_age_seconds,
        max_checkpoint_age_seconds=3600,
    )
    clock_state = {"now": now}
    runtime = start_security_runtime(
        config, provider=provider, state_paths=env.store_paths, policy_db=env.policy_db, key_db=env.key_db,
        recovery_manager=manager, now=now, activate=True, clock=lambda: clock_state["now"],
    )
    return {
        "env": env, "provider": provider, "checkpoint": checkpoint, "manager": manager,
        "runtime": runtime, "config": config, "now": now, "clock": clock_state,
    }


def stop_runtime(context: dict[str, Any]) -> None:
    runtime: SecurityRuntime | None = context.get("runtime")
    if runtime is not None:
        try:
            runtime.shutdown()
        except Exception:
            pass
