"""Shared helpers for Milestone 006 (KMS / key management) tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cipherus.key_management import KeyManagementService
from cipherus.key_store import KeyStore
from cipherus.local_key_provider import LocalKeyProvider

NOW = 1_800_000_000
TEST_PASSPHRASE = "correct-horse-battery-staple-test-only"
ALT_PASSPHRASE = "another-test-passphrase-only"
TEST_SCRYPT_N = 4096  # reduced for fast tests; production default is 2**15


def make_provider(
    directory: str | Path,
    *,
    passphrase: str = TEST_PASSPHRASE,
    scrypt_n: int = TEST_SCRYPT_N,
    provider_id: str | None = None,
    require_existing: bool = False,
) -> LocalKeyProvider:
    return LocalKeyProvider(
        directory, passphrase, provider_id=provider_id, scrypt_n=scrypt_n, require_existing=require_existing
    )


def make_service(
    tmp_path: Path,
    *,
    name: str = "kms",
    passphrase: str = TEST_PASSPHRASE,
    scrypt_n: int = TEST_SCRYPT_N,
    clock_now: int = NOW,
    provider: LocalKeyProvider | None = None,
) -> tuple[KeyManagementService, KeyStore, LocalKeyProvider]:
    provider = provider or make_provider(tmp_path / f"{name}-keys", passphrase=passphrase, scrypt_n=scrypt_n)
    store = KeyStore(tmp_path / f"{name}.sqlite3")
    service = KeyManagementService(store, provider, clock=lambda: clock_now)
    return service, store, provider


def bootstrap(service: KeyManagementService, now: int = NOW, identity_id: str = "admin-primary") -> dict[str, Any]:
    return service.bootstrap_administrator(identity_id, "Test Administrator", now=now)


def provision_approver(
    service: KeyManagementService,
    identity_id: str,
    role: str,
    *,
    actor: str = "admin-primary",
    display_name: str | None = None,
    now: int = NOW,
    expires_at: int | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    identity = service.create_identity(actor, identity_id, display_name or identity_id.replace("-", " ").title(), now=now)
    key = service.generate_key(actor, identity_id, key_id=key_id, expires_at=expires_at, now=now)
    assignment = service.assign_role(actor, identity_id, role, reason="test provisioning", now=now)
    return {"identity": identity, "key": key, "assignment": assignment}


def setup_team(tmp_path: Path, *, name: str = "kms", passphrase: str = TEST_PASSPHRASE, clock_now: int = NOW):
    service, store, provider = make_service(tmp_path, name=name, passphrase=passphrase, clock_now=clock_now)
    admin = bootstrap(service, now=NOW)
    treasury = provision_approver(service, "treasury-1", "treasury", now=NOW)
    compliance = provision_approver(service, "compliance-1", "compliance", now=NOW)
    risk = provision_approver(service, "risk-1", "risk", now=NOW)
    provider_handle = service.handle_for(treasury["key"]["key_id"])
    return {
        "service": service,
        "store": store,
        "provider": provider,
        "admin": admin,
        "treasury": treasury,
        "compliance": compliance,
        "risk": risk,
        "handle": provider_handle,
    }
