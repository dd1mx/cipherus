"""Milestone 011: external anchor retention/immutability/outage fault-injection tests."""

from __future__ import annotations

import pathlib

import pytest

from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.security_runtime import SecurityProfileConfig, SecurityProfileError, start_security_runtime
from cipherus.trust_checkpoint import public_key_b64_for_private
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW
from infrastructure.remote_anchor_stub import RemoteAnchorStub

KEY = bytes([7]) * 32
PUBLIC = public_key_b64_for_private(KEY)


def _provider(tmp_path, **stub_kwargs):
    tmp_path = pathlib.Path(tmp_path)
    tmp_path.mkdir(parents=True, exist_ok=True)
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m011-retention-stub", **stub_kwargs).start()
    token_file = tmp_path / "token.txt"
    token_file.write_text(stub.token + "\n", encoding="utf-8")
    provider = HttpTrustAnchorProvider(
        RemoteAnchorConfig(
            base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
            expected_public_key_b64=PUBLIC, timeout_seconds=1.0, max_retries=0, retry_backoff_seconds=0.01,
        ),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor",
    )
    return stub, provider


def _config(tmp_path):
    return SecurityProfileConfig(
        profile="security_hardened", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK,
        anchor_id="remote-anchor", recovery_db=str(tmp_path / "trust_state.sqlite3"),
    )


def test_retention_and_immutability_misconfiguration_fail_hardened_startup(tmp_path):
    # Immutable metadata but retention not verified -> retention_verification_required.
    stub, provider = _provider(tmp_path / "retention", immutable=True, retention_verified=False)
    try:
        with pytest.raises(SecurityProfileError) as exc:
            start_security_runtime(_config(tmp_path / "retention"), provider=provider, now=NOW + 100, activate=False)
        assert exc.value.code == "retention_verification_required"
    finally:
        stub.stop()
    # Retention true but immutable false -> immutable_storage_required.
    stub2, provider2 = _provider(tmp_path / "immutable", immutable=False, retention_verified=True)
    try:
        with pytest.raises(SecurityProfileError) as exc2:
            start_security_runtime(_config(tmp_path / "immutable"), provider=provider2, now=NOW + 100, activate=False)
        assert exc2.value.code == "immutable_storage_required"
    finally:
        stub2.stop()
    # Not independent -> independent_anchor_required.
    stub3, provider3 = _provider(tmp_path / "independent", independent=False, immutable=True, retention_verified=True)
    try:
        with pytest.raises(SecurityProfileError) as exc3:
            start_security_runtime(_config(tmp_path / "independent"), provider=provider3, now=NOW + 100, activate=False)
        assert exc3.value.code == "independent_anchor_required"
    finally:
        stub3.stop()


def test_remote_anchor_unavailable_at_hardened_startup_fails_closed_no_downgrade(tmp_path):
    stub, provider = _provider(tmp_path / "outage")
    stub.available = False
    try:
        with pytest.raises(SecurityProfileError) as exc:
            start_security_runtime(_config(tmp_path / "outage"), provider=provider, now=NOW + 100, activate=False)
        assert exc.value.code == "trust_anchor_provider_unavailable"
        assert provider.health().available is False
    finally:
        stub.stop()
    # Development profile is only possible with an explicit profile choice, never an implicit downgrade.
    from cipherus.security_runtime import PROFILE_DEVELOPMENT

    dev_config = SecurityProfileConfig(profile=PROFILE_DEVELOPMENT, recovery_db=str(tmp_path / "dev.sqlite3"))
    runtime = start_security_runtime(dev_config, provider=None, now=NOW + 100, activate=False)
    try:
        health = runtime.health(now=NOW + 100)
        assert health["profile"] == PROFILE_DEVELOPMENT
        assert health["security_status"] == "development_local_only_degraded_trust"
        assert health["external_anchor_deployed"] is False
    finally:
        runtime.shutdown()
