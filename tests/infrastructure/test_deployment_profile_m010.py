"""Milestone 010: hardened deployment profile validation, diagnostics and CLI tests."""

from __future__ import annotations

import json
import time

import pytest

from cipherus import cli
from cipherus.deployment_profile import build_deployment_report, kms_security_status, validate_kms_config
from cipherus.operational_config import build_runtime_from_config, load_json_config
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK
from infrastructure.m010_helpers import KEY, PUBLIC, make_full_environment, publish_checkpoint, runtime_config_for
from infrastructure.remote_anchor_stub import RemoteAnchorStub


def _environment(tmp_path, monkeypatch, *, attestation=None):
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-deploy-remote").start()
    token_file = tmp_path / "deploy-token.txt"
    token_file.write_text(stub.token + "\n", encoding="utf-8")
    signing_file = tmp_path / "deploy-signing.hex"
    signing_file.write_text(KEY.hex(), encoding="utf-8")
    monkeypatch.setenv("CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE", str(signing_file))
    provider = HttpTrustAnchorProvider(
        RemoteAnchorConfig(
            base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
            expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01,
        ),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
    )
    state = make_full_environment(tmp_path / "live", provider)
    now_real = int(time.time())
    publish_checkpoint(provider, state["env"], created_at=now_real)
    provider_spec = {
        "type": "http", "base_url": stub.base_url, "provider_id": stub.provider_id,
        "token_file": str(token_file), "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "publish": True, "require_https": False, "timeout_seconds": 2.0, "max_retries": 1, "retry_backoff_seconds": 0.01,
    }
    config = runtime_config_for(state, provider_spec=provider_spec, alert_store=tmp_path / "alerts.sqlite3")
    config["scheduler"]["interval_seconds"] = 60
    config["scheduler"]["max_checkpoint_age_seconds"] = 3600
    config["scheduler"]["max_verification_age_seconds"] = 900
    config["security_profile"]["max_checkpoint_age_seconds"] = 3600
    config["security_profile"]["max_verification_age_seconds"] = 900
    if attestation:
        config["security_profile"]["external_administration_attestation"] = attestation
    config["kms"] = {"provider_type": "local_software", "security_level": "software_encrypted_local", "hardware_backed": False}
    verifier = {
        "provider_url": stub.base_url, "provider_id": stub.provider_id, "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "token_file": str(token_file), "timeout_seconds": 2.0, "max_retries": 0, "retry_backoff_seconds": 0.01,
        "max_checkpoint_age_seconds": 3600,
    }
    verifier_path = tmp_path / "verifier.json"
    verifier_path.write_text(json.dumps(verifier), encoding="utf-8")
    config["independent_verifier"] = str(verifier_path.name)
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(json.dumps(config), encoding="utf-8")
    return stub, provider, state, config, runtime_config_path, now_real


def test_hardened_deployment_report_fields_and_loopback_is_never_claimed_deployed(tmp_path, monkeypatch, capsys):
    stub, provider, state, config, runtime_config_path, now_real = _environment(tmp_path, monkeypatch)
    try:
        runtime = build_runtime_from_config(config, now=now_real, activate=False)
        # Scheduler cycle publishes checkpoint 2 through the configured remote provider + signing env.
        cycle = runtime.scheduler.run_once(now=now_real)
        assert cycle["ok"] is True and cycle["published"] is True
        report = build_deployment_report(runtime, config, now=now_real + 1, base_dir=runtime_config_path.parent)
        assert report["active_security_profile"] == "security_hardened"
        assert report["active_anchor_provider"]["available"] is True
        assert report["independent_anchor_status"]["independently_verified_by_pinned_verifier"] is True
        assert report["independent_anchor_status"]["verifier_outcome"] == "VALID_INDEPENDENTLY_RETRIEVED_CHAIN"
        assert report["independent_anchor_status"]["deployment_scope"] == "loopback_test_only"
        assert report["external_anchor_deployed"] is False
        assert report["latest_confirmed_checkpoint"]["sequence"] == 2
        assert report["checkpoint_freshness"]["fresh"] is True
        assert report["trust_gate"]["trust_state"] == "NORMAL" and report["trust_gate"]["owned_by_active_runtime"] is True
        assert report["scheduler_health"]["ok"] is True
        assert report["external_alerting"]["configured"] is True and report["external_alerting"]["external_alerting_deployed"] is False
        assert report["kms_security"]["security_level"] == "software_encrypted_local" and report["kms_security"]["hardware_backed"] is False
        assert report["recovery_status"]["configured"] is True and report["recovery_status"]["events_valid"]["valid"] is True
        assert report["unresolved_incidents"] == []
        assert report["deployment_checks"]["hardened_profile"] is True
        assert report["deployment_checks"]["independent_verification"] is True
        assert report["deployment_checks"]["alerting_external_configured"] is False  # fake provider is not external
        assert report["secrets_included"] is False
        rendered = json.dumps(report)
        assert stub.token not in rendered and KEY.hex() not in rendered
        runtime.shutdown()
        # CLI deployment-report runs the same validation and prints structured JSON.
        code = cli.main(["deployment-report", "--runtime-config", str(runtime_config_path), "--now", str(now_real + 1)])
        cli_report = json.loads(capsys.readouterr().out)
        assert code == 0 and cli_report["ok"] is True
        assert cli_report["external_anchor_deployed"] is False
        assert cli_report["secrets_included"] is False
    finally:
        stub.stop()


def test_deployment_profile_rejects_weak_dependencies_and_fake_hardware_claims(tmp_path):
    with pytest.raises(Exception) as exc:
        validate_kms_config({"provider_type": "local_software", "security_level": "software_encrypted_local", "hardware_backed": True})
    assert getattr(exc.value, "code", None) == "hardware_kms_not_implemented"
    with pytest.raises(Exception) as exc2:
        validate_kms_config({"provider_type": "hsm", "security_level": "hsm", "hardware_backed": True})
    assert getattr(exc2.value, "code", None) == "hardware_kms_not_implemented"
    assert validate_kms_config(None) is None
    kms = kms_security_status(None, None)
    assert kms["hardware_backed"] is False and kms["security_level"] == "not_configured"
    # Fake/local provider with hardening + required alerts missing provider fails closed and emits startup incident.
    config = {
        "provider": {"type": "fake"},
        "state_paths": {"policy": str(tmp_path / "policy.sqlite3"), "payments": str(tmp_path / "payments.sqlite3")},
        "security_profile": {"profile": "security_hardened", "recovery_db": str(tmp_path / "state.sqlite3")},
        "alerts": {"provider": "none", "required": True, "store_path": str(tmp_path / "alerts.sqlite3")},
    }
    with pytest.raises(Exception) as exc3:
        build_runtime_from_config(config, activate=False)
    assert getattr(exc3.value, "code", None) == "alerting_required_unconfigured"
    # Alerts config with unknown field is rejected explicitly.
    bad_alert = {**config, "alerts": {"provider": "fake", "unknown": 1}}
    with pytest.raises(Exception) as exc4:
        build_runtime_from_config(bad_alert, activate=False)
    assert getattr(exc4.value, "code", None) == "invalid_alert_config"


def test_example_configs_contain_no_secrets_and_parse(tmp_path):
    from pathlib import Path

    examples = Path("docs/examples")
    for name in ("hardened-runtime-m010.example.json", "independent-verifier-m010.example.json", "supervisor-m010.example.json", "backup-m010.example.json"):
        data = json.loads((examples / name).read_text(encoding="utf-8"))
        rendered = json.dumps(data).lower()
        for forbidden in ("password", "private_key_b64", "secret_value", "bearer "):
            assert forbidden not in rendered
    runtime = json.loads((examples / "hardened-runtime-m010.example.json").read_text(encoding="utf-8"))
    assert runtime["security_profile"]["profile"] == "security_hardened"
    assert runtime["kms"]["hardware_backed"] is False
    assert load_json_config(examples / "supervisor-m010.example.json")["max_restarts"] == 3
