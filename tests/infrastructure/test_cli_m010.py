"""Milestone 010: CLI tests for alerts status, backup/restore validation and supervisor status."""

from __future__ import annotations

import json

from cipherus import cli
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW
from infrastructure.m010_helpers import KEY, PUBLIC, make_full_environment, publish_checkpoint
from infrastructure.remote_anchor_stub import RemoteAnchorStub


def run(capsys, argv):
    code = cli.main(argv)
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_backup_restore_alerts_and_supervisor_cli(tmp_path, capsys):
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-cli-remote").start()
    try:
        token_file = tmp_path / "token.txt"
        token_file.write_text(stub.token + "\n", encoding="utf-8")
        provider = HttpTrustAnchorProvider(
            RemoteAnchorConfig(base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file), expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01),
            application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
        )
        state = make_full_environment(tmp_path / "live", provider)
        publish_checkpoint(provider, state["env"], created_at=NOW + 100)
        backup_config = {
            "databases": {name: str(path) for name, path in state["databases"].items()},
            "provider": {
                "type": "http", "base_url": stub.base_url, "provider_id": stub.provider_id,
                "token_file": str(token_file), "expected_public_key_b64": PUBLIC,
                "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
                "require_https": False, "timeout_seconds": 2.0, "max_retries": 0, "retry_backoff_seconds": 0.01,
            },
        }
        cfg_path = tmp_path / "backup.json"
        cfg_path.write_text(json.dumps(backup_config), encoding="utf-8")
        backup_dir = tmp_path / "cli-backup"
        code, created = run(capsys, ["backup", "create", "--backup-config", str(cfg_path), "--dest", str(backup_dir), "--now", str(NOW + 110)])
        assert code == 0 and created["ok"] is True and created["secrets_included"] is False
        manifest_path = backup_dir / "manifest.json"
        code, validated = run(capsys, ["backup", "validate", "--manifest", str(manifest_path)])
        assert code == 0 and validated["valid"] is True
        target = tmp_path / "cli-restore"
        code, extracted = run(capsys, ["backup", "extract", "--manifest", str(manifest_path), "--target", str(target)])
        assert code == 0 and extracted["ok"] is True and extracted["automatic_financial_resume"] is False
        code, restore_report = run(capsys, [
            "restore", "validate", "--manifest", str(manifest_path), "--restored-dir", str(target),
            "--provider-url", stub.base_url, "--provider-id", stub.provider_id, "--token-file", str(token_file),
            "--expected-public-key", PUBLIC, "--anchor-id", "remote-anchor", "--application-id", ANCHOR_APP_ID,
            "--network", ANCHOR_NETWORK, "--now", str(NOW + 120),
        ])
        assert code == 0 and restore_report["valid"] is True and restore_report["consistent_with_external_anchor"] is True
        assert restore_report["automatic_financial_resume"] is False and restore_report["secrets_included"] is False
        assert stub.token not in json.dumps(restore_report)
        # Alerts status CLI on a store with no alerts creates/reads local store and reports external alerting not deployed.
        code, alert_status = run(capsys, ["alerts", "status", "--store", str(tmp_path / "alerts.sqlite3"), "--now", str(NOW + 130)])
        assert code == 0 and alert_status["ok"] is True and alert_status["external_alerting_deployed"] is False
        assert alert_status["total_alerts"] == 0 and alert_status["secrets_included"] is False
        # Supervisor status CLI on a stopped/non-running state is structured JSON and nonzero (not falsely healthy).
        sup_cfg = tmp_path / "supervisor.json"
        sup_cfg.write_text(json.dumps({"runtime_config": str(tmp_path / "runtime.json"), "state_dir": str(tmp_path / "sup")}), encoding="utf-8")
        code, sup_status = run(capsys, ["supervisor", "--config", str(sup_cfg), "status"])
        assert code == 1 and sup_status["ok"] is False and sup_status["state"] == "stopped" and sup_status["secrets_included"] is False
    finally:
        stub.stop()
