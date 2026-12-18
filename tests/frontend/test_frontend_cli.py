"""M013 CLI smoke test for serving the loopback console."""
from __future__ import annotations

import json

from cipherus import cli
from tests.frontend.fixtures import NOW


def test_copilot_ui_command_binds_loopback_and_reports_no_execution_endpoints(tmp_path, capsys):
    config = {
        "audit": {"db_path": str(tmp_path / "ui-cli-audit.sqlite3"), "retention_days": 90, "store_prompt_text": False},
        "providers": [{"type": "mock", "provider_id": "mock-ui-cli"}],
    }
    config_path = tmp_path / "ui-cli.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    code = cli.main(["copilot", "ui", "--config", str(config_path), "--port", "0", "--once", "--now", str(NOW)])
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert code == 0 and payload["ok"] is True
    assert payload["ui_url"].startswith("http://127.0.0.1:") and payload["ui_url"].endswith("/")
    assert payload["execution_endpoints"] == [] and payload["execution_authority"] == "none"
    assert payload["authentication"] == "loopback_none" and payload["frontend_version"] == "m013-ui-v1"
    assert payload["secrets_included"] is False
