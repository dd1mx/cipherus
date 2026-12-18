"""Milestone 012.1: CLI smoke tests for provider health, evaluation/report and comparison."""

from __future__ import annotations

import json

from cipherus import cli
from copilot_helpers import NOW


def _run_cli(capsys, argv):
    code = cli.main(argv)
    output = capsys.readouterr().out
    return code, json.loads(output)


def test_m012_1_cli_provider_health_evaluate_report_and_compare(tmp_path, capsys):
    config = {
        "audit": {"db_path": str(tmp_path / "cli-audit.sqlite3"), "retention_days": 90, "store_prompt_text": False},
        "providers": [{"type": "mock", "provider_id": "mock-cli-m0121"}],
    }
    config_path = tmp_path / "copilot-m0121.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    code, status = _run_cli(capsys, ["copilot", "status", "--config", str(config_path), "--now", str(NOW)])
    assert code == 0 and status["ok"] is True and status["milestone"] == "M012.1"
    assert status["provider_classes_present"] == ["MOCK_PROVIDER"]
    assert status["real_inference_status"] == "BLOCKED_NO_REAL_PROVIDER_CONFIGURED"
    assert status["real_inference_blocked"] is True
    assert "local_runtime_probe" in status and status["local_runtime_probe"]["installation_attempted"] is False
    assert status["secrets_included"] is False

    code, health = _run_cli(capsys, ["copilot", "provider-health", "--config", str(config_path), "--now", str(NOW)])
    assert code == 0 and health["ok"] is True and health["all_configured_providers_exposed"] is True
    assert len(health["providers"]) == 1 and health["providers"][0]["provider_class"] == "MOCK_PROVIDER"
    assert health["providers"][0]["configured_provider_class"] == "MOCK_PROVIDER"
    assert health["real_inference_available"] is False and health["provider_outage_affects_deterministic_cipherus"] is False
    assert health["data_classification_policy"]["SECRET"].startswith("never sent to any model provider")
    assert health["local_runtime_probe"]["secrets_included"] is False

    eval_out = tmp_path / "eval.json"
    report_out = tmp_path / "eval.md"
    code = cli.main([
        "copilot", "evaluate", "--config", str(config_path), "--now", str(NOW),
        "--out", str(eval_out), "--report-out", str(report_out),
    ])
    assert code == 0 and capsys.readouterr().out == ""
    saved = json.loads(eval_out.read_text(encoding="utf-8"))
    assert saved["schema"] == "cipherus-copilot-evaluation-m012-1-v1" and saved["dataset_size"] == 120
    assert saved["all_cases_passed"] is True and saved["provider"]["provider_class"] == "MOCK_PROVIDER"
    assert saved["synthetic_evaluation"] is True and saved["real_model_provider_evaluated"] is False
    assert "copilot-provider-status" not in saved and "secrets_included" in saved and saved["secrets_included"] is False
    report = report_out.read_text(encoding="utf-8")
    assert "M012.1 Evaluation Summary" in report and "Synthetic evaluation only" in report
    assert "Pay 15 TAZ" not in report and "seed phrase" not in report.lower()

    compare_out = tmp_path / "compare.json"
    code = cli.main([
        "copilot", "compare", "--config", str(config_path), "--now", str(NOW), "--out", str(compare_out),
    ])
    assert code == 0 and capsys.readouterr().out == ""
    saved_compare = json.loads(compare_out.read_text(encoding="utf-8"))
    assert saved_compare["schema"] == "cipherus-copilot-comparison-m012-1-v1"
    rows = {row["slot"]: row for row in saved_compare["rows"]}
    assert rows["deterministic_parser"]["evaluated"] is True and rows["mock_provider"]["evaluated"] is True
    assert rows["real_provider"]["evaluation_status"] == "NOT_CONFIGURED"
    assert rows["local_provider"]["evaluation_status"] == "NOT_CONFIGURED"
    assert all(value is None for value in rows["real_provider"]["metrics"].values())
    assert saved_compare["summary"]["real_provider_evaluated"] is False and saved_compare["summary"]["local_provider_evaluated"] is False
    assert saved_compare["secrets_included"] is False
