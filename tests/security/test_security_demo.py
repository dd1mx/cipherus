"""Milestone 007: security-demo CLI contract and fail behavior."""

from __future__ import annotations

import json

from cipherus import cli
from cipherus import security_lab


def test_security_demo_cli_reports_eleven_explicit_passes(capsys):
    code = cli.main(["security-demo"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 0 and payload["ok"] is True
    assert payload["demo"] == "security-audit-fault-injection"
    assert payload["security_level"] == "software_encrypted_local"
    assert payload["hardware_backed"] is False
    assert payload["passed"] == 11 and payload["failed"] == 0 and payload["total"] == 11
    assert [item["scenario"] for item in payload["scenarios"]] == list(security_lab.SCENARIO_NAMES)
    assert all(item["status"] == "PASS" and item["passed"] is True for item in payload["scenarios"])
    # Evidence strings are parseable JSON and contain no canary secrets.
    for item in payload["scenarios"]:
        json.loads(item["evidence"])
        assert security_lab.CANARY_PASSPHRASE not in out
        assert security_lab.CANARY_MESSAGE not in out
        assert "private_key" not in out.lower()


def test_security_demo_exits_nonzero_on_any_scenario_failure(capsys, monkeypatch):
    def broken(_root):
        raise AssertionError(f"injected failure {security_lab.CANARY_PASSPHRASE}")

    monkeypatch.setitem(security_lab._SCENARIOS, "ambiguous_broadcast", broken)
    result = security_lab.run_security_demo()
    assert result["ok"] is False and result["failed"] == 1 and result["passed"] == 10
    failed = [item for item in result["scenarios"] if not item["passed"]]
    assert len(failed) == 1 and failed[0]["status"] == "FAIL" and failed[0]["scenario"] == "ambiguous_broadcast"
    # Even failure diagnostics redact canary secrets.
    assert security_lab.CANARY_PASSPHRASE not in failed[0]["evidence"]
    assert "[REDACTED]" in failed[0]["evidence"]

    monkeypatch.setattr(security_lab, "run_security_demo", lambda: result)
    assert cli.main(["security-demo"]) == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["ok"] is False and payload["failed"] == 1


def test_security_bench_cli_returns_measured_results(capsys):
    code = cli.main(["security-bench"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0 and payload["ok"] is True
    results = payload["results"]
    for section in ("approval_crypto", "policy_engine", "payment_state_machine", "kms_signing", "invoice_pipeline", "fraud_scoring"):
        assert section in results
    for value in results.values():
        for entry in value.values():
            assert entry["ops_per_second"] is not None and entry["ops_per_second"] > 0
            assert entry["iterations"] >= 1
