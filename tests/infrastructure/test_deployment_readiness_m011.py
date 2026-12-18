"""Milestone 011: evidence-based deployment readiness statuses and fail-closed validation."""

from __future__ import annotations

import json

import pytest

from cipherus import cli
from cipherus.deployment_profile import (
    DEPLOYMENT_EVIDENCE_SCHEMA,
    MANDATORY_READINESS_FIELDS,
    build_deployment_report,
    compute_readiness_statuses,
    load_deployment_evidence,
    validate_deployment_evidence,
)
from cipherus.security_runtime import SecurityProfileError
from infrastructure.m009_helpers import hardened_environment, stop_runtime
from infrastructure.helpers import NOW


def _evidence(**overrides):
    data = {
        "evidence_schema": DEPLOYMENT_EVIDENCE_SCHEMA,
        "generated_at": NOW,
        "milestone": "M011",
        "external_anchor_deployed": False,
        "external_anchor_immutable": False,
        "independent_verification_passed": False,
        "external_alerting_deployed": False,
        "external_alert_delivery_verified": False,
        "persistent_supervisor_installed": False,
        "external_rollback_drill_passed": False,
        "hardware_backed_kms": False,
        "blocked": ["blocked_external_infrastructure"],
        "details": {"milestone_status": "PARTIALLY_COMPLETE"},
        "secrets_included": False,
    }
    data.update(overrides)
    return data


def _all_mandatory_true():
    return _evidence(**{name: True for name in MANDATORY_READINESS_FIELDS})


def test_readiness_without_evidence_is_explicitly_partial_and_never_claims_hardware(tmp_path):
    readiness = compute_readiness_statuses(None)
    for name in MANDATORY_READINESS_FIELDS:
        assert readiness[name] is False
        assert name in readiness["missing_requirements"]
    assert readiness["hardware_backed_kms"] is False
    assert readiness["milestone_status"] == "PARTIALLY_COMPLETE"
    assert readiness["complete_for_m011"] is False and readiness["production_ready"] is False
    assert readiness["evidence_configured"] is False
    assert "deployment_evidence_not_configured" in readiness["blocked"]


def test_valid_evidence_statuses_and_cli_exit_codes(tmp_path, capsys):
    partial = _evidence()
    assert validate_deployment_evidence(partial) == partial
    path = tmp_path / "deployment-readiness.json"
    path.write_text(json.dumps(partial), encoding="utf-8")
    loaded = load_deployment_evidence(path)
    readiness = compute_readiness_statuses(loaded, evidence_source=str(path))
    assert readiness["milestone_status"] == "PARTIALLY_COMPLETE"
    assert all(readiness[name] is False for name in MANDATORY_READINESS_FIELDS)
    assert readiness["blocked"] == ["blocked_external_infrastructure"]
    code = cli.main(["deployment-readiness", "--evidence-file", str(path)])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and out["ok"] is True and out["milestone_status"] == "PARTIALLY_COMPLETE"
    assert out["deployment_readiness"]["hardware_backed_kms"] is False
    assert out["production_ready"] is False and out["secrets_included"] is False
    # Evidence-based all-mandatory-true -> COMPLETE for M011 scope; hardware KMS still false, never production-ready.
    complete = _all_mandatory_true()
    complete_path = tmp_path / "complete.json"
    complete_path.write_text(json.dumps(complete), encoding="utf-8")
    code2 = cli.main(["deployment-readiness", "--evidence-file", str(complete_path)])
    out2 = json.loads(capsys.readouterr().out)
    assert code2 == 0 and out2["milestone_status"] == "COMPLETE" and out2["complete_for_m011"] is True
    assert out2["deployment_readiness"]["missing_requirements"] == []
    assert out2["deployment_readiness"]["hardware_backed_kms"] is False
    assert out2["production_ready"] is False


def test_evidence_validation_rejects_hardware_claims_secrets_and_malformed(tmp_path, capsys):
    with pytest.raises(SecurityProfileError) as exc:
        validate_deployment_evidence(_evidence(hardware_backed_kms=True))
    assert exc.value.code == "invalid_deployment_evidence"
    with pytest.raises(SecurityProfileError) as exc2:
        validate_deployment_evidence(_evidence(secrets_included=True))
    assert exc2.value.code == "invalid_deployment_evidence"
    bad = _evidence()
    del bad["external_anchor_deployed"]
    with pytest.raises(SecurityProfileError):
        validate_deployment_evidence(bad)
    with pytest.raises(SecurityProfileError):
        validate_deployment_evidence(_evidence(external_anchor_deployed="yes"))
    with pytest.raises(SecurityProfileError):
        validate_deployment_evidence(_evidence(unknown_field=True))
    with pytest.raises(SecurityProfileError):
        validate_deployment_evidence(_evidence(blocked="not-a-list"))
    with pytest.raises(SecurityProfileError):
        validate_deployment_evidence({**_evidence(), "evidence_schema": "wrong"})
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(_evidence(hardware_backed_kms=True)), encoding="utf-8")
    code = cli.main(["deployment-readiness", "--evidence-file", str(path)])
    out = json.loads(capsys.readouterr().out)
    assert code == 8 and out["ok"] is False and out["error"]["code"] == "invalid_deployment_evidence"


def test_deployment_report_uses_evidence_not_runtime_or_config_intent(tmp_path):
    ctx = hardened_environment(tmp_path / "hardened")
    try:
        runtime = ctx["runtime"]
        # No evidence: loopback/fake test runtime must never produce external deployment claims.
        report_none = build_deployment_report(runtime, {}, now=NOW + 100)
        for name in MANDATORY_READINESS_FIELDS:
            assert report_none[name] is False
        assert report_none["hardware_backed_kms"] is False
        assert report_none["milestone_status"] == "PARTIALLY_COMPLETE"
        assert report_none["production_ready"] is False
        assert report_none["deployment_checks"]["independent_verification"] is False
        # Evidence file resolved relative to base_dir, all false -> statuses remain false and partial.
        partial_path = tmp_path / "evidence-partial.json"
        partial_path.write_text(json.dumps(_evidence()), encoding="utf-8")
        report_partial = build_deployment_report(runtime, {"deployment_evidence_file": "evidence-partial.json"}, now=NOW + 100, base_dir=tmp_path)
        assert report_partial["external_anchor_deployed"] is False
        assert report_partial["external_anchor_immutable"] is False
        assert report_partial["independent_verification_passed"] is False
        assert report_partial["external_alerting_deployed"] is False
        assert report_partial["external_alerting_deployed_flag"] is False
        assert report_partial["external_alert_delivery_verified"] is False
        assert report_partial["persistent_supervisor_installed"] is False
        assert report_partial["external_rollback_drill_passed"] is False
        assert report_partial["hardware_backed_kms"] is False
        assert report_partial["milestone_status"] == "PARTIALLY_COMPLETE"
        assert report_partial["deployment_readiness"]["evidence_source"] == str(partial_path)
        # Conflicting evidence claiming external anchor while runtime/config is local/fake/non-remote fails closed.
        all_true_path = tmp_path / "evidence-all-true.json"
        all_true_path.write_text(json.dumps(_all_mandatory_true()), encoding="utf-8")
        report_conflict = build_deployment_report(runtime, {"deployment_evidence_file": "evidence-all-true.json"}, now=NOW + 100, base_dir=tmp_path)
        assert report_conflict["external_anchor_deployed"] is False
        assert report_conflict["external_anchor_immutable"] is False
        assert report_conflict["independent_verification_passed"] is False
        assert report_conflict["milestone_status"] == "PARTIALLY_COMPLETE"
        assert report_conflict["complete_for_m011"] is False
        assert "external_anchor_deployed_evidence_conflicts_with_non_external_or_non_hardened_runtime" in report_conflict["evidence_conflicts"]
        # Non-anchor evidence (alert/supervisor/drill) may be true independently of the test runtime scope.
        assert report_conflict["external_alerting_deployed_flag"] is True
        assert report_conflict["persistent_supervisor_installed"] is True
        assert report_conflict["external_rollback_drill_passed"] is True
        assert report_conflict["hardware_backed_kms"] is False
    finally:
        stop_runtime(ctx)


def test_repository_m011_readiness_evidence_is_honestly_partial():
    from pathlib import Path

    path = Path("evidence/deployment-readiness-m011.json")
    assert path.exists()
    evidence = load_deployment_evidence(path)
    readiness = compute_readiness_statuses(evidence, evidence_source=str(path))
    assert readiness["external_anchor_deployed"] is False
    assert readiness["external_anchor_immutable"] is False
    assert readiness["independent_verification_passed"] is False
    assert readiness["external_alerting_deployed"] is False
    assert readiness["external_alert_delivery_verified"] is False
    assert readiness["persistent_supervisor_installed"] is False
    assert readiness["external_rollback_drill_passed"] is False
    assert readiness["hardware_backed_kms"] is False
    assert readiness["milestone_status"] == "PARTIALLY_COMPLETE"
    assert readiness["complete_for_m011"] is False and readiness["production_ready"] is False
