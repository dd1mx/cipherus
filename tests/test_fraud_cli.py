from __future__ import annotations

import json

from cipherus import cli
from cipherus.fraud_store import FraudStore
from cipherus.fraud_training import DEFAULT_MODEL_DIR as MODEL_DIR
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.invoice_risk import RiskContext
from invoice_fixtures import NOW, ingest_bytes, signed_json_bytes


def run(capsys, argv):
    code = cli.main(argv)
    return code, json.loads(capsys.readouterr().out)


def build_invoice_store(path, count: int = 2):
    service = InvoiceIntelligence(path, clock=lambda: NOW)
    for index in range(count):
        doc = ingest_bytes(
            signed_json_bytes(
                invoice_id=f"INV-2026-{index + 1:05d}",
                issue_date=f"2026-12-{20 + index:02d}",
                due_date=f"2027-01-{20 + index:02d}",
                amount="0.00021",
                subtotal="0.00019",
                tax="0.00002",
                line_items=[{"description": "Consulting", "amount": "0.00019"}],
            ),
            "history.json",
        )
        service.process_document(doc, now=NOW - 10 * 86_400, risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",)))
    current = ingest_bytes(signed_json_bytes(invoice_id="INV-2027-00001", issue_date="2027-01-12", due_date="2027-01-28"), "current.json")
    processed = service.process_document(
        current, now=NOW, risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",))
    )
    return service, processed


def test_fraud_demo_command(capsys):
    code, payload = run(capsys, ["fraud-demo"])
    assert code == 0 and payload["ok"] is True
    cases = {item["case"]: item for item in payload["cases"]}
    assert set(cases) == {
        "normal_invoice", "unusual_amount", "unexpected_recipient_change", "duplicate_like_invoice",
        "benign_unusual_invoice", "indeterminate_low_history", "policy_integration_escalation",
    }
    assert all(item["ok"] for item in payload["cases"])
    assert cases["normal_invoice"]["policy_decision"] == "ALLOW"
    assert cases["normal_invoice"]["ai_risk"]["risk_level"] == "LOW"
    assert cases["unusual_amount"]["policy_decision"] == "REQUIRE_APPROVAL"
    assert cases["unexpected_recipient_change"]["policy_decision"] == "REQUIRE_APPROVAL"
    assert "UNEXPECTED_RECIPIENT_CHANGE" in cases["unexpected_recipient_change"]["ai_risk"]["reasons"]
    assert cases["duplicate_like_invoice"]["policy_decision"] == "BLOCK"
    assert cases["duplicate_like_invoice"]["ai_risk"]["risk_level"] in ("HIGH", "CRITICAL")
    assert cases["benign_unusual_invoice"]["policy_decision"] == "ALLOW"
    assert cases["benign_unusual_invoice"]["ai_risk"]["risk_level"] == "LOW"
    assert cases["indeterminate_low_history"]["ai_risk"]["status"] == "INDETERMINATE"
    assert "INSUFFICIENT_FEATURE_COVERAGE" in cases["indeterminate_low_history"]["ai_risk"]["reasons"]
    assert cases["indeterminate_low_history"]["ai_risk"]["prediction"] == "INDETERMINATE"
    assert cases["indeterminate_low_history"]["policy_decision"] == "REQUIRE_APPROVAL"
    assert "FRAUD_AI_INDETERMINATE" in cases["indeterminate_low_history"]["policy_reason_codes"]
    escalation = cases["policy_integration_escalation"]
    assert escalation["policy_baseline_without_ai"]["decision"] == "ALLOW"
    assert escalation["policy_with_ai_pure"]["decision"] == "REQUIRE_APPROVAL"
    assert escalation["policy_with_ai_pure"]["required_approvals"] == 2
    assert "FRAUD_AI_HIGH_RISK" in escalation["policy_with_ai_pure"]["reason_codes"]
    assert payload["model"]["model_available"] is True
    assert payload["model"]["model_version"] == "fraud-gbt-v1"
    assert payload["storage"]["fraud_assessments_persisted"] == 7
    assert payload["storage"]["external_ai_calls"] == 0
    assert payload["storage"]["raw_invoice_content_stored"] is False
    assert payload["policy_id"] == "cipherus-treasury" and payload["policy_version"] == 1
    assert len(payload["policy_hash"]) == 64


def test_fraud_demo_with_missing_model_fails_safe(tmp_path, capsys):
    code, payload = run(capsys, ["fraud-demo", "--model-dir", str(tmp_path / "missing-model")])
    assert code == 1 and payload["ok"] is False
    for case in payload["cases"]:
        assert case["ai_risk"]["status"] == "MODEL_UNAVAILABLE"
        assert case["ai_risk"]["prediction"] == "UNAVAILABLE"
        assert case["ai_risk"]["recommended_action"] == "REQUIRE_REVIEW"
        assert case["combined_risk"]["recommended_action"] in ("REQUIRE_REVIEW", "REQUIRE_APPROVAL", "BLOCK")
        assert "FRAUD_AI_MODEL_UNAVAILABLE" in case["policy_reason_codes"]
        assert case["policy_decision"] in ("REQUIRE_APPROVAL", "BLOCK")
        assert case["policy_decision"] != "ALLOW"


def test_fraud_generate_dataset_command(tmp_path, capsys):
    out1 = tmp_path / "ds1"
    code, payload = run(
        capsys, ["fraud", "generate-dataset", "--out", str(out1), "--groups", "6", "--samples-per-group", "10", "--seed", "123"]
    )
    assert code == 0 and payload["ok"] is True
    assert payload["dataset_version"] == "fraud-dataset-v1"
    assert payload["seed"] == 123
    assert len(payload["dataset_sha256"]) == 64
    assert payload["summary"]["samples"] == 60
    assert (out1 / "dataset.json").is_file() and (out1 / "metadata.json").is_file()
    assert payload["synthetic_only"] is True
    out2 = tmp_path / "ds2"
    code2, payload2 = run(
        capsys, ["fraud", "generate-dataset", "--out", str(out2), "--groups", "6", "--samples-per-group", "10", "--seed", "123"]
    )
    assert code2 == 0 and payload2["dataset_sha256"] == payload["dataset_sha256"]
    code3, payload3 = run(
        capsys, ["fraud", "generate-dataset", "--out", str(tmp_path / "ds3"), "--groups", "6", "--samples-per-group", "10", "--seed", "124"]
    )
    assert code3 == 0 and payload3["dataset_sha256"] != payload["dataset_sha256"]
    code4, error = run(capsys, ["fraud", "generate-dataset", "--out", str(tmp_path / "bad"), "--groups", "2"])
    assert code4 == 2 and error["ok"] is False and error["error"]["code"] == "invalid_generation_params"


def test_fraud_train_evaluate_and_model_info_commands(tmp_path, capsys):
    dataset_dir = tmp_path / "dataset"
    model_dir = tmp_path / "model"
    registry_db = tmp_path / "fraud.sqlite3"
    code, generated = run(
        capsys, ["fraud", "generate-dataset", "--out", str(dataset_dir), "--groups", "8", "--samples-per-group", "12", "--seed", "77"]
    )
    assert code == 0
    code, trained = run(
        capsys,
        [
            "fraud", "train", "--dataset", str(dataset_dir), "--out", str(model_dir),
            "--backend", "gradient_boosted_trees", "--now", str(NOW), "--registry-db", str(registry_db),
        ],
    )
    assert code == 0 and trained["ok"] is True
    assert trained["model_version"] == "fraud-gbt-v1" and trained["backend"] == "gradient_boosted_trees"
    assert len(trained["artifact_sha256"]) == 64
    assert trained["test_split_used_for_selection"] is False
    assert trained["registered_in_store"] is True
    assert (model_dir / "fraud-gbt-v1.json").is_file()
    assert (model_dir / "fraud-gbt-v1.meta.json").is_file()
    assert (model_dir / "latest.json").is_file()
    assert set(trained["validation"]) >= {"precision", "recall", "f1", "false_positive_rate", "pr_auc", "confusion_matrix"}
    assert len(trained["backend_comparison"]) == 1
    assert trained["dataset_hash"] == generated["dataset_sha256"]
    assert trained["feature_schema_version"] == "fraud-features-v1"
    assert 0.2 <= trained["thresholds"]["medium"] <= 0.85
    registry = FraudStore(registry_db)
    assert registry.get_model("fraud-gbt-v1")["artifact_sha256"] == trained["artifact_sha256"]

    # Reproducible second training in another directory with the same fixed timestamp.
    model_dir2 = tmp_path / "model2"
    code, trained2 = run(
        capsys, ["fraud", "train", "--dataset", str(dataset_dir), "--out", str(model_dir2), "--backend", "gradient_boosted_trees", "--now", str(NOW)]
    )
    assert code == 0 and trained2["artifact_sha256"] == trained["artifact_sha256"]

    # Auto backend comparison includes both backends.
    code, auto = run(
        capsys, ["fraud", "train", "--dataset", str(dataset_dir), "--out", str(tmp_path / "model-auto"), "--backend", "auto", "--now", str(NOW)]
    )
    assert code == 0 and len(auto["backend_comparison"]) == 2
    assert auto["backend"] in ("gradient_boosted_trees", "logistic_regression")

    # model-info before evaluation has no evaluation summary.
    code, info = run(capsys, ["fraud", "model-info", "--model-dir", str(model_dir), "--registry-db", str(registry_db)])
    assert code == 0 and info["ok"] is True
    assert info["model_version"] == "fraud-gbt-v1" and info["artifact_sha256"] == trained["artifact_sha256"]
    assert info["evaluation_summary"] is None
    assert info["registered_in_store"]["artifact_sha256"] == trained["artifact_sha256"]

    # Evaluate on the untouched test split; writes evaluation.json.
    code, evaluation = run(capsys, ["fraud", "evaluate", "--dataset", str(dataset_dir), "--model-dir", str(model_dir)])
    assert code == 0 and evaluation["ok"] is True
    assert evaluation["split"] == "test" and evaluation["untouched_test_split"] is True
    assert evaluation["synthetic_only"] is True
    assert evaluation["model_version"] == "fraud-gbt-v1"
    assert evaluation["dataset_sha256"] == generated["dataset_sha256"]
    assert evaluation["metrics"]["samples"] > 0
    assert "confusion_matrix" in evaluation["metrics"] and "per_class" in evaluation["metrics"]
    assert evaluation["report_path"] == str(model_dir / "evaluation.json")
    assert (model_dir / "evaluation.json").is_file()
    assert "do not prove real-world" in evaluation["note"]

    code, info2 = run(capsys, ["fraud", "model-info", "--model-dir", str(model_dir)])
    assert code == 0 and info2["evaluation_summary"]["model_version"] == "fraud-gbt-v1"
    assert info2["evaluation_summary"]["split"] == "test"
    assert info2["evaluation_summary"]["f1"] == evaluation["metrics"]["f1"]


def test_fraud_train_and_evaluate_errors(tmp_path, capsys):
    code, payload = run(capsys, ["fraud", "train", "--dataset", str(tmp_path / "missing"), "--out", str(tmp_path / "m"), "--now", str(NOW)])
    assert code == 2 and payload["error"]["code"] == "dataset_not_found"
    code, payload = run(capsys, ["fraud", "evaluate", "--dataset", str(tmp_path / "missing"), "--model-dir", str(tmp_path / "missing")])
    assert code == 2 and payload["error"]["code"] == "model_not_found"
    code, payload = run(capsys, ["fraud", "model-info", "--model-dir", str(tmp_path / "missing")])
    assert code == 2 and payload["error"]["code"] == "model_not_found"
    code, payload = run(capsys, ["fraud", "model-info", "--model-dir", str(tmp_path / "missing"), "--model-version", "../escape"])
    assert code == 2 and payload["error"]["code"] == "invalid_model_version"

    # Tampered artifact is rejected at evaluation time (hash verification).
    dataset_dir = tmp_path / "dataset"
    model_dir = tmp_path / "model"
    run(capsys, ["fraud", "generate-dataset", "--out", str(dataset_dir), "--groups", "6", "--samples-per-group", "10", "--seed", "5"])
    code, _ = run(capsys, ["fraud", "train", "--dataset", str(dataset_dir), "--out", str(model_dir), "--backend", "logistic_regression", "--now", str(NOW)])
    assert code == 0
    artifact_path = model_dir / "fraud-logreg-v1.json"
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    artifact["payload"]["bias"] = 999.0
    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")
    code, payload = run(capsys, ["fraud", "evaluate", "--dataset", str(dataset_dir), "--model-dir", str(model_dir)])
    assert code == 2 and payload["error"]["code"] == "model_artifact_hash_mismatch"


def test_fraud_inspect_command(tmp_path, capsys):
    invoice_db = tmp_path / "invoices.sqlite3"
    service, processed = build_invoice_store(invoice_db)
    assert service.store.count() == 3
    fraud_db = tmp_path / "fraud.sqlite3"
    code, payload = run(
        capsys,
        [
            "fraud", "inspect", "INV-2027-00001", "--db", str(invoice_db), "--fraud-db", str(fraud_db),
            "--now", str(NOW), "--trusted-issuer", "Acme Ltd",
        ],
    )
    assert code == 0 and payload["ok"] is True
    assert payload["invoice_id"] == "INV-2027-00001"
    assert payload["invoice_record_id"] == processed.record_id
    assert payload["history_entries"] == 2
    assessment = payload["assessment"]
    assert assessment["ai_risk"]["status"] == "ASSESSED"
    assert assessment["ai_risk"]["model_version"] == "fraud-gbt-v1"
    assert assessment["ai_risk"]["score_is_probability"] is False
    assert assessment["deterministic_risk"]["risk_level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert assessment["combined_risk"]["risk_level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert assessment["policy_contexts"]["fraud"]["status"] == "ASSESSED"
    assert payload["fraud_assessment_id"].startswith("fa_")
    store = FraudStore(fraud_db)
    assert store.count() == 1
    stored = store.require_assessment(payload["fraud_assessment_id"])
    assert stored["invoice_record_id"] == processed.record_id
    assert stored["model_version"] == "fraud-gbt-v1"
    assert store.get_model("fraud-gbt-v1") is not None

    # Lookup by record ID also works.
    code, by_record = run(capsys, ["fraud", "inspect", processed.record_id, "--db", str(invoice_db), "--now", str(NOW)])
    assert code == 0 and by_record["invoice_record_id"] == processed.record_id
    assert by_record["history_entries"] == 2

    # Missing model directory -> MODEL_UNAVAILABLE fail-safe (no persistence error).
    code, missing_model = run(
        capsys,
        ["fraud", "inspect", "INV-2027-00001", "--db", str(invoice_db), "--model-dir", str(tmp_path / "no-model"), "--now", str(NOW)],
    )
    assert code == 0 and missing_model["ok"] is True
    ai = missing_model["assessment"]["ai_risk"]
    assert ai["status"] == "MODEL_UNAVAILABLE" and ai["recommended_action"] == "REQUIRE_REVIEW"
    assert missing_model["assessment"]["policy_contexts"]["fraud"]["recommended_action"] == "REQUIRE_REVIEW"


def test_fraud_inspect_errors(tmp_path, capsys):
    invoice_db = tmp_path / "invoices.sqlite3"
    build_invoice_store(invoice_db)
    code, payload = run(capsys, ["fraud", "inspect", "INV-2027-00001", "--db", str(tmp_path / "missing.sqlite3")])
    assert code == 2 and payload["error"]["code"] == "db_not_found"
    code, payload = run(capsys, ["fraud", "inspect", "INV-DOES-NOT-EXIST", "--db", str(invoice_db), "--now", str(NOW)])
    assert code == 2 and payload["error"]["code"] == "record_not_found"
