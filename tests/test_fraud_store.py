from __future__ import annotations

import json
import sqlite3

import pytest

from cipherus.fraud_intelligence import (
    STATUS_ASSESSED,
    FraudIntelligence,
    fuse_assessment,
    persist_assessment,
)
from cipherus.fraud_store import FRAUD_PROCESSING_VERSION, FraudStore, FraudStoreError
from cipherus.fraud_training import DEFAULT_MODEL_DIR
from cipherus.invoice_risk import RiskAssessment
from fraud_fixtures import NOW, make_context

HASH_A = "a" * 64
HASH_B = "b" * 64


def base_assessment(**overrides):
    fields = dict(
        feature_schema_version="fraud-features-v1",
        model_version="fraud-gbt-v1",
        model_artifact_hash=HASH_A,
        status="ASSESSED",
        prediction="SUSPICIOUS",
        risk_score=72,
        risk_level="HIGH",
        recommended_action="REQUIRE_APPROVAL",
        combined_risk_level="HIGH",
        combined_risk_score=77,
        reason_codes=["AMOUNT_DEVIATION", "UNEXPECTED_RECIPIENT_CHANGE"],
        explanation="Synthetic explanation for tests",
        contributions={"amount_log_minor": 0.42, "recipient_new_for_issuer": 1.1},
        features={"amount_log_minor": 10.0, "issuer_trusted": None},
        feature_coverage=0.94,
        confidence="MEDIUM",
        dataset_version="fraud-dataset-v1",
        dataset_hash=HASH_B,
        deterministic={"risk_level": "LOW", "risk_score": 0},
        ai={"status": "ASSESSED", "risk_level": "HIGH"},
        combined={"risk_level": "HIGH", "score_is_probability": False},
        policy_contexts={"fraud": {"combined_risk_level": "HIGH"}},
        invoice_record_id="inv_record_1",
        intent_id="pi_intent_1",
        created_at=NOW,
    )
    fields.update(overrides)
    return fields


def model_metadata(**overrides):
    fields = dict(
        model_version="fraud-gbt-v1",
        backend="gradient_boosted_trees",
        artifact_format="cipherus-fraud-model-artifact-v1",
        artifact_file="fraud-gbt-v1.json",
        artifact_sha256=HASH_A,
        feature_schema_version="fraud-features-v1",
        feature_schema_hash=HASH_B,
        dataset_version="fraud-dataset-v1",
        dataset_hash=HASH_B,
        training_config={"backend": "gradient_boosted_trees"},
        validation_metrics={"f1": 0.9},
        created_at=NOW,
    )
    fields.update(overrides)
    return fields


def test_store_creates_schema_and_persists_full_assessment(tmp_path):
    store = FraudStore(tmp_path / "fraud.sqlite3")
    assert store.count() == 0
    record = store.insert_assessment(**base_assessment())
    assert record["assessment_id"].startswith("fa_")
    assert record["feature_schema_version"] == "fraud-features-v1"
    assert record["model_version"] == "fraud-gbt-v1"
    assert record["model_artifact_hash"] == HASH_A
    assert record["dataset_version"] == "fraud-dataset-v1" and record["dataset_hash"] == HASH_B
    assert record["status"] == "ASSESSED" and record["prediction"] == "SUSPICIOUS"
    assert record["risk_score"] == 72 and record["risk_level"] == "HIGH"
    assert record["recommended_action"] == "REQUIRE_APPROVAL"
    assert record["combined_risk_level"] == "HIGH" and record["combined_risk_score"] == 77
    assert record["reason_codes"] == ["AMOUNT_DEVIATION", "UNEXPECTED_RECIPIENT_CHANGE"]
    assert record["contributions"] == {"amount_log_minor": 0.42, "recipient_new_for_issuer": 1.1}
    assert record["features"] == {"amount_log_minor": 10.0, "issuer_trusted": None}
    assert record["feature_coverage"] == 0.94 and record["confidence"] == "MEDIUM"
    assert record["deterministic"] == {"risk_level": "LOW", "risk_score": 0}
    assert record["ai"] == {"status": "ASSESSED", "risk_level": "HIGH"}
    assert record["combined"] == {"risk_level": "HIGH", "score_is_probability": False}
    assert record["policy_contexts"] == {"fraud": {"combined_risk_level": "HIGH"}}
    assert record["invoice_record_id"] == "inv_record_1" and record["intent_id"] == "pi_intent_1"
    assert record["processing_version"] == FRAUD_PROCESSING_VERSION
    assert record["created_at"] == NOW
    assert store.count() == 1

    fetched = store.get_assessment(record["assessment_id"])
    assert fetched == record
    assert store.require_assessment(record["assessment_id"]) == record
    assert store.list_assessments() == [record]
    # Persistence survives reopening the SQLite file.
    reopened = FraudStore(tmp_path / "fraud.sqlite3")
    assert reopened.require_assessment(record["assessment_id"]) == record
    # No raw invoice content or secrets are stored in the record.
    raw = (tmp_path / "fraud.sqlite3").read_bytes()
    assert b"BEGIN PRIVATE KEY" not in raw and b"seed" not in raw.lower()


def test_store_assessment_validation_and_conflicts(tmp_path):
    store = FraudStore(tmp_path / "fraud.sqlite3")
    invalid_variants = [
        dict(model_version=""),
        dict(feature_schema_version=""),
        dict(model_artifact_hash=""),
        dict(status=""),
        dict(prediction=""),
        dict(risk_level=""),
        dict(recommended_action=""),
        dict(explanation=""),
        dict(processing_version=""),
        dict(risk_score=101),
        dict(risk_score=-1),
        dict(risk_score=True),
        dict(risk_score=1.5),
        dict(combined_risk_score=200),
        dict(feature_coverage=1.5),
        dict(feature_coverage=True),
        dict(reason_codes="AMOUNT_DEVIATION"),
        dict(created_at=-1),
        dict(intent_id=123),
        dict(invoice_record_id=5),
        dict(confidence=7),
        dict(dataset_version=9),
    ]
    for overrides in invalid_variants:
        with pytest.raises(FraudStoreError) as exc:
            store.insert_assessment(**base_assessment(**overrides))
        assert exc.value.code == "invalid_assessment", overrides
    assert store.count() == 0
    # Optional fields may be omitted / None.
    minimal = base_assessment(
        risk_score=None, combined_risk_level=None, combined_risk_score=None, invoice_record_id=None, intent_id=None,
        dataset_version=None, dataset_hash=None, feature_coverage=None, confidence=None, deterministic=None,
        ai=None, combined=None, policy_contexts=None,
    )
    record = store.insert_assessment(**minimal)
    assert record["risk_score"] is None and record["intent_id"] is None and record["deterministic"] is None
    # Duplicate assessment_id is rejected.
    with pytest.raises(FraudStoreError) as exc:
        store.insert_assessment(**base_assessment(assessment_id=record["assessment_id"]))
    assert exc.value.code == "assessment_conflict"
    with pytest.raises(FraudStoreError) as exc:
        store.insert_assessment(**base_assessment(assessment_id=""))
    assert exc.value.code == "invalid_assessment"


def test_get_require_list_filters_and_errors(tmp_path):
    store = FraudStore(tmp_path / "fraud.sqlite3")
    first = store.insert_assessment(**base_assessment(invoice_record_id="inv_1", intent_id="pi_1", created_at=NOW))
    second = store.insert_assessment(**base_assessment(invoice_record_id="inv_1", intent_id="pi_2", created_at=NOW + 5))
    third = store.insert_assessment(**base_assessment(invoice_record_id="inv_2", intent_id="pi_2", created_at=NOW + 10))
    assert [r["assessment_id"] for r in store.list_assessments(invoice_record_id="inv_1")] == [first["assessment_id"], second["assessment_id"]]
    assert [r["assessment_id"] for r in store.list_assessments(intent_id="pi_2")] == [second["assessment_id"], third["assessment_id"]]
    assert [r["assessment_id"] for r in store.list_assessments(invoice_record_id="inv_1", intent_id="pi_2")] == [second["assessment_id"]]
    assert [r["assessment_id"] for r in store.list_assessments(limit=2)] == [first["assessment_id"], second["assessment_id"]]
    with pytest.raises(FraudStoreError) as exc:
        store.list_assessments(limit=0)
    assert exc.value.code == "invalid_limit"
    assert store.get_assessment("fa_missing") is None
    with pytest.raises(FraudStoreError) as exc:
        store.require_assessment("fa_missing")
    assert exc.value.code == "assessment_not_found"
    with pytest.raises(FraudStoreError) as exc:
        store.get_assessment("")
    assert exc.value.code == "invalid_assessment_id"


def test_assessments_are_append_only_in_sqlite(tmp_path):
    db = tmp_path / "fraud.sqlite3"
    store = FraudStore(db)
    record = store.insert_assessment(**base_assessment())
    conn = sqlite3.connect(str(db))
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE fraud_assessments SET explanation = 'tampered' WHERE assessment_id = ?", (record["assessment_id"],))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM fraud_assessments WHERE assessment_id = ?", (record["assessment_id"],))
    finally:
        conn.close()
    assert store.require_assessment(record["assessment_id"])["explanation"] == "Synthetic explanation for tests"


def test_model_registry_register_get_list_and_conflict(tmp_path):
    db = tmp_path / "fraud.sqlite3"
    store = FraudStore(db)
    first = store.register_model(model_metadata(), registered_at=NOW)
    assert first["model_version"] == "fraud-gbt-v1"
    assert first["artifact_sha256"] == HASH_A
    assert first["training_config"] == {"backend": "gradient_boosted_trees"}
    assert first["validation_metrics"] == {"f1": 0.9}
    assert first["registered_at"] == NOW and first["created_at"] == NOW
    # Idempotent for the same version and hash.
    assert store.register_model(model_metadata(), registered_at=NOW + 5) == first
    # Conflict for the same version with a different hash.
    with pytest.raises(FraudStoreError) as exc:
        store.register_model(model_metadata(artifact_sha256=HASH_B))
    assert exc.value.code == "model_version_conflict"
    second = store.register_model(model_metadata(model_version="fraud-gbt-v2", artifact_sha256=HASH_B), registered_at=NOW + 10)
    assert second["model_version"] == "fraud-gbt-v2"
    assert [m["model_version"] for m in store.list_models()] == ["fraud-gbt-v1", "fraud-gbt-v2"]
    assert store.get_model("fraud-gbt-v1") == first
    assert store.get_model("missing") is None

    conn = sqlite3.connect(str(db))
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE fraud_models SET backend = 'tampered' WHERE model_version = 'fraud-gbt-v1'")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM fraud_models WHERE model_version = 'fraud-gbt-v1'")
    finally:
        conn.close()


def test_model_registry_validation(tmp_path):
    store = FraudStore(tmp_path / "fraud.sqlite3")
    for overrides in (
        dict(model_version=""), dict(artifact_sha256=""), dict(artifact_sha256="xyz"), dict(artifact_sha256="A" * 64),
        dict(feature_schema_version=""), dict(feature_schema_hash=""), dict(registered_at=-1),
    ):
        metadata = model_metadata(**{k: v for k, v in overrides.items() if k != "registered_at"})
        kwargs = {"registered_at": overrides["registered_at"]} if "registered_at" in overrides else {}
        with pytest.raises(FraudStoreError) as exc:
            store.register_model(metadata, **kwargs)
        assert exc.value.code == "invalid_model_metadata", overrides
    with pytest.raises(FraudStoreError) as exc:
        store.register_model("not metadata")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_model_metadata"
    assert store.list_models() == []


def test_model_update_does_not_overwrite_historical_assessments(tmp_path):
    db = tmp_path / "fraud.sqlite3"
    store = FraudStore(db)
    store.register_model(model_metadata(), registered_at=NOW)
    record_v1 = store.insert_assessment(**base_assessment(model_version="fraud-gbt-v1", model_artifact_hash=HASH_A, created_at=NOW))
    store.register_model(model_metadata(model_version="fraud-gbt-v2", artifact_sha256=HASH_B), registered_at=NOW + 10)
    record_v2 = store.insert_assessment(
        **base_assessment(
            model_version="fraud-gbt-v2", model_artifact_hash=HASH_B, status="INDETERMINATE",
            prediction="INDETERMINATE", risk_score=None, risk_level="UNKNOWN", recommended_action="REQUIRE_REVIEW",
            combined_risk_level="MEDIUM", combined_risk_score=20, created_at=NOW + 11,
        )
    )
    old = store.require_assessment(record_v1["assessment_id"])
    new = store.require_assessment(record_v2["assessment_id"])
    assert old["model_version"] == "fraud-gbt-v1" and old["model_artifact_hash"] == HASH_A
    assert old["risk_score"] == 72 and old["status"] == "ASSESSED"
    assert new["model_version"] == "fraud-gbt-v2" and new["model_artifact_hash"] == HASH_B
    assert new["status"] == "INDETERMINATE" and new["risk_score"] is None and new["recommended_action"] == "REQUIRE_REVIEW"
    assert [m["model_version"] for m in store.list_models()] == ["fraud-gbt-v1", "fraud-gbt-v2"]


def test_persist_assessment_helper_writes_combined_report(tmp_path):
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    ai = intelligence.assess_features(make_context(), now=NOW)
    assert ai.status == STATUS_ASSESSED
    deterministic = RiskAssessment(
        risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(),
        verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED",
        recommended_action="PROCEED_UNDER_TREASURY_POLICY",
    )
    combined = fuse_assessment(deterministic, ai)
    store = FraudStore(tmp_path / "fraud.sqlite3")
    record = persist_assessment(
        store, combined, invoice_record_id="inv_record_42", intent_id="pi_intent_42", created_at=NOW
    )
    assert record["invoice_record_id"] == "inv_record_42" and record["intent_id"] == "pi_intent_42"
    assert record["feature_schema_version"] == ai.feature_schema_version
    assert record["model_version"] == ai.model_version
    assert record["model_artifact_hash"] == ai.model_artifact_hash
    assert record["dataset_version"] == ai.dataset_version and record["dataset_hash"] == ai.dataset_hash
    assert record["status"] == ai.status and record["prediction"] == ai.prediction
    assert record["risk_score"] == ai.risk_score and record["risk_level"] == ai.risk_level
    assert record["recommended_action"] == combined.recommended_action
    assert record["combined_risk_level"] == combined.combined_risk_level
    assert record["combined_risk_score"] == combined.combined_risk_score
    assert record["reason_codes"] == list(combined.reason_codes)
    assert record["explanation"] == combined.explanation
    assert record["deterministic"]["risk_level"] == "LOW"
    assert record["ai"]["status"] == "ASSESSED" and record["ai"]["score_is_probability"] is False
    assert record["combined"]["method"] == combined.fusion_method
    assert record["combined"]["score_is_probability"] is False
    assert record["policy_contexts"]["fraud"]["combined_risk_level"] == combined.combined_risk_level
    assert record["policy_contexts"]["invoice"]["risk_level"] == "LOW"
    assert record["processing_version"] == FRAUD_PROCESSING_VERSION
    # Stored JSON fields survive round-trip.
    json.dumps(record, allow_nan=False)
    with pytest.raises(TypeError):
        persist_assessment("not store", combined)
    with pytest.raises(TypeError):
        persist_assessment(store, "not assessment")


def test_persist_assessment_fail_safe_status_is_preserved(tmp_path):
    intelligence = FraudIntelligence(model_dir=tmp_path / "missing-model", clock=lambda: NOW)
    ai = intelligence.assess_features(make_context(), now=NOW)
    assert ai.status == "MODEL_UNAVAILABLE"
    deterministic = RiskAssessment(
        risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(),
        verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED",
        recommended_action="PROCEED_UNDER_TREASURY_POLICY",
    )
    combined = fuse_assessment(deterministic, ai)
    store = FraudStore(tmp_path / "fraud.sqlite3")
    record = persist_assessment(store, combined, created_at=NOW)
    assert record["status"] == "MODEL_UNAVAILABLE"
    assert record["model_version"] == "unavailable"
    assert record["model_artifact_hash"] == "unavailable"
    assert record["risk_level"] == "UNKNOWN" and record["risk_score"] is None
    assert record["recommended_action"] == "REQUIRE_REVIEW"
    assert record["combined_risk_level"] == "MEDIUM" and record["combined_risk_score"] == 20
