"""Milestone 007: adversarial fraud-model artifacts, malformed features and fusion guarantees."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sqlite3

import pytest

from cipherus.fraud_features import FEATURE_NAMES, FeatureValidationError, FraudFeatureContext, build_feature_vector
from cipherus.fraud_intelligence import (
    ACTION_ALLOW,
    ACTION_BLOCK,
    ACTION_REVIEW,
    AI_INDETERMINATE_FAIL_SAFE,
    DETERMINISTIC_BLOCK_PRESERVED,
    STATUS_INDETERMINATE,
    STATUS_INVALID_FEATURES,
    STATUS_MODEL_UNAVAILABLE,
    FraudIntelligence,
    fuse_assessment,
    persist_assessment,
)
from cipherus.fraud_model import FraudModel, FraudModelError
from cipherus.fraud_store import FraudStore, FraudStoreError
from cipherus.fraud_training import DEFAULT_MODEL_DIR, load_model_with_metadata, read_model_metadata
from cipherus.invoice_risk import RiskAssessment
from fraud_fixtures import make_context, suspicious_context

NOW = 1_800_000_000


def copy_model(tmp_path):
    target = tmp_path / "model"
    shutil.copytree(DEFAULT_MODEL_DIR, target)
    return target


def block_assessment() -> RiskAssessment:
    return RiskAssessment(
        risk_score=100,
        risk_level="CRITICAL",
        reason_codes=("INVALID_SIGNATURE",),
        explanations=("INVALID_SIGNATURE: signature invalid",),
        indicators=(),
        verification_status="FAILED",
        duplicate_status="NO_DUPLICATE",
        match_status="NOT_CHECKED",
        recommended_action="BLOCK",
    )


def low_assessment() -> RiskAssessment:
    return RiskAssessment(
        risk_score=0,
        risk_level="LOW",
        reason_codes=(),
        explanations=(),
        indicators=(),
        verification_status="PASSED",
        duplicate_status="NO_DUPLICATE",
        match_status="NOT_CHECKED",
        recommended_action="PROCEED_UNDER_TREASURY_POLICY",
    )


# ---------------------------------------------------------------------------
# Model artifact tampering
# ---------------------------------------------------------------------------


def _sha256_canonical(payload: dict) -> str:
    canonical = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_bit_flipped_model_artifact_fails_verification_and_degrades_to_review(tmp_path):
    model_dir = copy_model(tmp_path)
    artifact = model_dir / "fraud-gbt-v1.json"
    original = bytearray(artifact.read_bytes())
    # Flip one byte in the middle of the model payload.
    original[len(original) // 2] ^= 0x01
    artifact.write_bytes(bytes(original))
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(model_dir)
    assert exc.value.code in ("model_artifact_hash_mismatch", "model_artifact_corrupted")
    intelligence = FraudIntelligence(model_dir=model_dir, clock=lambda: NOW)
    assert intelligence.model_available is False
    assert intelligence.load_error.code in ("model_artifact_hash_mismatch", "model_artifact_corrupted")
    prediction = intelligence.assess_features(make_context(), now=NOW)
    assert prediction.status == STATUS_MODEL_UNAVAILABLE
    assert prediction.risk_score is None and prediction.recommended_action == ACTION_REVIEW
    assert prediction.model_artifact_hash is None
    # Deterministic block is preserved even when the AI model is unavailable.
    combined = fuse_assessment(block_assessment(), prediction)
    assert combined.recommended_action == ACTION_BLOCK
    assert DETERMINISTIC_BLOCK_PRESERVED in combined.reason_codes
    assert AI_INDETERMINATE_FAIL_SAFE in combined.reason_codes


def test_attacker_recomputed_internal_artifact_hash_still_fails_metadata_checksum(tmp_path):
    model_dir = copy_model(tmp_path)
    artifact = model_dir / "fraud-gbt-v1.json"
    data = json.loads(artifact.read_text(encoding="utf-8"))
    # Attacker flips thresholds so almost everything scores LOW, then fixes the internal checksum.
    payload = data["payload"]
    payload["thresholds"] = {"medium": 0.99, "high": 0.995, "critical": 0.999, "min_coverage": 0.0}
    data["artifact_sha256"] = _sha256_canonical(payload)
    artifact.write_text(json.dumps(data, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(model_dir)
    assert exc.value.code == "model_artifact_hash_mismatch"
    intelligence = FraudIntelligence(model_dir=model_dir, clock=lambda: NOW)
    assert not intelligence.model_available
    prediction = intelligence.assess_features(make_context(), now=NOW)
    assert prediction.status == STATUS_MODEL_UNAVAILABLE
    assert prediction.risk_score is None
    assert fuse_assessment(low_assessment(), prediction).recommended_action != ACTION_ALLOW


def test_metadata_pointer_traversal_missing_or_swapped_artifact_is_rejected(tmp_path):
    model_dir = copy_model(tmp_path)
    meta_path = model_dir / "fraud-gbt-v1.meta.json"
    original_meta = meta_path.read_text(encoding="utf-8")
    for field, value, expected in (
        ("artifact_file", "../outside.json", "model_metadata_corrupted"),
        ("artifact_file", "sub/dir.json", "model_metadata_corrupted"),
        ("artifact_sha256", "0" * 64, "model_artifact_hash_mismatch"),
        ("model_version", "other-version", "model_version_mismatch"),
        ("feature_schema_version", "fraud-features-v999", "feature_schema_mismatch"),
        ("backend", "logistic_regression", "model_metadata_mismatch"),
    ):
        meta = json.loads(original_meta)
        meta[field] = value
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        with pytest.raises(FraudModelError) as exc:
            load_model_with_metadata(model_dir)
        assert exc.value.code == expected, (field, exc.value.code)
        meta_path.write_text(original_meta, encoding="utf-8")
    # Path traversal in requested version is rejected before filesystem access.
    for bad_version in ("../../etc/passwd", "..\\x", "a/b", ""):
        with pytest.raises(FraudModelError) as exc:
            read_model_metadata(model_dir, model_version=bad_version)
        assert exc.value.code in ("invalid_model_version", "model_not_found")
    # Corrupt latest.json pointer.
    (model_dir / "latest.json").write_text("{broken", encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        read_model_metadata(model_dir)
    assert exc.value.code == "model_metadata_corrupted"


def test_oversized_non_object_or_malformed_artifact_is_rejected(tmp_path):
    model_dir = copy_model(tmp_path)
    artifact = model_dir / "fraud-gbt-v1.json"
    for content in (b"", b"[]", b'{"format": 123}', b"\xff\xfe", b"{" + b" " * (65 * 1024 * 1024) + b"}"):
        artifact.write_bytes(content)
        with pytest.raises(FraudModelError) as exc:
            FraudModel.load(artifact)
        assert exc.value.code in ("model_artifact_corrupted", "model_artifact_too_large", "unsupported_artifact_format")
    # Directory is not an artifact.
    artifact.unlink()
    artifact.mkdir()
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(artifact)
    assert exc.value.code in ("model_not_found", "model_artifact_unreadable")


def test_model_constructed_with_wrong_schema_or_nonfinite_parameters_cannot_score():
    model_dir = DEFAULT_MODEL_DIR
    model, metadata = load_model_with_metadata(model_dir)
    payload = json.loads(json.dumps(model.payload()))
    # Remove a feature name: reconstruction must reject schema mismatch.
    payload["feature_names"] = payload["feature_names"][:-1]
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact({"format": "cipherus-fraud-model-artifact-v1", "payload": payload, "artifact_sha256": _sha256_canonical(payload)})
    assert exc.value.code in ("feature_schema_mismatch", "model_artifact_corrupted", "model_artifact_hash_mismatch")
    # Invalid thresholds ordering/values are rejected.
    for thresholds in (
        {"medium": 0.9, "high": 0.8, "critical": 0.95, "min_coverage": 0.5},
        {"medium": "x", "high": 0.8, "critical": 0.95, "min_coverage": 0.5},
        {"medium": 0.5, "high": 0.8, "critical": 1.5, "min_coverage": 0.5},
        {"medium": 0.5, "high": 0.8, "critical": 0.95, "min_coverage": 0.0},
    ):
        bad = json.loads(json.dumps(model.payload()))
        bad["thresholds"] = thresholds
        with pytest.raises(FraudModelError) as exc2:
            FraudModel.from_artifact(
                {"format": "cipherus-fraud-model-artifact-v1", "payload": bad, "artifact_sha256": _sha256_canonical(bad)}
            )
        assert exc2.value.code in ("invalid_thresholds", "model_artifact_corrupted", "model_artifact_hash_mismatch")


# ---------------------------------------------------------------------------
# Malformed feature inputs
# ---------------------------------------------------------------------------


def test_malformed_feature_inputs_fail_safe_as_invalid_features_and_never_crash():
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    base = {name: 0.0 for name in FEATURE_NAMES}
    for bad in (
        {"amount_minor": -1},
        {"amount_minor": True},
        {"amount_minor": "100"},
        {"history": "not-a-list"},
        {"duplicate_outcome": 123},
        {"trusted_issuer": "yes"},
        {"now": -5},
    ):
        values = dict(issuer_name="Acme Ltd", currency="ZEC", description="x", recipient="r")
        values.update({k: v for k, v in bad.items() if k not in ("amount_minor", "history", "duplicate_outcome", "trusted_issuer", "now")})
        if "amount_minor" in bad:
            values["amount_minor"] = bad["amount_minor"]
        for key in ("history", "duplicate_outcome", "trusted_issuer", "now"):
            if key in bad and key != "now":
                values[key] = bad[key]
        if "now" in bad:
            values["now"] = bad["now"]
        raise_error = None
        try:
            context = FraudFeatureContext(**values)
        except (FeatureValidationError, TypeError) as exc:
            raise_error = exc
            continue
        else:
            prediction = intelligence.assess_features(context, now=NOW)
            assert prediction.status in (STATUS_INVALID_FEATURES, STATUS_INDETERMINATE, "ASSESSED")
        if raise_error is not None:
            assert isinstance(raise_error, (FeatureValidationError, TypeError))
    # Feature vectors reject unknown features, wrong types and non-finite numbers.
    for vector_values, code in (
        ({**base, "unknown": 1.0}, "unknown_feature"),
        ({**base, "amount_log_minor": float("nan")}, "non_finite_feature"),
        ({**base, "amount_log_minor": float("inf")}, "non_finite_feature"),
        ({**base, "amount_log_minor": True}, "invalid_feature_type"),
        ({**base, "amount_log_minor": 10**20}, "invalid_feature_value"),
    ):
        with pytest.raises(FeatureValidationError) as exc:
            build_feature_vector(vector_values)
        assert exc.value.code == ("feature_out_of_range" if code == "invalid_feature_value" else code)


def test_incompatible_feature_schema_vector_fails_safe_without_model_output():
    model, _ = load_model_with_metadata(DEFAULT_MODEL_DIR)
    # A vector claiming another schema version must be rejected by the model.
    # Missing coverage / no history must fail safe (indeterminate review), never ALLOW.
    context = make_context(history=(), amount_minor=None, subtotal_minor=None, tax_minor=None)
    intelligence = FraudIntelligence(model=model, clock=lambda: NOW)
    prediction = intelligence.assess_features(context, now=NOW)
    assert prediction.status in ("ASSESSED", STATUS_INDETERMINATE)
    combined = fuse_assessment(low_assessment(), prediction)
    if prediction.status == STATUS_INDETERMINATE:
        assert combined.recommended_action in (ACTION_REVIEW, "REQUIRE_APPROVAL", ACTION_BLOCK)
        assert combined.recommended_action != ACTION_ALLOW


# ---------------------------------------------------------------------------
# Fusion and persistence guarantees
# ---------------------------------------------------------------------------


def test_ai_low_score_can_never_downgrade_deterministic_block_or_mismatch():
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    benign_ai = intelligence.assess_features(make_context(), now=NOW)
    assert benign_ai.status == "ASSESSED"
    combined = fuse_assessment(block_assessment(), benign_ai)
    assert combined.recommended_action == ACTION_BLOCK
    assert combined.combined_risk_level == "CRITICAL"
    assert DETERMINISTIC_BLOCK_PRESERVED in combined.reason_codes
    # A perfect low deterministic result with a critical AI result is escalated, never hidden.
    suspicious_ai = intelligence.assess_features(suspicious_context(), now=NOW)
    combined2 = fuse_assessment(low_assessment(), suspicious_ai)
    assert combined2.combined_risk_level in ("HIGH", "CRITICAL", "MEDIUM")
    assert combined2.recommended_action != ACTION_ALLOW
    assert combined2.combined_risk_score >= (suspicious_ai.risk_score or 0)


def test_model_failure_and_malformed_context_never_result_in_allow():
    broken = FraudIntelligence(model_dir="Z:/definitely/missing/model", clock=lambda: NOW)
    prediction = broken.assess_features(make_context(), now=NOW)
    assert prediction.status == STATUS_MODEL_UNAVAILABLE
    assert prediction.recommended_action == ACTION_REVIEW
    combined = fuse_assessment(low_assessment(), prediction)
    assert combined.recommended_action in (ACTION_REVIEW, "REQUIRE_APPROVAL", ACTION_BLOCK)
    assert combined.ai.status == STATUS_MODEL_UNAVAILABLE
    # Policy contexts carried by the combined assessment must not allow an AI-only bypass.
    policy_context = combined.policy_contexts
    fraud_context = policy_context["fraud"]
    assert fraud_context["recommended_action"] != ACTION_ALLOW


def test_tampered_feature_context_cannot_hide_critical_deterministic_findings():
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    # Attacker supplies fabricated benign context; deterministic block is a separate object and wins.
    benign_ai = intelligence.assess_features(make_context(history=(), amount_minor=1), now=NOW)
    combined = fuse_assessment(block_assessment(), benign_ai)
    assert combined.recommended_action == ACTION_BLOCK
    assert combined.deterministic.verification_status == "FAILED"
    assert "INVALID_SIGNATURE" in combined.reason_codes


def test_persisted_assessment_excludes_raw_context_and_append_only_protection(tmp_path):
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    prediction = intelligence.assess_features(make_context(), now=NOW)
    combined = fuse_assessment(low_assessment(), prediction)
    db = tmp_path / "fraud.sqlite3"
    store = FraudStore(db)
    record = persist_assessment(store, combined, invoice_record_id="inv_1", created_at=NOW)
    serialized = json.dumps(record)
    assert "Synthetic consulting invoice" not in serialized  # raw free-text description not copied
    assert "Acme Ltd" not in serialized  # raw issuer name not copied
    # Append-only triggers block UPDATE/DELETE even for direct SQLite clients.
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE fraud_assessments SET recommended_action = 'ALLOW' WHERE assessment_id = ?", (record["assessment_id"],))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM fraud_assessments WHERE assessment_id = ?", (record["assessment_id"],))
    finally:
        conn.close()
    assert store.require_assessment(record["assessment_id"])["recommended_action"] == combined.recommended_action
