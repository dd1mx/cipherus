from __future__ import annotations

import json

import pytest

from cipherus.fraud_features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_HASH,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SPECS,
    FraudFeatureContext,
    extract_features,
)
from cipherus.fraud_intelligence import (
    AMOUNT_DEVIATION,
    AMOUNT_AND_ID_ANOMALY,
    DOCUMENT_EVIDENCE_ANOMALY,
    FREQUENCY_AND_AMOUNT_ANOMALY,
    INSUFFICIENT_FEATURE_COVERAGE,
    INCOMPATIBLE_SCHEMA,
    INVALID_FEATURES,
    ISSUER_HISTORY_RISK,
    MODEL_UNAVAILABLE,
    NEW_ISSUER_HIGH_VALUE,
    NON_FINITE_MODEL_OUTPUT,
    RECIPIENT_AND_AMOUNT_ANOMALY,
    SIMILAR_INVOICE_WITH_DIFFERENCES,
    SUSPICIOUS_ATTRIBUTE_COMBINATION,
    UNEXPECTED_RECIPIENT_CHANGE,
    UNTRUSTED_ISSUER_CONTEXT,
    UNUSUAL_INVOICE_FREQUENCY,
    UNUSUAL_INVOICE_ID_STRUCTURE,
    FraudIntelligence,
    derive_reason_codes,
)
from cipherus.fraud_model import FraudModelError, FraudModel
from cipherus.fraud_training import DEFAULT_MODEL_DIR
from fraud_fixtures import NOW, make_context, make_vector, suspicious_context


@pytest.fixture(scope="module")
def intelligence():
    return FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)


def test_explainable_prediction_contract_for_normal_context(intelligence):
    prediction = intelligence.assess_features(make_context(), now=NOW)
    assert prediction.status == "ASSESSED"
    assert prediction.risk_level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert prediction.prediction == ("NORMAL" if prediction.risk_level == "LOW" else "SUSPICIOUS")
    assert prediction.risk_score is not None and 0 <= prediction.risk_score <= 100
    assert prediction.recommended_action in ("ALLOW", "REQUIRE_REVIEW", "REQUIRE_APPROVAL", "BLOCK")
    expected_action = {"LOW": "ALLOW", "MEDIUM": "REQUIRE_REVIEW", "HIGH": "REQUIRE_APPROVAL", "CRITICAL": "BLOCK"}[prediction.risk_level]
    assert prediction.recommended_action == expected_action
    assert prediction.score_is_probability is False
    assert prediction.assessed_at == NOW
    assert prediction.model_version == "fraud-gbt-v1"
    assert prediction.backend == "gradient_boosted_trees"
    assert prediction.feature_schema_version == FEATURE_SCHEMA_VERSION
    assert prediction.model_artifact_hash is not None and len(prediction.model_artifact_hash) == 64
    assert prediction.dataset_version == "fraud-dataset-v1"
    assert prediction.dataset_hash is not None and len(prediction.dataset_hash) == 64
    assert prediction.confidence in ("LOW", "MEDIUM", "HIGH")
    assert prediction.confidence_basis and "not a probability" in prediction.confidence_basis
    assert prediction.explanation and "not a probability" in prediction.explanation
    assert prediction.limitations and any("synthetic" in item.lower() for item in prediction.limitations)
    assert len(prediction.contributions) <= 8
    magnitudes = [abs(item.contribution) for item in prediction.contributions]
    assert magnitudes == sorted(magnitudes, reverse=True)
    for item in prediction.contributions:
        assert item.feature in FEATURE_NAMES
        assert item.description == FEATURE_SPECS[item.feature].description
        assert item.expected is None or isinstance(item.expected, str)
        assert item.direction in ("INCREASES_RISK", "DECREASES_RISK", "NEUTRAL")
        if item.contribution > 1e-9:
            assert item.direction == "INCREASES_RISK"
        elif item.contribution < -1e-9:
            assert item.direction == "DECREASES_RISK"
        else:
            assert item.direction == "NEUTRAL"
        if item.imputed:
            assert item.observed is None and item.observed_display.startswith("missing (imputed median")
        else:
            assert item.observed is not None
    assert set(prediction.features) == set(FEATURE_NAMES)
    assert set(prediction.missing_features) == {name for name, value in prediction.features.items() if value is None}
    assert 0.0 <= prediction.feature_coverage <= 1.0
    payload = prediction.to_dict()
    assert payload["status"] == "ASSESSED" and payload["score_is_probability"] is False
    assert payload["model_version"] == prediction.model_version
    assert len(payload["features"]) == len(FEATURE_NAMES)
    json.dumps(payload, allow_nan=False)  # strictly JSON-safe (no NaN/Infinity)


def test_explanations_are_deterministic_for_identical_inputs(intelligence):
    context = make_context()
    first = intelligence.assess_features(context, now=NOW)
    second = intelligence.assess_features(context, now=NOW)
    assert first.to_dict() == second.to_dict()
    assert first == second
    later = intelligence.assess_features(context, now=NOW + 10)
    assert later.assessed_at == NOW + 10
    assert later.risk_score == first.risk_score  # context.now controls feature clock when provided


def test_suspicious_context_scores_higher_and_has_explicit_reasons(intelligence):
    normal = intelligence.assess_features(make_context(), now=NOW)
    suspicious = intelligence.assess_features(suspicious_context(), now=NOW)
    assert suspicious.status == "ASSESSED"
    assert suspicious.risk_score > normal.risk_score
    assert suspicious.risk_level in ("HIGH", "CRITICAL")
    assert suspicious.recommended_action in ("REQUIRE_APPROVAL", "BLOCK")
    for code in (
        UNEXPECTED_RECIPIENT_CHANGE, AMOUNT_DEVIATION, SIMILAR_INVOICE_WITH_DIFFERENCES,
        SUSPICIOUS_ATTRIBUTE_COMBINATION, RECIPIENT_AND_AMOUNT_ANOMALY, UNUSUAL_INVOICE_ID_STRUCTURE,
        UNTRUSTED_ISSUER_CONTEXT,
    ):
        assert code in suspicious.reasons, code
    assert "Observed indicators:" in suspicious.explanation
    assert suspicious.contributions and any(item.direction == "INCREASES_RISK" for item in suspicious.contributions)


def test_reason_derivation_covers_documented_indicators():
    assert derive_reason_codes({}) == ()
    assert UNEXPECTED_RECIPIENT_CHANGE in derive_reason_codes(make_vector(recipient_new_for_issuer=1).as_dict())
    assert AMOUNT_DEVIATION in derive_reason_codes(make_vector(amount_excess_over_max_ratio=0.5).as_dict())
    assert AMOUNT_DEVIATION in derive_reason_codes(make_vector(amount_robust_deviation=-4).as_dict())
    assert AMOUNT_DEVIATION in derive_reason_codes(make_vector(amount_below_min_ratio=0.9).as_dict())
    assert UNUSUAL_INVOICE_FREQUENCY in derive_reason_codes(make_vector(invoice_frequency_spike=2.5).as_dict())
    assert UNUSUAL_INVOICE_FREQUENCY in derive_reason_codes(make_vector(invoices_last_30_days=6).as_dict())
    assert UNUSUAL_INVOICE_ID_STRUCTURE in derive_reason_codes(make_vector(invoice_id_pattern_change=1).as_dict())
    assert UNUSUAL_INVOICE_ID_STRUCTURE in derive_reason_codes(make_vector(invoice_id_similarity_to_last=0.4).as_dict())
    assert SIMILAR_INVOICE_WITH_DIFFERENCES in derive_reason_codes(
        make_vector(duplicate_similarity_max=0.8, duplicate_outcome_level=1).as_dict()
    )
    assert SIMILAR_INVOICE_WITH_DIFFERENCES in derive_reason_codes(
        make_vector(duplicate_similarity_max=0.8, recipient_new_for_issuer=1).as_dict()
    )
    combo = derive_reason_codes(
        make_vector(cross_new_recipient_amount_excess=0.4, cross_id_change_amount_excess=0.5, cross_frequency_spike_amount_deviation=3).as_dict()
    )
    assert {RECIPIENT_AND_AMOUNT_ANOMALY, AMOUNT_AND_ID_ANOMALY, FREQUENCY_AND_AMOUNT_ANOMALY, SUSPICIOUS_ATTRIBUTE_COMBINATION} <= set(combo)
    history_risk = derive_reason_codes(
        make_vector(issuer_prior_verification_failure_rate=0.3, issuer_prior_duplicate_rate=0.3, recipient_change_frequency=0.8).as_dict()
    )
    assert ISSUER_HISTORY_RISK in history_risk
    assert UNTRUSTED_ISSUER_CONTEXT in derive_reason_codes(make_vector(issuer_trusted=0).as_dict())
    assert NEW_ISSUER_HIGH_VALUE in derive_reason_codes(make_vector(issuer_known=0, amount_log_minor=12).as_dict())
    for vector in (
        make_vector(verification_error_count=1), make_vector(missing_required_field_count=1),
        make_vector(conflicting_instructions_flag=1), make_vector(parse_issue_count=2),
    ):
        assert DOCUMENT_EVIDENCE_ANOMALY in derive_reason_codes(vector.as_dict())
    # A clean context has no derived reason codes.
    clean = derive_reason_codes(extract_features(make_context()).as_dict())
    assert clean == ()


def test_low_history_yields_indeterminate_not_a_forced_prediction(intelligence):
    prediction = intelligence.assess_features(make_context(history=()), now=NOW)
    assert prediction.status == "INDETERMINATE"
    assert prediction.prediction == "INDETERMINATE"
    assert prediction.risk_score is None and prediction.risk_level == "UNKNOWN"
    assert prediction.recommended_action == "REQUIRE_REVIEW"
    assert prediction.reasons == (INSUFFICIENT_FEATURE_COVERAGE,)
    assert prediction.contributions == ()
    assert prediction.feature_coverage < 0.55
    assert prediction.confidence == "LOW"
    assert prediction.error_code is None
    assert "INDETERMINATE" in prediction.explanation and "fail-safe review" in prediction.explanation
    assert set(prediction.features) == set(FEATURE_NAMES)
    assert prediction.features["issuer_prior_verification_failure_rate"] is None
    payload = prediction.to_dict()
    assert payload["risk_score"] is None and payload["score_is_probability"] is False
    json.dumps(payload, allow_nan=False)
    # Even a fully missing context returns INDETERMINATE (never an exception).
    empty = FraudFeatureContext(now=NOW)
    empty_prediction = intelligence.assess_features(empty, now=NOW)
    assert empty_prediction.status == "INDETERMINATE"


def test_missing_model_artifact_fails_safe(tmp_path):
    missing_dir = tmp_path / "no-model-here"
    intelligence = FraudIntelligence(model_dir=missing_dir, clock=lambda: NOW)
    assert intelligence.model_available is False
    assert intelligence.load_error is not None and intelligence.load_error.code == "model_not_found"
    prediction = intelligence.assess_features(make_context(), now=NOW)
    assert prediction.status == "MODEL_UNAVAILABLE"
    assert prediction.prediction == "UNAVAILABLE"
    assert prediction.risk_score is None and prediction.risk_level == "UNKNOWN"
    assert prediction.recommended_action == "REQUIRE_REVIEW"
    assert prediction.reasons == (MODEL_UNAVAILABLE,)
    assert prediction.error_code == MODEL_UNAVAILABLE
    assert prediction.model_version == "unavailable"
    assert prediction.model_artifact_hash is None
    assert "never becomes ALLOW" in prediction.explanation
    assert prediction.score_is_probability is False
    assert prediction.contributions == ()
    payload = prediction.to_dict()
    assert payload["recommended_action"] == "REQUIRE_REVIEW"
    json.dumps(payload, allow_nan=False)


def test_corrupted_and_tampered_artifacts_fail_safe(tmp_path):
    good_model = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR)
    assert good_model.model_available
    assert good_model.model is not None
    model_dir = tmp_path / "model"
    model_dir.mkdir()
    # Copy a valid artifact+metadata, then corrupt the artifact payload.
    source_dir = DEFAULT_MODEL_DIR
    for name in ("latest.json", "fraud-gbt-v1.json", "fraud-gbt-v1.meta.json"):
        (model_dir / name).write_bytes((source_dir / name).read_bytes())
    artifact_path = model_dir / "fraud-gbt-v1.json"
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    artifact["payload"]["medians"][0] = 42.0
    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")

    tampered = FraudIntelligence(model_dir=model_dir, clock=lambda: NOW)
    assert tampered.model_available is False
    assert tampered.load_error is not None and tampered.load_error.code == "model_artifact_hash_mismatch"
    prediction = tampered.assess_features(make_context(), now=NOW)
    assert prediction.status == "MODEL_UNAVAILABLE"
    assert prediction.recommended_action == "REQUIRE_REVIEW"
    assert prediction.risk_level == "UNKNOWN"

    # Corrupt JSON entirely.
    artifact_path.write_text("{not-json", encoding="utf-8")
    corrupt = FraudIntelligence(model_dir=model_dir, clock=lambda: NOW)
    assert corrupt.load_error is not None and corrupt.load_error.code == "model_artifact_corrupted"
    assert corrupt.assess_features(make_context(), now=NOW).recommended_action == "REQUIRE_REVIEW"

    # Constructor input validation.
    with pytest.raises(TypeError):
        FraudIntelligence(model="not a model", model_dir=DEFAULT_MODEL_DIR)  # type: ignore[arg-type]


def test_incompatible_schema_model_fails_safe_with_incompatible_schema_status(intelligence):
    model = intelligence.model
    assert model is not None
    original_version = model.feature_schema_version
    original_hash = model.feature_schema_hash
    try:
        model.feature_schema_version = "fraud-features-v0"
        prediction = intelligence.assess_features(make_context(), now=NOW)
        assert prediction.status == "INCOMPATIBLE_SCHEMA"
        assert prediction.error_code == INCOMPATIBLE_SCHEMA
        assert prediction.reasons == (INCOMPATIBLE_SCHEMA,)
        assert prediction.risk_score is None and prediction.risk_level == "UNKNOWN"
        assert prediction.recommended_action == "REQUIRE_REVIEW"
        assert prediction.score_is_probability is False
    finally:
        model.feature_schema_version = original_version
        model.feature_schema_hash = original_hash
    assert intelligence.assess_features(make_context(), now=NOW).status == "ASSESSED"


def test_invalid_feature_and_model_output_paths_fail_safe(intelligence, monkeypatch):
    model = intelligence.model
    assert model is not None
    original_score = model.score
    original_margin = model._score_margin

    def raiser(vector):
        raise FraudModelError("feature_out_of_range", "feature out of range")

    monkeypatch.setattr(model, "score", raiser)
    prediction = intelligence.assess_features(make_context(), now=NOW)
    assert prediction.status == "INVALID_FEATURES"
    assert prediction.error_code == INVALID_FEATURES
    assert prediction.recommended_action == "REQUIRE_REVIEW"
    assert prediction.risk_score is None
    monkeypatch.setattr(model, "score", original_score)

    # Non-finite model margin -> model score returns INDETERMINATE NON_FINITE_MODEL_OUTPUT.
    monkeypatch.setattr(model, "_score_margin", lambda x: (float("nan"), [0.0] * len(FEATURE_NAMES), None))
    prediction = intelligence.assess_features(make_context(), now=NOW)
    assert prediction.status == "INDETERMINATE"
    assert prediction.prediction == "INDETERMINATE"
    assert prediction.reasons == (NON_FINITE_MODEL_OUTPUT,)
    assert prediction.recommended_action == "REQUIRE_REVIEW"
    assert prediction.risk_score is None
    monkeypatch.setattr(model, "_score_margin", original_margin)
    assert intelligence.assess_features(make_context(), now=NOW).status == "ASSESSED"

    with pytest.raises(TypeError):
        intelligence.assess_features("not a context", now=NOW)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        intelligence.assess_features(make_context(), now=-1)


def test_missing_feature_is_reported_as_imputed_in_prediction(intelligence):
    context = make_context(trusted_issuer=None, parse_issue_count=0)
    prediction = intelligence.assess_features(context, now=NOW)
    assert prediction.status == "ASSESSED"
    assert "issuer_trusted" in prediction.imputed_features
    assert prediction.features["issuer_trusted"] is None
    assert "issuer_trusted" in prediction.missing_features
    assert prediction.feature_coverage == pytest.approx(34 / 35)
    assert "imputed with training medians" in prediction.explanation
    for item in prediction.contributions:
        if item.feature == "issuer_trusted":
            assert item.imputed is True
            assert item.observed is None
            assert item.observed_display.startswith("missing (imputed median")
    payload = prediction.to_dict()
    assert payload["features"]["issuer_trusted"] is None
    assert "issuer_trusted" in payload["imputed_features"]
    assert prediction.recommended_action in ("ALLOW", "REQUIRE_REVIEW", "REQUIRE_APPROVAL", "BLOCK")


def test_default_model_artifact_is_json_with_verified_schema(intelligence):
    model = intelligence.model
    assert isinstance(model, FraudModel)
    assert model.feature_schema_version == FEATURE_SCHEMA_VERSION
    assert model.feature_schema_hash == FEATURE_SCHEMA_HASH
    assert model.thresholds["medium"] <= model.thresholds["high"] <= model.thresholds["critical"]
    assert isinstance(model.to_artifact(), dict)
    assert model.training_metrics.get("test_split_used") is False
