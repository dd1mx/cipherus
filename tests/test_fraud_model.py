from __future__ import annotations

import copy
import json
import random

import pytest

from cipherus.fraud_features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_HASH,
    FEATURE_SCHEMA_VERSION,
    FeatureVector,
)
from cipherus.fraud_model import (
    ARTIFACT_FORMAT,
    DEFAULT_THRESHOLDS,
    FraudModel,
    FraudModelError,
    GradientBoostedTreesModel,
    LogisticRegressionModel,
)
from fraud_fixtures import TINY_GBT_PARAMS, TINY_LOGREG_PARAMS, make_vector

import cipherus.fraud_model as fraud_model_module


def risk_level_from_score(score, thresholds=DEFAULT_THRESHOLDS):
    return fraud_model_module.risk_level_from_score(score, thresholds)


def synthetic_rows(n=80, seed=3):
    rng = random.Random(seed)
    rows = []
    labels = []
    for index in range(n):
        signal = rng.random()
        row = {name: 0.0 for name in FEATURE_NAMES}
        row["amount_log_minor"] = 5.0 + signal * 10.0
        row["recipient_new_for_issuer"] = 1.0 if signal > 0.6 else 0.0
        row["log_amount_ratio_to_median"] = signal * 3.0 - 1.0
        row["duplicate_similarity_max"] = min(1.0, max(0.0, signal - 0.2))
        if index % 9 == 0:
            row["amount_excess_over_max_ratio"] = None
        if index % 11 == 0:
            row["recipient_new_for_issuer"] = None
        rows.append([row[name] for name in FEATURE_NAMES])
        labels.append(1 if signal > 0.55 else 0)
    return rows, labels


def gbt_model(**overrides):
    X, y = synthetic_rows()
    params = dict(TINY_GBT_PARAMS)
    params.update(overrides.pop("params", {}))
    return GradientBoostedTreesModel.fit(
        X, y, model_version="test-gbt-v1", params=params, trained_at=1_800_000_000, **overrides
    )


def logreg_model(**overrides):
    X, y = synthetic_rows()
    return LogisticRegressionModel.fit(
        X, y, model_version="test-logreg-v1", params=dict(TINY_LOGREG_PARAMS), trained_at=1_800_000_000, **overrides
    )


def rich_vector(**overrides):
    base = {
        "amount_log_minor": 9.0,
        "log_amount_ratio_to_median": 1.5,
        "amount_excess_over_max_ratio": 0.8,
        "amount_below_min_ratio": 0.0,
        "amount_robust_deviation": 4.0,
        "tax_to_subtotal_ratio": 0.1,
        "line_item_count": 3.0,
        "invoice_age_days": 3.0,
        "days_until_due": 14.0,
        "invoice_id_length": 14.0,
        "invoice_id_digit_ratio": 0.6,
        "invoice_id_similarity_to_last": 0.9,
        "invoice_id_pattern_change": 1.0,
        "duplicate_similarity_max": 0.8,
        "duplicate_outcome_level": 2.0,
        "missing_required_field_count": 0.0,
        "verification_error_count": 1.0,
        "parse_issue_count": 1.0,
        "conflicting_instructions_flag": 0.0,
        "recipient_known_to_issuer": 0.0,
        "recipient_new_for_issuer": 1.0,
        "issuer_known": 1.0,
        "issuer_trusted": 0.0,
        "issuer_prior_invoice_count": 2.0,
        "issuer_prior_currency_mismatch": 0.0,
        "issuer_prior_verification_failure_rate": 0.1,
        "issuer_prior_duplicate_rate": 0.1,
        "recipient_change_frequency": 0.5,
        "days_since_previous_invoice": 5.0,
        "invoices_last_30_days": 6.0,
        "invoice_frequency_spike": 3.0,
        "cross_new_recipient_amount_excess": 0.8,
        "cross_recipient_change_duplicate_similarity": 0.8,
        "cross_id_change_amount_excess": 0.08,
        "cross_frequency_spike_amount_deviation": 5.0,
    }
    base.update(overrides)
    return make_vector(**base)


def test_gbt_fit_predict_score_contract_and_learning():
    model = gbt_model()
    assert model.backend == "gradient_boosted_trees"
    assert model.model_version == "test-gbt-v1"
    assert model.feature_schema_version == FEATURE_SCHEMA_VERSION
    assert model.feature_schema_hash == FEATURE_SCHEMA_HASH
    assert len(model._trees) == TINY_GBT_PARAMS["n_estimators"]
    low = model.score(rich_vector(amount_log_minor=4.0, log_amount_ratio_to_median=-1.0, recipient_new_for_issuer=0.0, duplicate_similarity_max=0.0, duplicate_outcome_level=0.0, issuer_trusted=1.0))
    high = model.score(rich_vector())
    assert low.status == high.status == "OK"
    assert 0.0 <= low.score <= 1.0 and 0.0 <= high.score <= 1.0
    assert high.score > low.score
    for result in (low, high):
        assert result.risk_score == int(round(result.score * 100))
        assert 0 <= result.risk_score <= 100
        assert result.risk_level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        assert result.predicted_label == ("SUSPICIOUS" if result.risk_level != "LOW" else "NORMAL")
        assert result.confidence in ("LOW", "MEDIUM", "HIGH")
        assert result.indeterminate_reason is None
        assert isinstance(result.contributions, dict)
        assert set(result.contributions) == set(FEATURE_NAMES)
        assert all(isinstance(value, float) for value in result.contributions.values())
    assert high.risk_level in ("MEDIUM", "HIGH", "CRITICAL")


def test_gbt_training_is_deterministic():
    first = gbt_model()
    second = gbt_model()
    assert first.artifact_hash == second.artifact_hash
    assert first.to_artifact() == second.to_artifact()
    assert first.artifact_hash == second.artifact_hash
    other_seed = gbt_model(params={"seed": 99, "n_bins": 6, "min_samples_leaf": 3})
    assert other_seed.artifact_hash != first.artifact_hash


def test_gbt_contributions_are_an_exact_additive_decomposition():
    model = gbt_model()
    vector = rich_vector()
    result = model.score(vector)
    x = [model.medians[i] if value is None else float(value) for i, value in enumerate(vector.values)]
    margin, contributions, _ = model._score_margin(x)
    root_sum = sum(tree.value for tree in model._trees)
    assert margin == pytest.approx(model.base_margin + root_sum + sum(contributions), abs=1e-9)
    assert sum(result.contributions.values()) == pytest.approx(sum(contributions), abs=1e-9)
    assert sum(result.contributions.values()) == pytest.approx(margin - model.base_margin - root_sum, abs=1e-9)
    # Path deltas for each feature are non-zero on at least one tree overall.
    assert any(abs(value) > 1e-12 for value in result.contributions.values())


def test_gbt_missing_values_are_imputed_with_training_medians():
    model = gbt_model()
    X, _ = synthetic_rows()
    column = sorted(float(row[FEATURE_NAMES.index("amount_log_minor")]) for row in X if row[FEATURE_NAMES.index("amount_log_minor")] is not None)
    expected_median = column[len(column) // 2] if len(column) % 2 == 1 else (column[len(column) // 2 - 1] + column[len(column) // 2]) / 2.0
    assert model.medians[FEATURE_NAMES.index("amount_log_minor")] == pytest.approx(expected_median)

    vector = rich_vector(amount_excess_over_max_ratio=None, issuer_trusted=None)
    result = model.score(vector)
    assert result.status == "OK"
    assert set(result.imputed_features) == {"amount_excess_over_max_ratio", "issuer_trusted"}
    assert set(result.missing_features) == set(result.imputed_features)
    assert result.coverage == pytest.approx(33 / 35)
    # Same as an explicit vector carrying the median values.
    explicit = rich_vector(
        amount_excess_over_max_ratio=model.medians[FEATURE_NAMES.index("amount_excess_over_max_ratio")],
        issuer_trusted=model.medians[FEATURE_NAMES.index("issuer_trusted")],
    )
    assert model.score(explicit).score == pytest.approx(result.score)


def test_coverage_gate_returns_indeterminate_and_raw_score_ignores_gate():
    model = gbt_model()
    missing_all = FeatureVector(schema_version=FEATURE_SCHEMA_VERSION, values=(None,) * len(FEATURE_NAMES))
    result = model.score(missing_all)
    assert result.status == "INDETERMINATE"
    assert result.indeterminate_reason == "INSUFFICIENT_FEATURE_COVERAGE"
    assert result.score is None and result.margin is None and result.risk_score is None
    assert result.risk_level == "UNKNOWN" and result.predicted_label == "INDETERMINATE"
    assert result.contributions == {}
    assert result.coverage == 0.0 and result.confidence == "LOW"
    # Raw score is still available for offline evaluation (median-imputed).
    raw = model.raw_anomaly_score(missing_all)
    assert 0.0 <= raw <= 1.0


def test_logistic_regression_fit_predict_and_contributions():
    model = logreg_model()
    assert model.backend == "logistic_regression"
    low = model.score(rich_vector(amount_log_minor=4.0, log_amount_ratio_to_median=-1.0, recipient_new_for_issuer=0.0, duplicate_similarity_max=0.0, duplicate_outcome_level=0.0, issuer_trusted=1.0))
    high = model.score(rich_vector())
    assert low.status == high.status == "OK"
    assert high.score > low.score
    assert all(scale > 0 for scale in model.scales)
    vector = rich_vector()
    x = [model.medians[i] if value is None else float(value) for i, value in enumerate(vector.values)]
    margin, contributions, std = model._score_margin(x)
    assert margin == pytest.approx(model.bias + sum(contributions))
    assert model.score(vector).margin == pytest.approx(margin)
    assert std is None
    missing = model.score(rich_vector(issuer_trusted=None))
    assert missing.status == "OK" and "issuer_trusted" in missing.imputed_features


def test_training_input_validation():
    X, y = synthetic_rows(20)
    for model_cls, params in ((GradientBoostedTreesModel, dict(TINY_GBT_PARAMS)), (LogisticRegressionModel, dict(TINY_LOGREG_PARAMS))):
        with pytest.raises(FraudModelError) as exc:
            model_cls.fit([], [], model_version="v", params=params)
        assert exc.value.code == "invalid_training_data"
        with pytest.raises(FraudModelError):
            model_cls.fit(X, y[:-1], model_version="v", params=params)
        with pytest.raises(FraudModelError):
            model_cls.fit([row[:-1] for row in X], y, model_version="v", params=params)
        with pytest.raises(FraudModelError):
            model_cls.fit(X, [0] * len(y), model_version="v", params=params)
        with pytest.raises(FraudModelError):
            model_cls.fit(X, [2] * len(y), model_version="v", params=params)
        with pytest.raises(FraudModelError) as exc:
            model_cls.fit(X, y, model_version="v", params={**params, "unknown_param": 1})
        assert exc.value.code == "invalid_training_config"
        with pytest.raises(FraudModelError):
            model_cls.fit(X, y, model_version="", params=params)
    with pytest.raises(FraudModelError) as exc:
        GradientBoostedTreesModel.fit(X, y, model_version="v", params={**TINY_GBT_PARAMS, "n_estimators": 0})
    assert exc.value.code == "invalid_training_config"
    with pytest.raises(FraudModelError):
        GradientBoostedTreesModel.fit(X, y, model_version="v", params={**TINY_GBT_PARAMS, "n_estimators": 1001})
    with pytest.raises(FraudModelError):
        GradientBoostedTreesModel.fit(X, y, model_version="v", params={**TINY_GBT_PARAMS, "learning_rate": 0})
    with pytest.raises(FraudModelError):
        GradientBoostedTreesModel.fit(X, y, model_version="v", params={**TINY_GBT_PARAMS, "n_bins": 1})
    with pytest.raises(FraudModelError):
        LogisticRegressionModel.fit(X, y, model_version="v", params={**TINY_LOGREG_PARAMS, "epochs": 0})


@pytest.mark.parametrize("factory", [gbt_model, logreg_model])
def test_artifact_save_and_load_roundtrip(tmp_path, factory):
    model = factory()
    path = tmp_path / "model.json"
    saved_hash = model.save(path)
    assert saved_hash == model.artifact_hash
    assert len(saved_hash) == 64 and all(ch in "0123456789abcdef" for ch in saved_hash)
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["format"] == ARTIFACT_FORMAT
    assert raw["artifact_sha256"] == saved_hash
    assert raw["payload"]["model_version"] == model.model_version
    assert raw["payload"]["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert raw["payload"]["feature_schema_hash"] == FEATURE_SCHEMA_HASH
    assert raw["payload"]["thresholds"] == model.thresholds
    assert raw["payload"]["training_metrics"] == model.training_metrics
    assert not path.read_bytes().startswith(b"\x80")  # JSON, never pickle

    loaded = FraudModel.load(path, expected_sha256=saved_hash, expected_model_version=model.model_version)
    assert type(loaded) is type(model)
    assert loaded.artifact_hash == saved_hash
    assert loaded.backend == model.backend
    assert loaded.params == model.params
    vector = rich_vector()
    assert loaded.score(vector).to_dict() == model.score(vector).to_dict()
    assert loaded.to_artifact() == model.to_artifact()


@pytest.mark.parametrize("factory", [gbt_model, logreg_model])
def test_artifact_tampering_and_corruption_are_rejected(tmp_path, factory):
    model = factory()
    path = tmp_path / "model.json"
    model.save(path)
    original = json.loads(path.read_text(encoding="utf-8"))

    # 1. Tampered payload with the old checksum.
    tampered = copy.deepcopy(original)
    tampered["payload"]["medians"][0] = 123.0
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(path)
    assert exc.value.code == "model_artifact_hash_mismatch"

    # 2. Tampered checksum.
    tampered = copy.deepcopy(original)
    tampered["artifact_sha256"] = "0" * 64
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(path)
    assert exc.value.code == "model_artifact_hash_mismatch"

    # 3. Expected metadata checksum/version mismatch.
    path.write_text(json.dumps(original), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(path, expected_sha256="f" * 64)
    assert exc.value.code == "model_artifact_hash_mismatch"
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(path, expected_model_version="another-version")
    assert exc.value.code == "model_version_mismatch"

    # 4. Missing / empty / corrupted / wrong-format files.
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(tmp_path / "missing.json")
    assert exc.value.code == "model_not_found"
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(empty)
    assert exc.value.code == "model_artifact_corrupted"
    garbage = tmp_path / "garbage.json"
    garbage.write_text("{not json", encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(garbage)
    assert exc.value.code == "model_artifact_corrupted"
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"format": "other", "payload": {}, "artifact_sha256": "x"}), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(wrong)
    assert exc.value.code == "unsupported_artifact_format"
    bad_type = tmp_path / "bad_type.json"
    bad_type.write_text("[]", encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        FraudModel.load(bad_type)
    assert exc.value.code == "model_artifact_corrupted"


def _rehash(payload):
    import hashlib

    canonical = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)
    return {
        "format": ARTIFACT_FORMAT,
        "artifact_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "payload": payload,
    }


@pytest.mark.parametrize("factory", [gbt_model, logreg_model])
def test_artifact_schema_backend_and_payload_validation(tmp_path, factory):
    original = factory().to_artifact()
    payload = copy.deepcopy(original["payload"])

    wrong_schema = copy.deepcopy(payload)
    wrong_schema["feature_schema_version"] = "fraud-features-v0"
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(wrong_schema))
    assert exc.value.code == "feature_schema_mismatch"

    wrong_hash = copy.deepcopy(payload)
    wrong_hash["feature_schema_hash"] = "0" * 64
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(wrong_hash))
    assert exc.value.code == "feature_schema_mismatch"

    wrong_names = copy.deepcopy(payload)
    wrong_names["feature_names"] = list(reversed(payload["feature_names"]))
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(wrong_names))
    assert exc.value.code == "feature_schema_mismatch"

    wrong_backend = copy.deepcopy(payload)
    wrong_backend["backend"] = "magic"
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(wrong_backend))
    assert exc.value.code == "unsupported_backend"

    wrong_medians = copy.deepcopy(payload)
    wrong_medians["medians"] = [0.0]
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(wrong_medians))
    assert exc.value.code == "invalid_artifact"

    missing_version = copy.deepcopy(payload)
    missing_version["model_version"] = ""
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(missing_version))
    assert exc.value.code == "model_artifact_corrupted"

    bad_thresholds = copy.deepcopy(payload)
    bad_thresholds["thresholds"]["medium"] = 0.99
    bad_thresholds["thresholds"]["high"] = 0.2
    with pytest.raises(FraudModelError) as exc:
        FraudModel.from_artifact(_rehash(bad_thresholds))
    assert exc.value.code == "invalid_thresholds"

    if payload["backend"] == "gradient_boosted_trees":
        extra_tree = copy.deepcopy(payload)
        extra_tree["trees"] = []
        with pytest.raises(FraudModelError) as exc:
            FraudModel.from_artifact(_rehash(extra_tree))
        assert exc.value.code == "model_artifact_corrupted"
        bad_tree = copy.deepcopy(payload)
        bad_tree["trees"][0] = {"feature": 99999, "threshold": 0.0, "value": 0.0, "left": {"value": 0.0}, "right": {"value": 0.0}}
        with pytest.raises(FraudModelError) as exc:
            FraudModel.from_artifact(_rehash(bad_tree))
        assert exc.value.code == "model_artifact_corrupted"
        bad_edges = copy.deepcopy(payload)
        bad_edges["edges"] = [[1.0]]
        with pytest.raises(FraudModelError) as exc:
            FraudModel.from_artifact(_rehash(bad_edges))
        assert exc.value.code == "model_artifact_corrupted"
    else:
        bad_weights = copy.deepcopy(payload)
        bad_weights["weights"] = [0.0]
        with pytest.raises(FraudModelError) as exc:
            FraudModel.from_artifact(_rehash(bad_weights))
        assert exc.value.code == "model_artifact_corrupted"
        bad_scales = copy.deepcopy(payload)
        bad_scales["scales"] = [0.0] * len(FEATURE_NAMES)
        with pytest.raises(FraudModelError) as exc:
            FraudModel.from_artifact(_rehash(bad_scales))
        assert exc.value.code == "model_artifact_corrupted"


@pytest.mark.parametrize("factory", [gbt_model, logreg_model])
def test_score_validates_feature_vector_schema_hash_and_values(factory):
    model = factory()
    good = rich_vector()
    wrong_schema = FeatureVector(schema_version="fraud-features-v0", values=good.values)
    with pytest.raises(FraudModelError) as exc:
        model.score(wrong_schema)
    assert exc.value.code == "feature_schema_mismatch"
    with pytest.raises(FraudModelError) as exc:
        model.score("not a vector")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_feature_type"
    # Bypass build_feature_vector validation: out-of-range value is still rejected by the model.
    bad_values = list(good.values)
    bad_values[0] = 1e9
    with pytest.raises(FraudModelError) as exc:
        model.score(FeatureVector(schema_version=FEATURE_SCHEMA_VERSION, values=tuple(bad_values)))
    assert exc.value.code == "feature_out_of_range"
    nan_values = list(good.values)
    nan_values[0] = float("nan")
    with pytest.raises(FraudModelError) as exc:
        model.score(FeatureVector(schema_version=FEATURE_SCHEMA_VERSION, values=tuple(nan_values)))
    assert exc.value.code == "non_finite_feature"


def test_non_finite_model_output_is_treated_as_indeterminate():
    model = gbt_model()
    vector = rich_vector()
    model._score_margin = lambda x: (float("nan"), [0.0] * len(FEATURE_NAMES), None)  # type: ignore[method-assign]
    result = model.score(vector)
    assert result.status == "INDETERMINATE"
    assert result.indeterminate_reason == "NON_FINITE_MODEL_OUTPUT"
    assert result.score is None and result.risk_score is None
    with pytest.raises(FraudModelError) as exc:
        model.raw_anomaly_score(vector)
    assert exc.value.code == "non_finite_model_output"

    model2 = gbt_model()
    model2._score_margin = lambda x: (1.0, [float("inf")] + [0.0] * (len(FEATURE_NAMES) - 1), None)  # type: ignore[method-assign]
    assert model2.score(vector).indeterminate_reason == "NON_FINITE_MODEL_OUTPUT"


def test_constructor_and_threshold_validation():
    medians = [0.0] * len(FEATURE_NAMES)
    with pytest.raises(FraudModelError) as exc:
        GradientBoostedTreesModel(model_version="v", base_margin=0.0, edges=[[] for _ in FEATURE_NAMES], trees=[{"value": 0.0}], params={}, medians=medians, thresholds={"medium": 1.5})
    assert exc.value.code == "invalid_thresholds"
    with pytest.raises(FraudModelError):
        GradientBoostedTreesModel(model_version="v", base_margin=0.0, edges=[[] for _ in FEATURE_NAMES], trees=[{"value": 0.0}], params={}, medians=medians, thresholds={"medium": 0.7, "high": 0.6, "critical": 0.9})
    with pytest.raises(FraudModelError):
        GradientBoostedTreesModel(model_version="v", base_margin=0.0, edges=[[] for _ in FEATURE_NAMES], trees=[{"value": 0.0}], params={}, medians=medians, thresholds=[])
    with pytest.raises(FraudModelError) as exc:
        GradientBoostedTreesModel(model_version="v", base_margin=0.0, edges=[[] for _ in FEATURE_NAMES], trees=[{"value": 0.0}], params={}, medians=medians, thresholds={"medium": float("nan")})
    assert exc.value.code == "invalid_thresholds"
    with pytest.raises(FraudModelError) as exc:
        GradientBoostedTreesModel(model_version="v", base_margin=float("nan"), edges=[[] for _ in FEATURE_NAMES], trees=[{"value": 0.0}], params={}, medians=medians)
    assert exc.value.code == "model_artifact_corrupted"
    with pytest.raises(FraudModelError) as exc:
        GradientBoostedTreesModel(model_version="v", base_margin=0.0, edges=[[] for _ in FEATURE_NAMES], trees=[{"value": float("inf")}], params={}, medians=medians)
    assert exc.value.code == "model_artifact_corrupted"
    with pytest.raises(FraudModelError):
        LogisticRegressionModel(model_version="v", weights=[0.0] * len(FEATURE_NAMES), bias=float("nan"), means=[0.0] * len(FEATURE_NAMES), scales=[1.0] * len(FEATURE_NAMES), params={}, medians=medians)
    with pytest.raises(FraudModelError):
        GradientBoostedTreesModel(model_version="", base_margin=0.0, edges=[[] for _ in FEATURE_NAMES], trees=[{"value": 0.0}], params={}, medians=medians)


def test_risk_level_boundaries():
    thresholds = {"medium": 0.5, "high": 0.7, "critical": 0.9}
    assert risk_level_from_score(0.0, thresholds) == "LOW"
    assert risk_level_from_score(0.4999, thresholds) == "LOW"
    assert risk_level_from_score(0.5, thresholds) == "MEDIUM"
    assert risk_level_from_score(0.6999, thresholds) == "MEDIUM"
    assert risk_level_from_score(0.7, thresholds) == "HIGH"
    assert risk_level_from_score(0.8999, thresholds) == "HIGH"
    assert risk_level_from_score(0.9, thresholds) == "CRITICAL"
    assert risk_level_from_score(1.0, thresholds) == "CRITICAL"
    assert DEFAULT_THRESHOLDS["medium"] <= DEFAULT_THRESHOLDS["high"] <= DEFAULT_THRESHOLDS["critical"]


def test_fit_backend_dispatch_and_unknown_backend():
    import cipherus.fraud_model as module

    X, y = synthetic_rows(30)
    with pytest.raises(FraudModelError) as exc:
        module.fit_backend("unknown", X, y, model_version="v")
    assert exc.value.code == "unsupported_backend"
    model = module.fit_backend("logistic_regression", X, y, model_version="v", params=dict(TINY_LOGREG_PARAMS))
    assert isinstance(model, LogisticRegressionModel)
    model2 = module.fit_backend("gradient_boosted_trees", X, y, model_version="v", params=dict(TINY_GBT_PARAMS))
    assert isinstance(model2, GradientBoostedTreesModel)
    with pytest.raises(FraudModelError):
        FraudModel.from_artifact({"format": ARTIFACT_FORMAT, "artifact_sha256": "x", "payload": {}})
