from __future__ import annotations

import copy
import json

import pytest

from cipherus.fraud_dataset import dataset_sha256, dataset_summary, load_dataset, write_dataset
from cipherus.fraud_features import FEATURE_SCHEMA_HASH, FEATURE_SCHEMA_VERSION, FraudFeatureContext, extract_features
from cipherus.fraud_model import FraudModelError, LogisticRegressionModel
from cipherus.fraud_training import (
    PreparedRow,
    TrainingConfig,
    FraudTrainingError,
    average_precision,
    evaluate_model_directory,
    evaluate_on_test,
    evaluate_scores,
    generate_dataset_summary,
    load_model_with_metadata,
    read_model_metadata,
    save_model,
    select_threshold,
    train_and_select,
)
from fraud_fixtures import NOW, make_vector, small_dataset, tiny_training


def rows(labels, *, difficult=None):
    difficult = difficult or [False] * len(labels)
    return [
        PreparedRow(
            sample_id=f"s{i}", group_id="g1", split="validation", label=label,
            difficult_benign=difficult[i], anomaly_tags=(), vector=make_vector(),
        )
        for i, label in enumerate(labels)
    ]


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def test_average_precision_hand_computed_and_ties():
    assert average_precision([1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1]) == pytest.approx(0.5 + 0.5 * (2 / 3))
    assert average_precision([0, 1], [0.5, 0.5]) == pytest.approx(0.5)
    assert average_precision([1, 0], [0.5, 0.5]) == pytest.approx(0.5)
    assert average_precision([1, 1, 1], [0.2, 0.5, 0.9]) == pytest.approx(1.0)
    assert average_precision([0, 0, 0], [0.2, 0.5, 0.9]) == 0.0
    assert average_precision([1, 0, 0], [0.9, 0.8, 0.1]) == pytest.approx(1.0)
    assert average_precision([0, 0, 1], [0.9, 0.8, 0.1]) == pytest.approx(1 / 3)
    with pytest.raises(FraudTrainingError):
        evaluate_scores(rows(["NORMAL"]), [0.1, 0.2], threshold=0.5)
    with pytest.raises(FraudTrainingError):
        evaluate_scores(rows(["NORMAL"]), [0.1], threshold=1.5)
    with pytest.raises(FraudTrainingError):
        evaluate_scores(rows(["NORMAL"]), [0.1], threshold=True)  # type: ignore[arg-type]


def test_evaluate_scores_confusion_matrix_rates_and_per_class():
    prepared = rows(
        ["NORMAL", "NORMAL", "SUSPICIOUS", "MANIPULATED", "DUPLICATE", "ANOMALOUS"],
        difficult=[False, True, False, False, False, False],
    )
    scores = [0.1, 0.6, 0.9, 0.4, 0.7, 0.95]
    metrics = evaluate_scores(prepared, scores, threshold=0.55)
    assert metrics["confusion_matrix"] == {"tp": 3, "fp": 1, "tn": 1, "fn": 1}
    assert metrics["precision"] == pytest.approx(0.75)
    assert metrics["recall"] == pytest.approx(0.75)
    assert metrics["f1"] == pytest.approx(0.75)
    assert metrics["accuracy"] == pytest.approx(4 / 6)
    assert metrics["false_positive_rate"] == pytest.approx(0.5)
    assert metrics["false_negative_rate"] == pytest.approx(0.25)
    assert metrics["specificity"] == pytest.approx(0.5)
    assert metrics["samples"] == 6 and metrics["positives"] == 4 and metrics["negatives"] == 2
    assert metrics["threshold"] == pytest.approx(0.55)
    assert metrics["per_class"]["NORMAL"] == {"count": 2, "flagged": 1, "flagged_rate": 0.5, "mean_score": 0.35}
    assert metrics["per_class"]["MANIPULATED"]["flagged"] == 0
    assert metrics["per_class"]["SUSPICIOUS"]["flagged_rate"] == 1.0
    assert metrics["per_class"]["DUPLICATE"]["flagged_rate"] == 1.0
    assert metrics["per_class"]["ANOMALOUS"]["mean_score"] == 0.95
    assert metrics["pr_auc"] == pytest.approx(average_precision([0, 0, 1, 1, 1, 1], scores))
    assert metrics["difficult_benign"] == {
        "count": 1, "false_positives": 1, "false_positive_rate": 1.0, "mean_score": 0.6,
    }
    # Changing the threshold changes predictions deterministically.
    strict = evaluate_scores(prepared, scores, threshold=0.8)
    assert strict["confusion_matrix"] == {"tp": 2, "fp": 0, "tn": 2, "fn": 2}
    assert strict["precision"] == 1.0
    assert strict["difficult_benign"]["false_positives"] == 0


# ---------------------------------------------------------------------------
# Threshold selection
# ---------------------------------------------------------------------------


def test_select_threshold_maximizes_f1_under_fpr_cap():
    labels = ["NORMAL"] * 4 + ["SUSPICIOUS"] * 3
    scores = [0.1, 0.2, 0.3, 0.4, 0.7, 0.8, 0.9]
    threshold, metrics = select_threshold(rows(labels), scores, max_fpr=0.05)
    assert threshold == pytest.approx(0.70)
    assert metrics["fpr_cap_met"] is True
    assert metrics["selection"] == "max_f1_under_fpr_cap"
    assert metrics["false_positive_rate"] == 0.0 and metrics["recall"] == 1.0 and metrics["f1"] == 1.0

    # Negative at 0.8 forces a higher threshold to respect the FPR cap.
    scores2 = [0.1, 0.2, 0.3, 0.8, 0.7, 0.75, 0.9]
    threshold2, metrics2 = select_threshold(rows(labels), scores2, max_fpr=0.05)
    assert threshold2 == pytest.approx(0.85, abs=0.051)
    assert metrics2["fpr_cap_met"] is True
    assert metrics2["false_positive_rate"] <= 0.05


def test_select_threshold_fallback_when_no_threshold_meets_fpr_cap():
    labels = ["NORMAL", "NORMAL"] + ["SUSPICIOUS"] * 3
    scores = [0.84, 0.84, 0.80, 0.82, 0.84]
    threshold, metrics = select_threshold(rows(labels), scores, max_fpr=0.0, threshold_min=0.20, threshold_max=0.84)
    assert metrics["fpr_cap_met"] is False
    assert metrics["selection"] == "no_threshold_met_fpr_cap_lowest_fpr_with_recall"
    assert threshold == pytest.approx(0.80)
    assert metrics["false_positive_rate"] == 1.0 and metrics["recall"] == 1.0
    with pytest.raises(FraudTrainingError) as exc:
        select_threshold(rows(["NORMAL", "NORMAL"]), [0.1, 0.2])
    assert exc.value.code == "invalid_validation_split"


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------


def test_training_config_validation():
    with pytest.raises(FraudTrainingError):
        TrainingConfig(backend="magic")
    with pytest.raises(FraudTrainingError):
        TrainingConfig(seed=-1)
    for bad in (1.0, -0.1, "0.1", True):
        with pytest.raises(FraudTrainingError):
            TrainingConfig(max_fpr=bad)  # type: ignore[arg-type]
    with pytest.raises(FraudTrainingError):
        TrainingConfig(threshold_min=0.8, threshold_max=0.2)
    config = TrainingConfig()
    dumped = config.to_dict()
    assert dumped["backend"] == "auto" and dumped["seed"] == 42
    assert "gbt_params" in dumped and "logistic_params" in dumped


def test_train_and_select_small_dataset():
    dataset, metadata, result = tiny_training()
    assert result.selected_backend == "gradient_boosted_trees"
    assert result.model.backend == "gradient_boosted_trees"
    assert result.model.model_version == "fraud-gbt-v1"
    assert result.test_split_not_used is True
    assert result.model.dataset_hash == metadata["dataset_sha256"]
    assert result.model.dataset_version == dataset["dataset_version"]
    assert result.model.trained_at == NOW
    validation = result.validation_metrics
    assert validation["fpr_cap_met"] in (True, False)
    assert validation["samples"] == sum(1 for s in dataset["samples"] if s["split"] == "validation")
    summary = result.validation_summary
    assert summary["selected_on"] == "validation"
    assert summary["test_split_used"] is False
    assert summary["train_samples"] == sum(1 for s in dataset["samples"] if s["split"] == "train")
    assert summary["validation_samples"] == validation["samples"]
    assert summary["train_groups"] + summary["validation_groups"] <= len(dataset["entity_groups"])
    thresholds = result.model.thresholds
    assert 0.0 < thresholds["medium"] <= thresholds["high"] <= thresholds["critical"] < 1.0
    assert thresholds["medium"] == pytest.approx(validation["threshold"])
    assert thresholds["min_coverage"] == 0.55
    metrics = result.model.training_metrics
    assert metrics["test_split_used"] is False
    assert metrics["threshold_selection"]["selected_on"] == "validation"
    assert len(metrics["backend_comparison"]) == 1
    assert result.to_dict()["artifact_sha256"] == result.model.artifact_hash
    assert result.to_dict()["test_split_not_used"] is True


def test_training_is_reproducible_with_fixed_seed_and_timestamp():
    _, _, first = tiny_training(now=NOW)
    _, _, second = tiny_training(now=NOW)
    assert first.model.artifact_hash == second.model.artifact_hash
    assert first.to_dict() == second.to_dict()
    _, _, later = tiny_training(now=NOW + 100)
    assert later.model.artifact_hash != first.model.artifact_hash  # trained_at is part of the artifact


def test_training_never_uses_the_test_split():
    dataset, metadata, baseline = tiny_training()
    altered = copy.deepcopy(dataset)
    test_samples = [sample for sample in altered["samples"] if sample["split"] == "test"]
    original_labels = [sample["label"] for sample in test_samples]
    # Permute labels only inside test: class counts are preserved, test targets change.
    for sample, label in zip(test_samples, list(reversed(original_labels))):
        sample["label"] = label
    assert [s["label"] for s in test_samples] != original_labels
    from fraud_fixtures import TINY_GBT_PARAMS, TINY_LOGREG_PARAMS

    changed = train_and_select(
        altered, dataset_metadata=metadata,
        config=TrainingConfig(backend="gradient_boosted_trees", gbt_params=dict(TINY_GBT_PARAMS), logistic_params=dict(TINY_LOGREG_PARAMS)),
        now=NOW,
    )
    assert changed.model.artifact_hash == baseline.model.artifact_hash
    assert changed.validation_metrics == baseline.validation_metrics
    assert changed.comparison == baseline.comparison
    # The untouched-test evaluation sees the altered labels, proving test is only used there.
    report_baseline = evaluate_on_test(baseline.model, dataset, metadata=metadata)
    report_changed = evaluate_on_test(changed.model, altered, metadata=metadata)
    assert report_changed["metrics"]["confusion_matrix"] != report_baseline["metrics"]["confusion_matrix"]


def test_backend_comparison_and_forced_backend():
    dataset, metadata, auto = tiny_training(backend="auto")
    assert len(auto.comparison) == 2
    assert {entry["backend"] for entry in auto.comparison} == {"gradient_boosted_trees", "logistic_regression"}
    assert auto.selected_backend == auto.comparison[0]["backend"]
    for entry in auto.comparison:
        assert set(entry["validation"]) >= {"precision", "recall", "f1", "false_positive_rate", "pr_auc", "confusion_matrix"}
        assert 0.20 <= entry["selected_threshold"] <= 0.85
    first = auto.comparison[0]
    second = auto.comparison[1]
    # Ranking: FPR-cap compliance, then F1, then FPR, then PR-AUC, then precision.
    assert (0 if first["fpr_cap_met"] else 1, -first["validation"]["f1"], first["validation"]["false_positive_rate"]) <= (
        0 if second["fpr_cap_met"] else 1, -second["validation"]["f1"], second["validation"]["false_positive_rate"]
    )

    _, _, logistic = tiny_training(backend="logistic_regression")
    assert logistic.selected_backend == "logistic_regression"
    assert isinstance(logistic.model, LogisticRegressionModel)
    assert len(logistic.comparison) == 1
    assert logistic.model.model_version == "fraud-logreg-v1"


def test_training_rejects_invalid_inputs():
    dataset = small_dataset()
    with pytest.raises(Exception):
        train_and_select(dataset, config=TrainingConfig(backend="magic"))
    broken = copy.deepcopy(dataset)
    broken["samples"][0]["label"] = "BAD"
    with pytest.raises(Exception):
        train_and_select(broken)
    with pytest.raises(FraudTrainingError) as exc:
        train_and_select(dataset, now=-1)
    assert exc.value.code == "invalid_timestamp"
    # A dataset without a validation split cannot be trained.
    no_val = copy.deepcopy(dataset)
    for sample in no_val["samples"]:
        if sample["split"] == "validation":
            sample["split"] = "train"
    for gid, split in list(no_val["entity_groups"].items()):
        if split == "validation":
            no_val["entity_groups"][gid] = "train"
    with pytest.raises(Exception):
        train_and_select(no_val)


# ---------------------------------------------------------------------------
# Artifact metadata
# ---------------------------------------------------------------------------


def test_save_and_load_model_with_metadata_roundtrip(tmp_path):
    dataset, metadata, result = tiny_training()
    saved = save_model(result, tmp_path, extra_metadata={"note": "test artifact"})
    assert saved["model_version"] == "fraud-gbt-v1"
    assert saved["artifact_sha256"] == result.model.artifact_hash
    assert saved["artifact_file"] == "fraud-gbt-v1.json"
    assert saved["note"] == "test artifact"
    assert saved["test_split_used_for_training_or_selection"] is False
    assert saved["validation_metrics"] == result.validation_metrics
    assert saved["dataset_hash"] == metadata["dataset_sha256"]
    assert (tmp_path / "fraud-gbt-v1.json").is_file()
    assert (tmp_path / "fraud-gbt-v1.meta.json").is_file()
    latest = json.loads((tmp_path / "latest.json").read_text(encoding="utf-8"))
    assert latest["model_version"] == "fraud-gbt-v1" and latest["artifact_sha256"] == saved["artifact_sha256"]

    model, loaded_meta = load_model_with_metadata(tmp_path)
    assert loaded_meta == saved
    assert model.artifact_hash == saved["artifact_sha256"]
    model2, meta2 = load_model_with_metadata(tmp_path, model_version="fraud-gbt-v1")
    assert model2.artifact_hash == model.artifact_hash and meta2 == saved
    read = read_model_metadata(tmp_path)
    assert read["artifact_sha256"] == saved["artifact_sha256"]

    # Tampered artifact -> checksum mismatch.
    artifact_path = tmp_path / "fraud-gbt-v1.json"
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    artifact["payload"]["medians"][0] = 1.0
    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(tmp_path)
    assert exc.value.code == "model_artifact_hash_mismatch"

    # Restore artifact, tamper metadata checksum -> mismatch.
    model.save(artifact_path)
    meta_path = tmp_path / "fraud-gbt-v1.meta.json"
    meta_obj = json.loads(meta_path.read_text(encoding="utf-8"))
    meta_obj["artifact_sha256"] = "0" * 64
    meta_path.write_text(json.dumps(meta_obj), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(tmp_path)
    assert exc.value.code == "model_artifact_hash_mismatch"

    # Backend mismatch in metadata.
    meta_obj = json.loads((tmp_path / "fraud-gbt-v1.meta.json").read_text(encoding="utf-8"))
    meta_obj["artifact_sha256"] = saved["artifact_sha256"]
    meta_obj["backend"] = "logistic_regression"
    meta_path.write_text(json.dumps(meta_obj), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(tmp_path)
    assert exc.value.code == "model_metadata_mismatch"

    # Incompatible schema in metadata.
    meta_obj["backend"] = "gradient_boosted_trees"
    meta_obj["feature_schema_version"] = "fraud-features-v0"
    meta_path.write_text(json.dumps(meta_obj), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(tmp_path)
    assert exc.value.code == "feature_schema_mismatch"


def test_metadata_and_model_lookup_errors(tmp_path):
    with pytest.raises(FraudModelError) as exc:
        read_model_metadata(tmp_path)
    assert exc.value.code == "model_not_found"
    with pytest.raises(FraudModelError) as exc:
        load_model_with_metadata(tmp_path, model_version="missing-v1")
    assert exc.value.code == "model_not_found"
    with pytest.raises(FraudModelError) as exc:
        read_model_metadata(tmp_path, model_version="../escape")
    assert exc.value.code == "invalid_model_version"
    (tmp_path / "latest.json").write_text("{bad", encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        read_model_metadata(tmp_path)
    assert exc.value.code == "model_metadata_corrupted"
    (tmp_path / "latest.json").write_text(json.dumps({"model_version": "v", "metadata_file": "../x.meta.json"}), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        read_model_metadata(tmp_path)
    assert exc.value.code == "model_not_found"
    (tmp_path / "v.meta.json").write_text(json.dumps({"model_version": "v", "artifact_file": "../artifact.json", "artifact_sha256": "a" * 64, "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_schema_hash": FEATURE_SCHEMA_HASH}), encoding="utf-8")
    with pytest.raises(FraudModelError) as exc:
        read_model_metadata(tmp_path, model_version="v")
    assert exc.value.code == "model_metadata_corrupted"


# ---------------------------------------------------------------------------
# Evaluation on untouched test
# ---------------------------------------------------------------------------


def test_evaluate_on_test_report_is_consistent_and_isolated():
    dataset, metadata, result = tiny_training(groups=8)
    report = evaluate_on_test(result.model, dataset, metadata={"artifact_sha256": result.model.artifact_hash})
    assert report["report_version"] == "fraud-evaluation-v1"
    assert report["split"] == "test" and report["untouched_test_split"] is True
    assert report["synthetic_only"] is True
    assert report["model_version"] == result.model.model_version
    assert report["backend"] == "gradient_boosted_trees"
    assert report["artifact_sha256"] == result.model.artifact_hash
    assert report["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert report["dataset_version"] == dataset["dataset_version"]
    assert report["dataset_sha256"] == dataset_sha256(dataset)
    assert report["decision_threshold"] == pytest.approx(result.model.thresholds["medium"])
    metrics = report["metrics"]
    test_samples = [s for s in dataset["samples"] if s["split"] == "test"]
    assert metrics["samples"] == len(test_samples)
    cm = metrics["confusion_matrix"]
    assert cm["tp"] + cm["fp"] + cm["tn"] + cm["fn"] == len(test_samples)
    assert report["false_positive_analysis"]["count"] == cm["fp"]
    assert report["false_negative_analysis"]["count"] == cm["fn"]
    assert len(report["false_positive_analysis"]["examples"]) <= 25
    assert len(report["false_negative_analysis"]["examples"]) <= 25
    assert report["test_groups"] == len({s["group_id"] for s in test_samples})
    assert report["test_groups"] < len(dataset["entity_groups"])
    assert report["validation_metrics"] is None
    assert report["backend_comparison_on_validation"] == []
    expected_indeterminate = sum(
        1
        for sample in test_samples
        if extract_features(FraudFeatureContext.from_dict(sample["input"])).coverage() < result.model.thresholds["min_coverage"]
    )
    assert report["coverage_gate"]["min_coverage"] == result.model.thresholds["min_coverage"]
    assert report["coverage_gate"]["indeterminate_samples"] == expected_indeterminate
    # The report does not label validation metrics as test performance.
    with_meta = evaluate_on_test(
        result.model, dataset,
        metadata={"artifact_sha256": result.model.artifact_hash, "backend_comparison": list(result.comparison), "validation_metrics": result.validation_metrics},
    )
    assert with_meta["validation_metrics"]["samples"] != metrics["samples"]
    assert with_meta["backend_comparison_on_validation"] == list(result.comparison)


def test_evaluate_model_directory_and_dataset_mismatch(tmp_path):
    dataset_dir = tmp_path / "dataset"
    model_dir = tmp_path / "model"
    meta = write_dataset(dataset_dir, seed=101, params={"groups": 6, "samples_per_group": 10})
    dataset, loaded_meta = load_dataset(dataset_dir)
    result = train_and_select(dataset, dataset_metadata=loaded_meta, config=TrainingConfig(backend="logistic_regression", logistic_params={"epochs": 20, "learning_rate": 0.1, "l2": 0.01}), now=NOW)
    save_model(result, model_dir)
    out_path = tmp_path / "report.json"
    report = evaluate_model_directory(model_dir, dataset_dir, out_path=out_path)
    assert report["model_version"] == "fraud-logreg-v1"
    assert report["backend"] == "logistic_regression"
    assert report["dataset_sha256"] == meta["dataset_sha256"]
    assert report["untouched_test_split"] is True
    assert report["dataset_generation_params"] == meta["generation_params"]
    assert out_path.is_file()
    saved_report = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved_report["metrics"] == report["metrics"]

    other_dir = tmp_path / "other-dataset"
    write_dataset(other_dir, seed=202, params={"groups": 6, "samples_per_group": 10})
    with pytest.raises(FraudTrainingError) as exc:
        evaluate_model_directory(model_dir, other_dir)
    assert exc.value.code == "dataset_mismatch"
    with pytest.raises(FraudTrainingError) as exc:
        evaluate_on_test("not a model", dataset)  # type: ignore[arg-type]
    assert exc.value.code == "invalid_model"


def test_generate_dataset_summary_helper_matches_dataset_summary():
    dataset = small_dataset()
    assert generate_dataset_summary(dataset) == dataset_summary(dataset)
