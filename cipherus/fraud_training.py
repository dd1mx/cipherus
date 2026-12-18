"""Reproducible training, threshold selection and evaluation for fraud models.

Methodology:

* features come only from the versioned ``fraud-features-v1`` schema;
* train / validation / test splits are separated by synthetic issuer group;
* the decision threshold is selected on **validation** only under a false
  positive rate cap (default 5%);
* candidate backends are compared on validation, the winner is saved as a JSON
  artifact and the untouched test split is evaluated separately by
  :func:`evaluate_on_test`.

Reported metrics are synthetic-dataset metrics and do not establish real-world
fraud-detection performance.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .fraud_dataset import (
    LABELS,
    POSITIVE_LABELS,
    dataset_sha256,
    dataset_summary,
    load_dataset,
    validate_dataset,
)
from .fraud_features import (
    FEATURE_SCHEMA_HASH,
    FEATURE_SCHEMA_VERSION,
    FeatureVector,
    FraudFeatureContext,
    extract_features,
)
from .fraud_model import (
    ARTIFACT_FORMAT,
    DEFAULT_THRESHOLDS,
    SUPPORTED_BACKENDS,
    FraudModel,
    FraudModelError,
    fit_backend,
)

GTB_BACKEND = "gradient_boosted_trees"
LOGREG_BACKEND = "logistic_regression"
DEFAULT_MODEL_VERSION = "fraud-gbt-v1"
SHORT_NAMES = {GTB_BACKEND: "gbt", LOGREG_BACKEND: "logreg"}

# Repository-relative defaults (independent of the current working directory).
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_DIR = PROJECT_ROOT / "data" / "fraud" / "v1"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "models" / "fraud"


class FraudTrainingError(ValueError):
    """Structured training/evaluation failure."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


@dataclass(frozen=True)
class TrainingConfig:
    backend: str = "auto"  # auto | gradient_boosted_trees | logistic_regression
    seed: int = 42
    max_fpr: float = 0.05
    threshold_min: float = 0.20
    threshold_max: float = 0.85
    gbt_params: dict[str, Any] = field(default_factory=lambda: {
        "n_estimators": 60,
        "learning_rate": 0.08,
        "max_depth": 3,
        "min_samples_leaf": 8,
        "l2_leaf": 1.0,
        "n_bins": 24,
        "seed": 42,
    })
    logistic_params: dict[str, Any] = field(default_factory=lambda: {
        "epochs": 250,
        "learning_rate": 0.08,
        "l2": 0.01,
    })

    def __post_init__(self) -> None:
        if self.backend not in ("auto",) + SUPPORTED_BACKENDS:
            raise FraudTrainingError("invalid_config", f"unsupported backend {self.backend!r}")
        if type(self.seed) is not int or self.seed < 0:
            raise FraudTrainingError("invalid_config", "seed must be a non-negative integer")
        if isinstance(self.max_fpr, bool) or not isinstance(self.max_fpr, (int, float)) or not (0.0 <= float(self.max_fpr) < 1.0):
            raise FraudTrainingError("invalid_config", "max_fpr must be in [0, 1)")
        if not (0.0 < self.threshold_min < self.threshold_max < 1.0):
            raise FraudTrainingError("invalid_config", "threshold bounds must satisfy 0 < min < max < 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "seed": self.seed,
            "max_fpr": self.max_fpr,
            "threshold_min": self.threshold_min,
            "threshold_max": self.threshold_max,
            "gbt_params": dict(self.gbt_params),
            "logistic_params": dict(self.logistic_params),
        }


# ---------------------------------------------------------------------------
# Data preparation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PreparedRow:
    sample_id: str
    group_id: str
    split: str
    label: str
    difficult_benign: bool
    anomaly_tags: tuple[str, ...]
    vector: FeatureVector


def prepare_samples(samples: Sequence[Mapping[str, Any]]) -> list[PreparedRow]:
    rows: list[PreparedRow] = []
    for sample in samples:
        try:
            context = FraudFeatureContext.from_dict(sample["input"])
            vector = extract_features(context)
        except Exception as exc:
            raise FraudTrainingError("invalid_sample_input", f"cannot extract features for {sample.get('sample_id')}: {exc}") from exc
        rows.append(
            PreparedRow(
                sample_id=str(sample["sample_id"]),
                group_id=str(sample["group_id"]),
                split=str(sample["split"]),
                label=str(sample["label"]),
                difficult_benign=bool(sample.get("difficult_benign", False)),
                anomaly_tags=tuple(sample.get("anomaly_tags", ())),
                vector=vector,
            )
        )
    return rows


def _rows_for_split(rows: Sequence[PreparedRow], split: str) -> list[PreparedRow]:
    selected = [row for row in rows if row.split == split]
    if not selected:
        raise FraudTrainingError("empty_split", f"dataset has no rows for split {split!r}")
    return selected


def _matrix(rows: Sequence[PreparedRow]) -> tuple[list[list[float | None]], list[int]]:
    X = [list(row.vector.values) for row in rows]
    y = [1 if row.label in POSITIVE_LABELS else 0 for row in rows]
    return X, y


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def _safe_div(numerator: float, denominator: float) -> float:
    return float(numerator) / float(denominator) if denominator else 0.0


def average_precision(y_true: Sequence[int], scores: Sequence[float]) -> float:
    """Deterministic average precision (area under the precision-recall curve)."""
    pairs = sorted(zip(scores, y_true), key=lambda pair: (-pair[0], -pair[1]))
    positives = sum(1 for label in y_true if label == 1)
    if positives == 0:
        return 0.0
    tp = 0
    fp = 0
    ap = 0.0
    previous_recall = 0.0
    index = 0
    total = len(pairs)
    while index < total:
        # Process ties in score together to avoid order-dependent AP.
        score = pairs[index][0]
        next_index = index
        while next_index < total and pairs[next_index][0] == score:
            if pairs[next_index][1] == 1:
                tp += 1
            else:
                fp += 1
            next_index += 1
        recall = tp / positives
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        ap += (recall - previous_recall) * precision
        previous_recall = recall
        index = next_index
    return float(ap)


def evaluate_scores(
    rows: Sequence[PreparedRow],
    scores: Sequence[float],
    *,
    threshold: float,
) -> dict[str, Any]:
    """Compute binary and per-class metrics for one split at ``threshold``."""
    if len(rows) != len(scores):
        raise FraudTrainingError("invalid_scores", "rows and scores must have equal length")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not (0.0 <= float(threshold) <= 1.0):
        raise FraudTrainingError("invalid_threshold", "threshold must be in [0, 1]")
    y_true = [1 if row.label in POSITIVE_LABELS else 0 for row in rows]
    y_pred = [1 if score >= threshold else 0 for score in scores]
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    fpr = _safe_div(fp, fp + tn)
    fnr = _safe_div(fn, fn + tp)
    per_class: dict[str, dict[str, Any]] = {}
    for label in LABELS:
        indices = [i for i, row in enumerate(rows) if row.label == label]
        if not indices:
            per_class[label] = {"count": 0, "flagged": 0, "flagged_rate": 0.0, "mean_score": 0.0}
            continue
        flagged = sum(y_pred[i] for i in indices)
        per_class[label] = {
            "count": len(indices),
            "flagged": flagged,
            "flagged_rate": round(_safe_div(flagged, len(indices)), 6),
            "mean_score": round(sum(scores[i] for i in indices) / len(indices), 6),
        }
    benign_indices = [i for i, row in enumerate(rows) if row.label == "NORMAL" and row.difficult_benign]
    benign_fp = sum(y_pred[i] for i in benign_indices)
    return {
        "threshold": round(float(threshold), 6),
        "samples": len(rows),
        "positives": sum(y_true),
        "negatives": len(y_true) - sum(y_true),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "accuracy": round(_safe_div(tp + tn, len(rows)), 6),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 6),
        "specificity": round(1.0 - fpr, 6),
        "pr_auc": round(average_precision(y_true, list(scores)), 6),
        "per_class": per_class,
        "difficult_benign": {
            "count": len(benign_indices),
            "false_positives": benign_fp,
            "false_positive_rate": round(_safe_div(benign_fp, len(benign_indices)), 6),
            "mean_score": round(sum(scores[i] for i in benign_indices) / len(benign_indices), 6) if benign_indices else 0.0,
        },
    }


def select_threshold(
    rows: Sequence[PreparedRow],
    scores: Sequence[float],
    *,
    max_fpr: float = 0.05,
    threshold_min: float = 0.20,
    threshold_max: float = 0.85,
    step: float = 0.01,
) -> tuple[float, dict[str, Any]]:
    """Select a decision threshold on validation data under an FPR cap.

    Maximizes F1 among thresholds with ``false_positive_rate <= max_fpr``;
    ties break by lower FPR, then higher threshold. If no threshold meets the
    cap, the lowest-FPR threshold with non-zero recall is chosen and the result
    is marked ``fpr_cap_met=False``.
    """
    y_true = [1 if row.label in POSITIVE_LABELS else 0 for row in rows]
    if len(set(y_true)) < 2:
        raise FraudTrainingError("invalid_validation_split", "validation split must contain both classes")
    grid: list[float] = []
    value = float(threshold_min)
    while value <= float(threshold_max) + 1e-9:
        grid.append(round(value, 6))
        value += step
    evaluated: list[tuple[float, dict[str, Any]]] = [(t, evaluate_scores(rows, scores, threshold=t)) for t in grid]
    feasible = [(t, m) for t, m in evaluated if m["false_positive_rate"] <= float(max_fpr) + 1e-12]
    if feasible:
        best_t, best_m = max(
            feasible,
            key=lambda pair: (pair[1]["f1"], -pair[1]["false_positive_rate"], pair[0]),
        )
        best_m = dict(best_m)
        best_m["fpr_cap_met"] = True
        best_m["selection"] = "max_f1_under_fpr_cap"
        return float(best_t), best_m
    # Fallback: at least some recall, otherwise highest threshold.
    with_recall = [(t, m) for t, m in evaluated if m["recall"] > 0]
    if with_recall:
        best_t, best_m = min(with_recall, key=lambda pair: (pair[1]["false_positive_rate"], -pair[1]["recall"], -pair[0]))
    else:
        best_t, best_m = max(evaluated, key=lambda pair: pair[0])
    best_m = dict(best_m)
    best_m["fpr_cap_met"] = False
    best_m["selection"] = "no_threshold_met_fpr_cap_lowest_fpr_with_recall"
    return float(best_t), best_m


def _derived_thresholds(medium: float) -> dict[str, float]:
    medium = max(0.05, min(0.9, float(medium)))
    high = min(0.90, max(medium + 0.18, 0.65))
    critical = min(0.97, max(high + 0.12, 0.88))
    return {"medium": round(medium, 6), "high": round(high, 6), "critical": round(critical, 6), "min_coverage": 0.55}


# ---------------------------------------------------------------------------
# Training and artifact persistence
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrainingResult:
    model: FraudModel
    selected_backend: str
    comparison: tuple[dict[str, Any], ...]
    validation_metrics: dict[str, Any]
    validation_summary: dict[str, Any]
    test_split_not_used: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model.model_version,
            "backend": self.model.backend,
            "artifact_sha256": self.model.artifact_hash,
            "feature_schema_version": self.model.feature_schema_version,
            "feature_schema_hash": self.model.feature_schema_hash,
            "dataset_version": self.model.dataset_version,
            "dataset_hash": self.model.dataset_hash,
            "thresholds": dict(self.model.thresholds),
            "validation": self.validation_metrics,
            "comparison": list(self.comparison),
            "test_split_not_used": self.test_split_not_used,
        }


def train_and_select(
    dataset: Mapping[str, Any],
    *,
    dataset_metadata: Mapping[str, Any] | None = None,
    config: TrainingConfig | None = None,
    now: int | None = None,
) -> TrainingResult:
    """Train candidate backend(s) on train, select on validation, never touch test."""
    validate_dataset(dataset)
    cfg = config or TrainingConfig()
    current = int(time.time()) if now is None else now
    if type(current) is not int or current < 0:
        raise FraudTrainingError("invalid_timestamp", "now must be a non-negative integer")
    metadata = dict(dataset_metadata or {})
    dataset_hash = metadata.get("dataset_sha256") or dataset_sha256(dataset)

    rows = prepare_samples(dataset["samples"])
    train_rows = _rows_for_split(rows, "train")
    val_rows = _rows_for_split(rows, "validation")
    X_train, y_train = _matrix(train_rows)
    backends = list(SUPPORTED_BACKENDS) if cfg.backend == "auto" else [cfg.backend]
    trained: list[tuple[FraudModel, str, float, dict[str, Any]]] = []
    comparison: list[dict[str, Any]] = []
    for backend in backends:
        version = f"fraud-{SHORT_NAMES[backend]}-v1"
        params = cfg.gbt_params if backend == GTB_BACKEND else cfg.logistic_params
        gt_common = {
            "thresholds": DEFAULT_THRESHOLDS,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "feature_schema_hash": FEATURE_SCHEMA_HASH,
            "dataset_version": dataset.get("dataset_version"),
            "dataset_hash": dataset_hash,
            "training_config": {
                "config": cfg.to_dict(),
                "backend_params": dict(params),
                "model_version": version,
            },
            "trained_at": current,
        }
        candidate = fit_backend(
            backend, X_train, y_train,
            model_version=version,
            params=params,
            **gt_common,
        )
        val_scores = [candidate.raw_anomaly_score(row.vector) for row in val_rows]
        threshold, selected_metrics = select_threshold(
            val_rows, val_scores,
            max_fpr=cfg.max_fpr, threshold_min=cfg.threshold_min, threshold_max=cfg.threshold_max,
        )
        trained.append((candidate, backend, threshold, selected_metrics))
        comparison.append(
            {
                "backend": backend,
                "model_version": version,
                "selected_threshold": round(float(threshold), 6),
                "fpr_cap_met": bool(selected_metrics["fpr_cap_met"]),
                "validation": {
                    key: selected_metrics[key]
                    for key in (
                        "precision", "recall", "f1", "accuracy", "false_positive_rate",
                        "false_negative_rate", "pr_auc", "confusion_matrix", "per_class", "difficult_benign",
                    )
                },
            }
        )

    def rank(entry: dict[str, Any]) -> tuple[Any, ...]:
        val = entry["validation"]
        return (
            0 if entry["fpr_cap_met"] else 1,
            -val["f1"],
            val["false_positive_rate"],
            -val["pr_auc"],
            -val["precision"],
            entry["backend"],
        )

    comparison.sort(key=rank)
    winner_backend = comparison[0]["backend"]
    model, _, threshold, selected_metrics = next(item for item in trained if item[1] == winner_backend)
    model.thresholds = _derived_thresholds(threshold)
    model.training_metrics = {
        "validation": selected_metrics,
        "threshold_selection": {
            "selected_on": "validation",
            "threshold": round(float(threshold), 6),
            "max_fpr": cfg.max_fpr,
            "fpr_cap_met": bool(selected_metrics["fpr_cap_met"]),
        },
        "backend_comparison": comparison,
        "test_split_used": False,
    }
    return TrainingResult(
        model=model,
        selected_backend=winner_backend,
        comparison=tuple(comparison),
        validation_metrics=selected_metrics,
        validation_summary={
            "train_samples": len(train_rows),
            "validation_samples": len(val_rows),
            "train_groups": len({row.group_id for row in train_rows}),
            "validation_groups": len({row.group_id for row in val_rows}),
            "selected_on": "validation",
            "test_split_used": False,
        },
    )


def save_model(
    result: TrainingResult,
    out_dir: str | Path,
    *,
    extra_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Save the model artifact + metadata + ``latest.json`` pointer."""
    model = result.model
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    artifact_file = f"{model.model_version}.json"
    artifact_path = target / artifact_file
    artifact_hash = model.save(artifact_path)
    metadata: dict[str, Any] = {
        "model_version": model.model_version,
        "backend": model.backend,
        "artifact_format": ARTIFACT_FORMAT,
        "artifact_file": artifact_file,
        "artifact_sha256": artifact_hash,
        "feature_schema_version": model.feature_schema_version,
        "feature_schema_hash": model.feature_schema_hash,
        "dataset_version": model.dataset_version,
        "dataset_hash": model.dataset_hash,
        "created_at": model.trained_at,
        "thresholds": dict(model.thresholds),
        "training_config": {
            "backend": result.selected_backend,
            "config": model.training_config.get("config", {}),
            "backend_params": model.training_config.get("backend_params", {}),
        },
        "validation_summary": dict(result.validation_summary),
        "validation_metrics": result.validation_metrics,
        "backend_comparison": list(result.comparison),
        "selected_backend": result.selected_backend,
        "test_split_used_for_training_or_selection": False,
        "synthetic_training_only": True,
    }
    if extra_metadata:
        metadata.update(dict(extra_metadata))
    meta_file = f"{model.model_version}.meta.json"
    (target / meta_file).write_text(json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    latest = {
        "model_version": model.model_version,
        "artifact_file": artifact_file,
        "metadata_file": meta_file,
        "artifact_sha256": artifact_hash,
        "backend": model.backend,
        "feature_schema_version": model.feature_schema_version,
        "dataset_version": model.dataset_version,
        "saved_at": model.trained_at,
    }
    (target / "latest.json").write_text(json.dumps(latest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def read_model_metadata(model_dir: str | Path, *, model_version: str | None = None) -> dict[str, Any]:
    """Read ``latest.json`` / ``<version>.meta.json`` without loading model weights."""
    directory = Path(model_dir)
    if model_version is None:
        latest_path = directory / "latest.json"
        if not latest_path.is_file():
            raise FraudModelError("model_not_found", f"no trained fraud model found in {directory}")
        try:
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            meta_file = latest["metadata_file"]
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise FraudModelError("model_metadata_corrupted", f"latest model pointer is invalid: {exc}") from exc
    else:
        if not isinstance(model_version, str) or "/" in model_version or "\\" in model_version or ".." in model_version:
            raise FraudModelError("invalid_model_version", "model_version must be a plain file name component")
        meta_file = f"{model_version}.meta.json"
    metadata_path = directory / meta_file
    if not metadata_path.is_file():
        raise FraudModelError("model_not_found", f"model metadata not found: {metadata_path}")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FraudModelError("model_metadata_corrupted", f"cannot read model metadata: {exc}") from exc
    if not isinstance(metadata, dict):
        raise FraudModelError("model_metadata_corrupted", "model metadata must be an object")
    for key in ("model_version", "artifact_file", "artifact_sha256", "feature_schema_version", "feature_schema_hash"):
        if not isinstance(metadata.get(key), str) or not metadata[key]:
            raise FraudModelError("model_metadata_corrupted", f"model metadata is missing {key!r}")
    if model_version is not None and metadata["model_version"] != model_version:
        raise FraudModelError("model_version_mismatch", "metadata model_version does not match requested version")
    if ".." in metadata["artifact_file"] or "/" in metadata["artifact_file"] or "\\" in metadata["artifact_file"]:
        raise FraudModelError("model_metadata_corrupted", "artifact_file must be a plain file name")
    return metadata


def load_model_with_metadata(
    model_dir: str | Path,
    *,
    model_version: str | None = None,
) -> tuple[FraudModel, dict[str, Any]]:
    """Load and verify a model artifact against its metadata checksum/version."""
    metadata = read_model_metadata(model_dir, model_version=model_version)
    if metadata["feature_schema_version"] != FEATURE_SCHEMA_VERSION or metadata["feature_schema_hash"] != FEATURE_SCHEMA_HASH:
        raise FraudModelError("feature_schema_mismatch", "stored model metadata uses an incompatible feature schema")
    artifact_path = Path(model_dir) / metadata["artifact_file"]
    model = FraudModel.load(
        artifact_path,
        expected_sha256=metadata["artifact_sha256"],
        expected_model_version=metadata["model_version"],
    )
    if model.backend != metadata.get("backend"):
        raise FraudModelError("model_metadata_mismatch", "artifact backend does not match metadata")
    if model.feature_schema_version != metadata["feature_schema_version"] or model.feature_schema_hash != metadata["feature_schema_hash"]:
        raise FraudModelError("feature_schema_mismatch", "artifact feature schema does not match metadata")
    return model, metadata


# ---------------------------------------------------------------------------
# Untouched test evaluation
# ---------------------------------------------------------------------------


def evaluate_on_test(
    model: FraudModel,
    dataset: Mapping[str, Any],
    *,
    metadata: Mapping[str, Any] | None = None,
    max_examples: int = 25,
) -> dict[str, Any]:
    """Evaluate a trained model on the dataset's untouched ``test`` split."""
    if not isinstance(model, FraudModel):
        raise FraudTrainingError("invalid_model", "model must be a FraudModel")
    validate_dataset(dataset)
    rows = _rows_for_split(prepare_samples(dataset["samples"]), "test")
    scores = [model.raw_anomaly_score(row.vector) for row in rows]
    threshold = float(model.thresholds["medium"])
    metrics = evaluate_scores(rows, scores, threshold=threshold)
    false_positives = sorted(
        (
            {
                "sample_id": row.sample_id,
                "group_id": row.group_id,
                "label": row.label,
                "score": round(score, 6),
                "difficult_benign": row.difficult_benign,
                "anomaly_tags": list(row.anomaly_tags),
            }
            for row, score in zip(rows, scores)
            if row.label not in POSITIVE_LABELS and score >= threshold
        ),
        key=lambda item: (-item["score"], item["sample_id"]),
    )
    false_negatives = sorted(
        (
            {
                "sample_id": row.sample_id,
                "group_id": row.group_id,
                "label": row.label,
                "score": round(score, 6),
                "anomaly_tags": list(row.anomaly_tags),
            }
            for row, score in zip(rows, scores)
            if row.label in POSITIVE_LABELS and score < threshold
        ),
        key=lambda item: (item["score"], item["sample_id"]),
    )
    # Production inference additionally applies the coverage gate; count how
    # often it would return INDETERMINATE on this test split.
    indeterminate = sum(1 for row in rows if row.vector.coverage() < model.thresholds["min_coverage"])
    meta = dict(metadata or {})
    return {
        "report_version": "fraud-evaluation-v1",
        "split": "test",
        "untouched_test_split": True,
        "synthetic_only": True,
        "model_version": model.model_version,
        "backend": model.backend,
        "artifact_sha256": meta.get("artifact_sha256", model.artifact_hash),
        "feature_schema_version": model.feature_schema_version,
        "feature_schema_hash": model.feature_schema_hash,
        "dataset_version": dataset.get("dataset_version"),
        "dataset_sha256": dataset_sha256(dataset),
        "decision_threshold": round(threshold, 6),
        "thresholds": dict(model.thresholds),
        "test_groups": len({row.group_id for row in rows}),
        "metrics": metrics,
        "coverage_gate": {
            "min_coverage": model.thresholds["min_coverage"],
            "indeterminate_samples": indeterminate,
            "indeterminate_rate": round(indeterminate / len(rows), 6) if rows else 0.0,
        },
        "false_positive_analysis": {
            "count": len(false_positives),
            "difficult_benign_false_positives": sum(1 for item in false_positives if item["difficult_benign"]),
            "examples": false_positives[:max_examples],
        },
        "false_negative_analysis": {
            "count": len(false_negatives),
            "examples": false_negatives[:max_examples],
        },
        "backend_comparison_on_validation": meta.get("backend_comparison", []),
        "validation_metrics": meta.get("validation_metrics"),
    }


def evaluate_model_directory(
    model_dir: str | Path,
    dataset_path: str | Path,
    *,
    model_version: str | None = None,
    out_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load model+dataset from disk, verify integrity, evaluate on test split."""
    model, metadata = load_model_with_metadata(model_dir, model_version=model_version)
    dataset, dataset_meta = load_dataset(dataset_path)
    if metadata.get("dataset_hash") and metadata["dataset_hash"] != dataset_meta.get("dataset_sha256"):
        raise FraudTrainingError(
            "dataset_mismatch",
            "model was trained on a different dataset hash than the supplied dataset",
        )
    report = evaluate_on_test(model, dataset, metadata=metadata)
    report["dataset_generation_params"] = dataset_meta.get("generation_params")
    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def generate_dataset_summary(dataset: Mapping[str, Any]) -> dict[str, Any]:
    return dataset_summary(dataset)
