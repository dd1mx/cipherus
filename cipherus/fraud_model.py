"""Safe, dependency-free fraud model backends with JSON artifacts.

No numpy/scikit-learn is required: two lightweight tabular models are implemented
in pure Python so training and inference are reproducible on any Python 3.10+
host:

* ``gradient_boosted_trees`` — histogram-based gradient boosted decision trees
  (logistic loss) with median imputation for missing features and an exact
  additive per-feature contribution decomposition;
* ``logistic_regression`` — standardized L2-regularized logistic regression used
  as a transparent comparison baseline.

Artifacts are **JSON only** (never pickle/joblib) with a SHA-256 checksum over
the canonical payload, feature-schema version/hash, dataset hash, thresholds and
training metadata. Loading verifies format, checksum, schema compatibility and
value sanity; corrupted, missing, incompatible or tampered artifacts fail with a
structured :class:`FraudModelError` and never silently authorize a payment.

Model scores are anomaly scores in ``[0, 1]`` derived from a logistic link. They
are **not calibrated probabilities of fraud** and must not be presented as such.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .fraud_features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_HASH,
    FEATURE_SCHEMA_VERSION,
    FeatureValidationError,
    FeatureVector,
    build_feature_vector,
)

ARTIFACT_FORMAT = "cipherus-fraud-model-artifact-v1"
SUPPORTED_BACKENDS = ("gradient_boosted_trees", "logistic_regression")

DEFAULT_THRESHOLDS: dict[str, float] = {
    "medium": 0.50,
    "high": 0.68,
    "critical": 0.88,
    "min_coverage": 0.55,
}

STATUS_OK = "OK"
STATUS_INDETERMINATE = "INDETERMINATE"

REASON_INSUFFICIENT_COVERAGE = "INSUFFICIENT_FEATURE_COVERAGE"
REASON_NON_FINITE_OUTPUT = "NON_FINITE_MODEL_OUTPUT"


class FraudModelError(ValueError):
    """Structured model/artifact failure with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _logit(p: float) -> float:
    p = min(1.0 - 1e-9, max(1e-9, p))
    return math.log(p / (1.0 - p))


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


@dataclass(frozen=True)
class ModelScore:
    """Internal scoring output; ``FraudPrediction`` adds explainability/policy views."""

    status: str  # OK | INDETERMINATE
    indeterminate_reason: str | None
    score: float | None  # 0..1 anomaly score, NOT a calibrated probability
    margin: float | None
    risk_score: int | None
    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN
    predicted_label: str  # NORMAL | SUSPICIOUS | INDETERMINATE
    contributions: dict[str, float]
    imputed_features: tuple[str, ...]
    missing_features: tuple[str, ...]
    coverage: float
    confidence: str  # LOW | MEDIUM | HIGH (uncertainty label, not probability)
    confidence_basis: str
    ensemble_std: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "indeterminate_reason": self.indeterminate_reason,
            "score": self.score,
            "score_is_probability": False,
            "margin": self.margin,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "predicted_label": self.predicted_label,
            "contributions": {k: round(v, 6) for k, v in sorted(self.contributions.items())},
            "imputed_features": list(self.imputed_features),
            "missing_features": list(self.missing_features),
            "coverage": round(self.coverage, 6),
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
        }


def _normalize_thresholds(thresholds: Mapping[str, Any] | None) -> dict[str, float]:
    merged = dict(DEFAULT_THRESHOLDS)
    if thresholds is not None:
        if not isinstance(thresholds, Mapping):
            raise FraudModelError("invalid_thresholds", "thresholds must be a mapping")
        for key in ("medium", "high", "critical", "min_coverage"):
            if key in thresholds:
                value = thresholds[key]
                if not _is_finite_number(value):
                    raise FraudModelError("invalid_thresholds", f"threshold {key} must be finite numeric")
                merged[key] = float(value)
    for key in ("medium", "high", "critical"):
        if not (0.0 < merged[key] < 1.0):
            raise FraudModelError("invalid_thresholds", f"threshold {key} must be in (0, 1)")
    if not (merged["medium"] <= merged["high"] <= merged["critical"]):
        raise FraudModelError("invalid_thresholds", "thresholds must satisfy medium <= high <= critical")
    if not (0.0 < merged["min_coverage"] <= 1.0):
        raise FraudModelError("invalid_thresholds", "min_coverage must be in (0, 1]")
    return {key: float(value) for key, value in merged.items()}


def risk_level_from_score(score: float, thresholds: Mapping[str, float]) -> str:
    if score >= thresholds["critical"]:
        return "CRITICAL"
    if score >= thresholds["high"]:
        return "HIGH"
    if score >= thresholds["medium"]:
        return "MEDIUM"
    return "LOW"


class FraudModel:
    """Common artifact, validation and scoring logic for all fraud backends."""

    backend: str = ""

    def __init__(
        self,
        *,
        model_version: str,
        thresholds: Mapping[str, Any] | None = None,
        feature_schema_version: str = FEATURE_SCHEMA_VERSION,
        feature_schema_hash: str = FEATURE_SCHEMA_HASH,
        dataset_version: str | None = None,
        dataset_hash: str | None = None,
        training_config: Mapping[str, Any] | None = None,
        trained_at: int | None = None,
        training_metrics: Mapping[str, Any] | None = None,
        medians: Sequence[float] | None = None,
    ):
        if self.backend not in SUPPORTED_BACKENDS:
            raise FraudModelError("unsupported_backend", f"unsupported model backend {self.backend!r}")
        if not isinstance(model_version, str) or not model_version:
            raise FraudModelError("invalid_model_version", "model_version must be a non-empty string")
        if feature_schema_version != FEATURE_SCHEMA_VERSION:
            raise FraudModelError(
                "feature_schema_mismatch",
                f"model was trained for schema {feature_schema_version!r}; runtime schema is {FEATURE_SCHEMA_VERSION!r}",
            )
        if feature_schema_hash != FEATURE_SCHEMA_HASH:
            raise FraudModelError("feature_schema_hash_mismatch", "feature schema hash does not match the runtime schema")
        if medians is None or len(medians) != len(FEATURE_NAMES) or not all(_is_finite_number(v) for v in medians):
            raise FraudModelError("invalid_artifact", "medians must contain one finite value per feature")
        self.model_version = model_version
        self.feature_schema_version = feature_schema_version
        self.feature_schema_hash = feature_schema_hash
        self.medians: tuple[float, ...] = tuple(float(v) for v in medians)
        self.thresholds = _normalize_thresholds(thresholds)
        self.dataset_version = dataset_version
        self.dataset_hash = dataset_hash
        self.training_config = dict(training_config or {})
        self.trained_at = trained_at
        self.training_metrics = dict(training_metrics or {})

    # -- backend hooks -----------------------------------------------------

    def _backend_payload(self) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    def _score_margin(self, x: Sequence[float]) -> tuple[float, list[float], float | None]:  # pragma: no cover
        raise NotImplementedError

    # -- artifact ----------------------------------------------------------

    def payload(self) -> dict[str, Any]:
        payload = {
            "backend": self.backend,
            "model_version": self.model_version,
            "feature_schema_version": self.feature_schema_version,
            "feature_schema_hash": self.feature_schema_hash,
            "feature_names": list(FEATURE_NAMES),
            "dataset_version": self.dataset_version,
            "dataset_hash": self.dataset_hash,
            "training_config": self.training_config,
            "trained_at": self.trained_at,
            "training_metrics": self.training_metrics,
            "thresholds": self.thresholds,
            "medians": list(self.medians),
        }
        payload.update(self._backend_payload())
        return payload

    def to_artifact(self) -> dict[str, Any]:
        payload = self.payload()
        return {
            "format": ARTIFACT_FORMAT,
            "artifact_sha256": _sha256_json(payload),
            "payload": payload,
        }

    @property
    def artifact_hash(self) -> str:
        return _sha256_json(self.payload())

    def save(self, path: str | Path) -> str:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        artifact = self.to_artifact()
        target.write_text(json.dumps(artifact, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return artifact["artifact_sha256"]

    @classmethod
    def load(
        cls,
        path: str | Path,
        *,
        expected_sha256: str | None = None,
        expected_model_version: str | None = None,
    ) -> "FraudModel":
        source = Path(path)
        if not source.exists():
            raise FraudModelError("model_not_found", f"model artifact not found: {source}")
        if not source.is_file():
            raise FraudModelError("model_not_found", f"model artifact is not a regular file: {source}")
        try:
            raw = source.read_bytes()
        except OSError as exc:
            raise FraudModelError("model_artifact_unreadable", f"cannot read model artifact: {exc}") from exc
        if len(raw) == 0:
            raise FraudModelError("model_artifact_corrupted", "model artifact is empty")
        if len(raw) > 64 * 1024 * 1024:
            raise FraudModelError("model_artifact_too_large", "model artifact exceeds the 64 MiB safety limit")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FraudModelError("model_artifact_corrupted", f"model artifact is not valid UTF-8 JSON: {exc}") from exc
        return cls.from_artifact(data, expected_sha256=expected_sha256, expected_model_version=expected_model_version)

    @classmethod
    def from_artifact(
        cls,
        data: Any,
        *,
        expected_sha256: str | None = None,
        expected_model_version: str | None = None,
    ) -> "FraudModel":
        if not isinstance(data, dict):
            raise FraudModelError("model_artifact_corrupted", "model artifact must be a JSON object")
        if data.get("format") != ARTIFACT_FORMAT:
            raise FraudModelError("unsupported_artifact_format", f"unsupported artifact format {data.get('format')!r}")
        payload = data.get("payload")
        recorded_hash = data.get("artifact_sha256")
        if not isinstance(payload, dict) or not isinstance(recorded_hash, str):
            raise FraudModelError("model_artifact_corrupted", "artifact payload or checksum is missing")
        try:
            actual_hash = _sha256_json(payload)
        except (TypeError, ValueError) as exc:
            raise FraudModelError("model_artifact_corrupted", f"artifact payload cannot be canonicalized: {exc}") from exc
        if actual_hash != recorded_hash:
            raise FraudModelError("model_artifact_hash_mismatch", "model artifact SHA-256 does not match its payload")
        if expected_sha256 is not None and actual_hash != expected_sha256:
            raise FraudModelError("model_artifact_hash_mismatch", "model artifact SHA-256 does not match expected metadata hash")
        version = payload.get("model_version")
        if not isinstance(version, str) or not version:
            raise FraudModelError("model_artifact_corrupted", "model_version is missing from artifact")
        if expected_model_version is not None and version != expected_model_version:
            raise FraudModelError("model_version_mismatch", "model artifact version does not match metadata")
        backend = payload.get("backend")
        if backend == "gradient_boosted_trees":
            model: FraudModel = GradientBoostedTreesModel._from_payload(payload)
        elif backend == "logistic_regression":
            model = LogisticRegressionModel._from_payload(payload)
        else:
            raise FraudModelError("unsupported_backend", f"unsupported model backend {backend!r}")
        # Recompute hash from validated/reconstructed payload to detect any
        # normalization discrepancy between recorded and interpreted fields.
        if model.artifact_hash != actual_hash:
            raise FraudModelError("model_artifact_hash_mismatch", "reconstructed model payload does not match artifact hash")
        return model

    @staticmethod
    def _common_from_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
        names = payload.get("feature_names")
        if names != list(FEATURE_NAMES):
            raise FraudModelError("feature_schema_mismatch", "artifact feature names/order do not match the runtime schema")
        schema_version = payload.get("feature_schema_version")
        schema_hash = payload.get("feature_schema_hash")
        if schema_version != FEATURE_SCHEMA_VERSION or schema_hash != FEATURE_SCHEMA_HASH:
            raise FraudModelError("feature_schema_mismatch", "artifact feature schema version/hash is incompatible")
        medians = payload.get("medians")
        thresholds = payload.get("thresholds")
        model_version = payload.get("model_version")
        if not isinstance(medians, list) or not isinstance(thresholds, dict) or not isinstance(model_version, str):
            raise FraudModelError("model_artifact_corrupted", "artifact metadata fields are malformed")
        return {
            "model_version": model_version,
            "thresholds": thresholds,
            "feature_schema_version": schema_version,
            "feature_schema_hash": schema_hash,
            "dataset_version": payload.get("dataset_version") if isinstance(payload.get("dataset_version"), str) else None,
            "dataset_hash": payload.get("dataset_hash") if isinstance(payload.get("dataset_hash"), str) else None,
            "training_config": payload.get("training_config") if isinstance(payload.get("training_config"), dict) else {},
            "trained_at": payload.get("trained_at") if isinstance(payload.get("trained_at"), int) else None,
            "training_metrics": payload.get("training_metrics") if isinstance(payload.get("training_metrics"), dict) else {},
            "medians": medians,
        }

    # -- scoring -----------------------------------------------------------

    def _validate_vector(self, vector: FeatureVector) -> FeatureVector:
        if not isinstance(vector, FeatureVector):
            raise FraudModelError("invalid_feature_type", "vector must be a FeatureVector")
        if vector.schema_version != self.feature_schema_version:
            raise FraudModelError(
                "feature_schema_mismatch",
                f"feature vector schema {vector.schema_version!r} does not match model schema {self.feature_schema_version!r}",
            )
        try:
            rebuilt = build_feature_vector(vector.as_dict(), schema_version=vector.schema_version)
        except FeatureValidationError as exc:
            raise FraudModelError(exc.code, exc.message) from exc
        if rebuilt.schema_hash != self.feature_schema_hash:
            raise FraudModelError("feature_schema_hash_mismatch", "feature vector schema hash does not match the model")
        return rebuilt

    def score(self, vector: FeatureVector) -> ModelScore:
        validated = self._validate_vector(vector)
        values = list(validated.values)
        imputed = tuple(name for name, value in zip(FEATURE_NAMES, values) if value is None)
        missing = imputed
        coverage = (len(FEATURE_NAMES) - len(missing)) / len(FEATURE_NAMES)
        x = [self.medians[i] if value is None else float(value) for i, value in enumerate(values)]

        if coverage < self.thresholds["min_coverage"]:
            return ModelScore(
                status=STATUS_INDETERMINATE,
                indeterminate_reason=REASON_INSUFFICIENT_COVERAGE,
                score=None,
                margin=None,
                risk_score=None,
                risk_level="UNKNOWN",
                predicted_label="INDETERMINATE",
                contributions={},
                imputed_features=imputed,
                missing_features=missing,
                coverage=coverage,
                confidence="LOW",
                confidence_basis=(
                    f"feature coverage {coverage:.2f} is below the required {self.thresholds['min_coverage']:.2f}; "
                    "insufficient historical baseline for a reliable assessment"
                ),
                ensemble_std=None,
            )

        margin, contributions, ensemble_std = self._score_margin(x)
        if not math.isfinite(margin) or any(not math.isfinite(value) for value in contributions):
            return ModelScore(
                status=STATUS_INDETERMINATE,
                indeterminate_reason=REASON_NON_FINITE_OUTPUT,
                score=None,
                margin=None,
                risk_score=None,
                risk_level="UNKNOWN",
                predicted_label="INDETERMINATE",
                contributions={},
                imputed_features=imputed,
                missing_features=missing,
                coverage=coverage,
                confidence="LOW",
                confidence_basis="model produced a non-finite output",
                ensemble_std=None,
            )
        if ensemble_std is not None and not math.isfinite(ensemble_std):
            ensemble_std = None
        score = _sigmoid(margin)
        score = max(0.0, min(1.0, score))
        risk_score = int(round(score * 100))
        risk_level = risk_level_from_score(score, self.thresholds)
        predicted = "SUSPICIOUS" if risk_level != "LOW" else "NORMAL"
        # Uncertainty label: distance from the decision threshold and coverage.
        medium = self.thresholds["medium"]
        margin_from_threshold = abs(score - medium)
        if coverage < 0.75 or margin_from_threshold < 0.08:
            confidence = "LOW"
        elif coverage < 0.9 or margin_from_threshold < 0.2:
            confidence = "MEDIUM"
        else:
            confidence = "HIGH"
        basis = (
            f"heuristic uncertainty label (not a probability): feature coverage {coverage:.2f}, "
            f"anomaly score distance from decision threshold {margin_from_threshold:.2f}"
        )
        contrib_map = {name: float(contributions[i]) for i, name in enumerate(FEATURE_NAMES)}
        return ModelScore(
            status=STATUS_OK,
            indeterminate_reason=None,
            score=score,
            margin=margin,
            risk_score=risk_score,
            risk_level=risk_level,
            predicted_label=predicted,
            contributions=contrib_map,
            imputed_features=imputed,
            missing_features=missing,
            coverage=coverage,
            confidence=confidence,
            confidence_basis=basis,
            ensemble_std=ensemble_std,
        )

    def predict(self, vector: FeatureVector) -> ModelScore:
        return self.score(vector)

    def raw_anomaly_score(self, vector: FeatureVector) -> float:
        """Score without the coverage gate (used for offline model evaluation only).

        Production inference always goes through :meth:`score`, which returns
        ``INDETERMINATE`` for insufficient feature coverage.
        """
        validated = self._validate_vector(vector)
        x = [self.medians[i] if value is None else float(value) for i, value in enumerate(validated.values)]
        margin, contributions, _ = self._score_margin(x)
        if not math.isfinite(margin) or any(not math.isfinite(value) for value in contributions):
            raise FraudModelError("non_finite_model_output", "model produced a non-finite output")
        return max(0.0, min(1.0, _sigmoid(margin)))


# ---------------------------------------------------------------------------
# Gradient boosted decision trees
# ---------------------------------------------------------------------------


@dataclass
class _TreeNode:
    value: float
    feature: int | None = None
    threshold: float | None = None
    left: "_TreeNode | None" = None
    right: "_TreeNode | None" = None

    def to_dict(self) -> dict[str, Any]:
        if self.feature is None:
            return {"value": round(self.value, 8)}
        assert self.left is not None and self.right is not None
        return {
            "value": round(self.value, 8),
            "feature": self.feature,
            "threshold": self.threshold,
            "left": self.left.to_dict(),
            "right": self.right.to_dict(),
        }

    @staticmethod
    def from_dict(data: Any) -> "_TreeNode":
        if not isinstance(data, dict) or not _is_finite_number(data.get("value")):
            raise FraudModelError("model_artifact_corrupted", "tree node is malformed")
        if "feature" not in data:
            return _TreeNode(value=float(data["value"]))
        feature = data.get("feature")
        threshold = data.get("threshold")
        if type(feature) is not int or not (0 <= feature < len(FEATURE_NAMES)) or not _is_finite_number(threshold):
            raise FraudModelError("model_artifact_corrupted", "tree split is malformed")
        left = _TreeNode.from_dict(data.get("left"))
        right = _TreeNode.from_dict(data.get("right"))
        node = _TreeNode(value=float(data["value"]), feature=feature, threshold=float(threshold), left=left, right=right)
        node._validate_values()
        return node

    def _validate_values(self) -> None:
        if self.feature is None:
            return
        assert self.left is not None and self.right is not None
        # Additive identity: parent value + (left - parent) == left value must stay finite.
        for child in (self.left, self.right):
            if not math.isfinite(child.value - self.value):
                raise FraudModelError("model_artifact_corrupted", "tree node values are not finite")
            child._validate_values()


def _quantile_edges(values: list[float], max_bins: int) -> list[float]:
    ordered = sorted(set(values))
    if len(ordered) <= 1:
        return []
    if len(ordered) <= max_bins:
        return [float(v) for v in ordered[:-1]]
    edges: list[float] = []
    total = len(ordered)
    for k in range(1, max_bins):
        idx = min(total - 1, max(0, int(round(k * total / max_bins)) - 1))
        candidate = float(ordered[idx])
        if not edges or candidate > edges[-1]:
            edges.append(candidate)
    if edges and edges[-1] >= ordered[-1]:
        edges.pop()
    return edges


class GradientBoostedTreesModel(FraudModel):
    backend = "gradient_boosted_trees"

    def __init__(
        self,
        *,
        model_version: str,
        base_margin: float,
        edges: Sequence[Sequence[float]],
        trees: Sequence[Mapping[str, Any]],
        params: Mapping[str, Any],
        **common: Any,
    ):
        super().__init__(model_version=model_version, **common)
        if not _is_finite_number(base_margin):
            raise FraudModelError("model_artifact_corrupted", "base_margin must be finite")
        if len(edges) != len(FEATURE_NAMES):
            raise FraudModelError("model_artifact_corrupted", "edges must have one list per feature")
        self.base_margin = float(base_margin)
        self.edges: tuple[tuple[float, ...], ...] = tuple(
            tuple(float(v) for v in feature_edges) for feature_edges in edges
        )
        if any(not math.isfinite(v) for feature_edges in self.edges for v in feature_edges):
            raise FraudModelError("model_artifact_corrupted", "tree bin edges must be finite")
        self.params = dict(params)
        self._trees = [_TreeNode.from_dict(node) for node in trees]
        self._tree_dicts = [node.to_dict() for node in self._trees]

    def _backend_payload(self) -> dict[str, Any]:
        return {
            "base_margin": self.base_margin,
            "edges": [list(feature_edges) for feature_edges in self.edges],
            "trees": self._tree_dicts,
            "params": self.params,
        }

    @staticmethod
    def _from_payload(payload: Mapping[str, Any]) -> "GradientBoostedTreesModel":
        common = FraudModel._common_from_payload(payload)
        base_margin = payload.get("base_margin")
        edges = payload.get("edges")
        trees = payload.get("trees")
        params = payload.get("params")
        if not _is_finite_number(base_margin) or not isinstance(edges, list) or not isinstance(trees, list) or not isinstance(params, dict):
            raise FraudModelError("model_artifact_corrupted", "gradient boosted tree payload is malformed")
        if len(trees) == 0 or len(trees) > 5000:
            raise FraudModelError("model_artifact_corrupted", "tree count is outside the supported range")
        return GradientBoostedTreesModel(
            base_margin=float(base_margin),
            edges=edges,
            trees=trees,
            params=params,
            **common,
        )

    def _score_margin(self, x: Sequence[float]) -> tuple[float, list[float], float | None]:
        contributions = [0.0] * len(FEATURE_NAMES)
        margin = self.base_margin
        leaf_values: list[float] = []
        for tree in self._trees:
            node = tree
            margin += node.value
            while node.feature is not None:
                assert node.left is not None and node.right is not None
                child = node.left if x[node.feature] < node.threshold else node.right  # type: ignore[operator]
                delta = child.value - node.value
                contributions[node.feature] += delta
                margin += delta
                node = child
            leaf_values.append(node.value)
        if leaf_values:
            mean = sum(leaf_values) / len(leaf_values)
            variance = sum((value - mean) ** 2 for value in leaf_values) / len(leaf_values)
            ensemble_std: float | None = math.sqrt(variance)
        else:
            ensemble_std = None
        return margin, contributions, ensemble_std

    # -- training ----------------------------------------------------------

    @classmethod
    def fit(
        cls,
        X: Sequence[Sequence[float | None]],
        y: Sequence[int],
        *,
        model_version: str,
        params: Mapping[str, Any] | None = None,
        **common: Any,
    ) -> "GradientBoostedTreesModel":
        """Train binary GBT on rows aligned with ``FEATURE_NAMES``.

        ``X`` rows may contain ``None`` for missing features; medians computed on
        the training rows are stored in the artifact and used for imputation.
        """
        if len(X) == 0 or len(X) != len(y):
            raise FraudModelError("invalid_training_data", "X and y must be non-empty and have equal length")
        n_features = len(FEATURE_NAMES)
        if any(len(row) != n_features for row in X):
            raise FraudModelError("invalid_training_data", "every feature row must have one value per schema feature")
        if any(label not in (0, 1) for label in y):
            raise FraudModelError("invalid_training_data", "labels must be 0 or 1")
        if len(set(y)) < 2:
            raise FraudModelError("invalid_training_data", "training data must contain both classes")
        config = {
            "n_estimators": 60,
            "learning_rate": 0.08,
            "max_depth": 3,
            "min_samples_leaf": 8,
            "l2_leaf": 1.0,
            "n_bins": 24,
            "seed": 42,
        }
        if params:
            for key, value in params.items():
                if key not in config:
                    raise FraudModelError("invalid_training_config", f"unknown GBT parameter {key!r}")
                config[key] = value
        for name in ("n_estimators", "max_depth", "min_samples_leaf", "n_bins"):
            if type(config[name]) is not int or config[name] < 1:
                raise FraudModelError("invalid_training_config", f"{name} must be a positive integer")
        if config["n_estimators"] > 1000 or config["n_bins"] < 2 or config["n_bins"] > 128:
            raise FraudModelError("invalid_training_config", "n_estimators/n_bins exceed supported limits")
        if not _is_finite_number(config["learning_rate"]) or not (0 < float(config["learning_rate"]) <= 1.0):
            raise FraudModelError("invalid_training_config", "learning_rate must be in (0, 1]")
        if not _is_finite_number(config["l2_leaf"]) or float(config["l2_leaf"]) < 0:
            raise FraudModelError("invalid_training_config", "l2_leaf must be non-negative")

        n = len(X)
        medians: list[float] = []
        for j in range(n_features):
            column = sorted(float(row[j]) for row in X if row[j] is not None)
            if not column:
                medians.append(0.0)
            else:
                mid = len(column) // 2
                medians.append(column[mid] if len(column) % 2 == 1 else (column[mid - 1] + column[mid]) / 2.0)
        rows = [[medians[j] if row[j] is None else float(row[j]) for j in range(n_features)] for row in X]
        edges = [_quantile_edges([row[j] for row in rows], int(config["n_bins"])) for j in range(n_features)]

        n_estimators = int(config["n_estimators"])
        learning_rate = float(config["learning_rate"])
        max_depth = int(config["max_depth"])
        min_samples_leaf = int(config["min_samples_leaf"])
        l2_leaf = float(config["l2_leaf"])

        positive_rate = sum(y) / n
        base_margin = _logit(positive_rate)
        margins = [base_margin] * n
        trees: list[_TreeNode] = []

        def build(indices: list[int], depth: int) -> _TreeNode:
            sum_g = sum(p_terms[i][0] for i in indices)
            sum_h = sum(p_terms[i][1] for i in indices)
            node_value = -sum_g / (sum_h + l2_leaf) * learning_rate
            if depth >= max_depth or len(indices) < 2 * min_samples_leaf:
                return _TreeNode(value=node_value)
            best_gain = 1e-9
            best_split: tuple[int, int, float, list[int], list[int]] | None = None
            parent_score = (sum_g * sum_g) / (sum_h + l2_leaf)
            for j in range(n_features):
                feature_edges = edges[j]
                if not feature_edges:
                    continue
                n_bins_total = len(feature_edges) + 1
                hist_g = [0.0] * n_bins_total
                hist_h = [0.0] * n_bins_total
                hist_c = [0] * n_bins_total
                for i in indices:
                    bin_index = bisect.bisect_right(feature_edges, rows[i][j])
                    hist_g[bin_index] += p_terms[i][0]
                    hist_h[bin_index] += p_terms[i][1]
                    hist_c[bin_index] += 1
                left_g = left_h = 0.0
                left_c = 0
                for b in range(n_bins_total - 1):
                    left_g += hist_g[b]
                    left_h += hist_h[b]
                    left_c += hist_c[b]
                    right_c = len(indices) - left_c
                    if left_c < min_samples_leaf or right_c < min_samples_leaf:
                        continue
                    right_g = sum_g - left_g
                    right_h = sum_h - left_h
                    gain = (left_g * left_g) / (left_h + l2_leaf) + (right_g * right_g) / (right_h + l2_leaf) - parent_score
                    if gain > best_gain:
                        best_gain = gain
                        best_split = (j, b + 1, feature_edges[b], [], [])
            if best_split is None:
                return _TreeNode(value=node_value)
            j, cut, threshold, _, _ = best_split
            left_indices: list[int] = []
            right_indices: list[int] = []
            for i in indices:
                if bisect.bisect_right(edges[j], rows[i][j]) < cut:
                    left_indices.append(i)
                else:
                    right_indices.append(i)
            if len(left_indices) < min_samples_leaf or len(right_indices) < min_samples_leaf:
                return _TreeNode(value=node_value)
            return _TreeNode(
                value=node_value,
                feature=j,
                threshold=float(threshold),
                left=build(left_indices, depth + 1),
                right=build(right_indices, depth + 1),
            )

        p_terms: list[tuple[float, float]] = [(0.0, 0.0)] * n
        for _ in range(n_estimators):
            for i in range(n):
                p = _sigmoid(margins[i])
                g = p - float(y[i])
                h = max(p * (1.0 - p), 1e-6)
                p_terms[i] = (g, h)
            tree = build(list(range(n)), 0)
            trees.append(tree)
            # Update margins using the leaf value for every training row.
            for i in range(n):
                node = tree
                while node.feature is not None:
                    assert node.left is not None and node.right is not None
                    node = node.left if rows[i][node.feature] < node.threshold else node.right  # type: ignore[operator]
                margins[i] += node.value

        return cls(
            model_version=model_version,
            base_margin=base_margin,
            edges=edges,
            trees=[tree.to_dict() for tree in trees],
            params=config,
            medians=medians,
            **common,
        )


# ---------------------------------------------------------------------------
# Logistic regression baseline
# ---------------------------------------------------------------------------


class LogisticRegressionModel(FraudModel):
    backend = "logistic_regression"

    def __init__(
        self,
        *,
        model_version: str,
        weights: Sequence[float],
        bias: float,
        means: Sequence[float],
        scales: Sequence[float],
        params: Mapping[str, Any],
        **common: Any,
    ):
        super().__init__(model_version=model_version, **common)
        n = len(FEATURE_NAMES)
        if not all(isinstance(seq, (list, tuple)) and len(seq) == n and all(_is_finite_number(v) for v in seq) for seq in (weights, means, scales)):
            raise FraudModelError("model_artifact_corrupted", "logistic regression weights/means/scales are malformed")
        if not _is_finite_number(bias) or any(float(v) <= 0 for v in scales):
            raise FraudModelError("model_artifact_corrupted", "logistic regression bias/scales are malformed")
        self.weights = [float(v) for v in weights]
        self.bias = float(bias)
        self.means = [float(v) for v in means]
        self.scales = [float(v) for v in scales]
        self.params = dict(params)

    def _backend_payload(self) -> dict[str, Any]:
        return {
            "weights": self.weights,
            "bias": self.bias,
            "means": self.means,
            "scales": self.scales,
            "params": self.params,
        }

    @staticmethod
    def _from_payload(payload: Mapping[str, Any]) -> "LogisticRegressionModel":
        common = FraudModel._common_from_payload(payload)
        weights = payload.get("weights")
        bias = payload.get("bias")
        means = payload.get("means")
        scales = payload.get("scales")
        params = payload.get("params")
        if not isinstance(weights, list) or not isinstance(means, list) or not isinstance(scales, list) or not _is_finite_number(bias) or not isinstance(params, dict):
            raise FraudModelError("model_artifact_corrupted", "logistic regression payload is malformed")
        return LogisticRegressionModel(
            weights=weights,
            bias=float(bias),
            means=means,
            scales=scales,
            params=params,
            **common,
        )

    def _score_margin(self, x: Sequence[float]) -> tuple[float, list[float], float | None]:
        contributions = [
            self.weights[j] * ((x[j] - self.means[j]) / self.scales[j]) for j in range(len(FEATURE_NAMES))
        ]
        margin = self.bias + sum(contributions)
        return margin, contributions, None

    @classmethod
    def fit(
        cls,
        X: Sequence[Sequence[float | None]],
        y: Sequence[int],
        *,
        model_version: str,
        params: Mapping[str, Any] | None = None,
        **common: Any,
    ) -> "LogisticRegressionModel":
        if len(X) == 0 or len(X) != len(y):
            raise FraudModelError("invalid_training_data", "X and y must be non-empty and have equal length")
        n_features = len(FEATURE_NAMES)
        if any(len(row) != n_features for row in X):
            raise FraudModelError("invalid_training_data", "every feature row must have one value per schema feature")
        if any(label not in (0, 1) for label in y):
            raise FraudModelError("invalid_training_data", "labels must be 0 or 1")
        if len(set(y)) < 2:
            raise FraudModelError("invalid_training_data", "training data must contain both classes")
        config = {"epochs": 250, "learning_rate": 0.08, "l2": 0.01}
        if params:
            for key, value in params.items():
                if key not in config:
                    raise FraudModelError("invalid_training_config", f"unknown logistic regression parameter {key!r}")
                config[key] = value
        if type(config["epochs"]) is not int or not (1 <= config["epochs"] <= 5000):
            raise FraudModelError("invalid_training_config", "epochs must be an integer in 1..5000")
        if not _is_finite_number(config["learning_rate"]) or not (0 < float(config["learning_rate"]) <= 1.0):
            raise FraudModelError("invalid_training_config", "learning_rate must be in (0, 1]")
        if not _is_finite_number(config["l2"]) or float(config["l2"]) < 0:
            raise FraudModelError("invalid_training_config", "l2 must be non-negative")

        n = len(X)
        medians: list[float] = []
        for j in range(n_features):
            column = sorted(float(row[j]) for row in X if row[j] is not None)
            if not column:
                medians.append(0.0)
            else:
                mid = len(column) // 2
                medians.append(column[mid] if len(column) % 2 == 1 else (column[mid - 1] + column[mid]) / 2.0)
        rows = [[medians[j] if row[j] is None else float(row[j]) for j in range(n_features)] for row in X]
        means = [sum(row[j] for row in rows) / n for j in range(n_features)]
        scales: list[float] = []
        for j in range(n_features):
            variance = sum((row[j] - means[j]) ** 2 for row in rows) / n
            scales.append(math.sqrt(variance) if variance > 1e-12 else 1.0)
        normalized = [[(row[j] - means[j]) / scales[j] for j in range(n_features)] for row in rows]
        weights = [0.0] * n_features
        bias = 0.0
        positive_rate = sum(y) / n
        bias = _logit(positive_rate)
        lr = float(config["learning_rate"])
        l2 = float(config["l2"])
        for _ in range(int(config["epochs"])):
            grad_w = [0.0] * n_features
            grad_b = 0.0
            for i in range(n):
                p = _sigmoid(bias + sum(weights[j] * normalized[i][j] for j in range(n_features)))
                error = p - float(y[i])
                grad_b += error
                row = normalized[i]
                for j in range(n_features):
                    grad_w[j] += error * row[j]
            bias -= lr * grad_b / n
            for j in range(n_features):
                weights[j] -= lr * (grad_w[j] / n + l2 * weights[j])
        return cls(
            model_version=model_version,
            weights=weights,
            bias=bias,
            means=means,
            scales=scales,
            params=config,
            medians=medians,
            **common,
        )


def fit_backend(
    backend: str,
    X: Sequence[Sequence[float | None]],
    y: Sequence[int],
    *,
    model_version: str,
    params: Mapping[str, Any] | None = None,
    **common: Any,
) -> FraudModel:
    if backend == "gradient_boosted_trees":
        return GradientBoostedTreesModel.fit(X, y, model_version=model_version, params=params, **common)
    if backend == "logistic_regression":
        return LogisticRegressionModel.fit(X, y, model_version=model_version, params=params, **common)
    raise FraudModelError("unsupported_backend", f"unsupported model backend {backend!r}")
