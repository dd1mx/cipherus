"""SQLite persistence for AI Fraud Intelligence assessments and model metadata.

Following the existing CIPHERUS store conventions:

* all mutations use ``BEGIN IMMEDIATE``;
* ``fraud_assessments`` and ``fraud_models`` are append-only (SQLite triggers
  reject UPDATE/DELETE), so a model update or re-assessment never overwrites
  the historical record of how an invoice was evaluated;
* only derived features, model outputs, explanations and identifiers are
  stored — no raw invoice documents, wallet secrets, seeds or keys.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping

from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    IntegrityReport,
    append_record_version,
    inspect_record,
    journal_head,
    verify_journal,
)
from .schema_integrity import verify_schema_objects

FRAUD_PROCESSING_VERSION = "fraud-intelligence-1.0"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS fraud_assessments (
    assessment_id         TEXT PRIMARY KEY,
    invoice_record_id     TEXT,
    intent_id             TEXT,
    feature_schema_version TEXT NOT NULL,
    model_version         TEXT NOT NULL,
    model_artifact_hash   TEXT NOT NULL,
    dataset_version       TEXT,
    dataset_hash          TEXT,
    status                TEXT NOT NULL,
    prediction            TEXT NOT NULL,
    risk_score            INTEGER,
    risk_level            TEXT NOT NULL,
    recommended_action    TEXT NOT NULL,
    combined_risk_level   TEXT,
    combined_risk_score   INTEGER,
    reason_codes_json     TEXT NOT NULL,
    explanation           TEXT NOT NULL,
    contributions_json    TEXT NOT NULL,
    features_json         TEXT NOT NULL,
    feature_coverage      REAL,
    confidence            TEXT,
    deterministic_json    TEXT,
    ai_json               TEXT,
    combined_json         TEXT,
    policy_contexts_json  TEXT,
    processing_version    TEXT NOT NULL,
    created_at            INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fraud_assessments_invoice
    ON fraud_assessments (invoice_record_id, created_at);
CREATE INDEX IF NOT EXISTS idx_fraud_assessments_intent
    ON fraud_assessments (intent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_fraud_assessments_model
    ON fraud_assessments (model_version, created_at);

CREATE TRIGGER IF NOT EXISTS fraud_assessments_no_update
BEFORE UPDATE ON fraud_assessments
BEGIN
    SELECT RAISE(ABORT, 'fraud assessments are immutable');
END;

CREATE TRIGGER IF NOT EXISTS fraud_assessments_no_delete
BEFORE DELETE ON fraud_assessments
BEGIN
    SELECT RAISE(ABORT, 'fraud assessments are immutable');
END;

CREATE TABLE IF NOT EXISTS fraud_models (
    model_version         TEXT PRIMARY KEY,
    backend               TEXT,
    artifact_format       TEXT,
    artifact_file         TEXT,
    artifact_sha256       TEXT NOT NULL,
    feature_schema_version TEXT NOT NULL,
    feature_schema_hash   TEXT NOT NULL,
    dataset_version       TEXT,
    dataset_hash          TEXT,
    training_config_json  TEXT,
    validation_metrics_json TEXT,
    created_at            INTEGER,
    registered_at         INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS fraud_models_no_update
BEFORE UPDATE ON fraud_models
BEGIN
    SELECT RAISE(ABORT, 'fraud model registry is append-only');
END;

CREATE TRIGGER IF NOT EXISTS fraud_models_no_delete
BEFORE DELETE ON fraud_models
BEGIN
    SELECT RAISE(ABORT, 'fraud model registry is append-only');
END;
"""


_FULL_SCHEMA = _SCHEMA + RECORD_INTEGRITY_SCHEMA

class FraudStoreError(ValueError):
    """Structured persistence failure with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _loads(value: str | None) -> Any:
    if value is None:
        return None
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError) as exc:
        raise FraudStoreError("fraud_integrity_error", "stored fraud JSON is invalid") from exc


class FraudStore:
    """SQLite store for fraud assessments and model registry entries."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.executescript(_FULL_SCHEMA)
            verify_schema_objects(conn, _FULL_SCHEMA, FraudStoreError)
        finally:
            conn.close()

    def verify_schema(self) -> None:
        """Re-verify append-only triggers against the schema script (raises FraudStoreError)."""
        conn = self._connect()
        try:
            verify_schema_objects(conn, _FULL_SCHEMA, FraudStoreError)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    @contextmanager
    def atomic(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @staticmethod
    def new_assessment_id() -> str:
        return f"fa_{uuid.uuid4().hex}"

    def journal_head(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return journal_head(conn)
        finally:
            conn.close()

    def verify_integrity(self) -> IntegrityReport:
        conn = self._connect()
        try:
            assessments = {
                row["assessment_id"]: dict(row) for row in conn.execute("SELECT * FROM fraud_assessments").fetchall()
            }
            models = {row["model_version"]: dict(row) for row in conn.execute("SELECT * FROM fraud_models").fetchall()}
            return verify_journal(
                conn,
                record_types=("FRAUD_ASSESSMENT", "FRAUD_MODEL"),
                live_records={"FRAUD_ASSESSMENT": assessments, "FRAUD_MODEL": models},
            )
        finally:
            conn.close()

    def inspect_integrity(self, record_type: str, record_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            return inspect_record(conn, record_type, record_id)
        finally:
            conn.close()

    # -- assessments -------------------------------------------------------

    def _assessment_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "assessment_id": row["assessment_id"],
            "invoice_record_id": row["invoice_record_id"],
            "intent_id": row["intent_id"],
            "feature_schema_version": row["feature_schema_version"],
            "model_version": row["model_version"],
            "model_artifact_hash": row["model_artifact_hash"],
            "dataset_version": row["dataset_version"],
            "dataset_hash": row["dataset_hash"],
            "status": row["status"],
            "prediction": row["prediction"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "recommended_action": row["recommended_action"],
            "combined_risk_level": row["combined_risk_level"],
            "combined_risk_score": row["combined_risk_score"],
            "reason_codes": _loads(row["reason_codes_json"]),
            "explanation": row["explanation"],
            "contributions": _loads(row["contributions_json"]),
            "features": _loads(row["features_json"]),
            "feature_coverage": row["feature_coverage"],
            "confidence": row["confidence"],
            "deterministic": _loads(row["deterministic_json"]),
            "ai": _loads(row["ai_json"]),
            "combined": _loads(row["combined_json"]),
            "policy_contexts": _loads(row["policy_contexts_json"]),
            "processing_version": row["processing_version"],
            "created_at": row["created_at"],
        }

    def insert_assessment(
        self,
        *,
        feature_schema_version: str,
        model_version: str,
        model_artifact_hash: str,
        status: str,
        prediction: str,
        risk_level: str,
        recommended_action: str,
        reason_codes: list[str] | tuple[str, ...],
        explanation: str,
        contributions: Mapping[str, Any],
        features: Mapping[str, Any],
        risk_score: int | None = None,
        feature_coverage: float | None = None,
        confidence: str | None = None,
        dataset_version: str | None = None,
        dataset_hash: str | None = None,
        combined_risk_level: str | None = None,
        combined_risk_score: int | None = None,
        deterministic: Mapping[str, Any] | None = None,
        ai: Mapping[str, Any] | None = None,
        combined: Mapping[str, Any] | None = None,
        policy_contexts: Mapping[str, Any] | None = None,
        invoice_record_id: str | None = None,
        intent_id: str | None = None,
        processing_version: str = FRAUD_PROCESSING_VERSION,
        created_at: int | None = None,
        assessment_id: str | None = None,
    ) -> dict[str, Any]:
        """Append one immutable assessment record."""
        for name, value in (
            ("feature_schema_version", feature_schema_version),
            ("model_version", model_version),
            ("model_artifact_hash", model_artifact_hash),
            ("status", status),
            ("prediction", prediction),
            ("risk_level", risk_level),
            ("recommended_action", recommended_action),
            ("explanation", explanation),
            ("processing_version", processing_version),
        ):
            if not isinstance(value, str) or not value:
                raise FraudStoreError("invalid_assessment", f"{name} must be a non-empty string")
        for name, value in (("invoice_record_id", invoice_record_id), ("intent_id", intent_id), ("dataset_version", dataset_version), ("dataset_hash", dataset_hash), ("confidence", confidence)):
            if value is not None and not isinstance(value, str):
                raise FraudStoreError("invalid_assessment", f"{name} must be a string or None")
        for name, value in (("risk_score", risk_score), ("combined_risk_score", combined_risk_score)):
            if value is not None and (type(value) is not int or not (0 <= value <= 100)):
                raise FraudStoreError("invalid_assessment", f"{name} must be None or an integer in 0..100")
        if feature_coverage is not None:
            if isinstance(feature_coverage, bool) or not isinstance(feature_coverage, (int, float)) or not (0.0 <= float(feature_coverage) <= 1.0):
                raise FraudStoreError("invalid_assessment", "feature_coverage must be None or in [0, 1]")
            feature_coverage = float(feature_coverage)
        if isinstance(reason_codes, (str, bytes)):
            raise FraudStoreError("invalid_assessment", "reason_codes must be a sequence of strings")
        codes = [str(code) for code in reason_codes]
        current = int(time.time()) if created_at is None else created_at
        if type(current) is not int or current < 0:
            raise FraudStoreError("invalid_assessment", "created_at must be a non-negative integer")
        record_id = self.new_assessment_id() if assessment_id is None else assessment_id
        if not isinstance(record_id, str) or not record_id:
            raise FraudStoreError("invalid_assessment", "assessment_id must be a non-empty string")
        with self.atomic() as conn:
            existing = conn.execute("SELECT * FROM fraud_assessments WHERE assessment_id = ?", (record_id,)).fetchone()
            if existing is not None:
                raise FraudStoreError("assessment_conflict", f"fraud assessment {record_id!r} already exists")
            conn.execute(
                """
                INSERT INTO fraud_assessments (
                    assessment_id, invoice_record_id, intent_id, feature_schema_version, model_version,
                    model_artifact_hash, dataset_version, dataset_hash, status, prediction, risk_score,
                    risk_level, recommended_action, combined_risk_level, combined_risk_score,
                    reason_codes_json, explanation, contributions_json, features_json, feature_coverage,
                    confidence, deterministic_json, ai_json, combined_json, policy_contexts_json,
                    processing_version, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id, invoice_record_id, intent_id, feature_schema_version, model_version,
                    model_artifact_hash, dataset_version, dataset_hash, status, prediction, risk_score,
                    risk_level, recommended_action, combined_risk_level, combined_risk_score,
                    _dumps(codes), explanation, _dumps(dict(contributions)), _dumps(dict(features)),
                    feature_coverage, confidence, _dumps(deterministic) if deterministic is not None else None,
                    _dumps(ai) if ai is not None else None, _dumps(combined) if combined is not None else None,
                    _dumps(policy_contexts) if policy_contexts is not None else None,
                    processing_version, current,
                ),
            )
            row = conn.execute("SELECT * FROM fraud_assessments WHERE assessment_id = ?", (record_id,)).fetchone()
            append_record_version(conn, "FRAUD_ASSESSMENT", record_id, dict(row), now=current)
            return self._assessment_from_row(row)

    def get_assessment(self, assessment_id: str) -> dict[str, Any] | None:
        if not isinstance(assessment_id, str) or not assessment_id:
            raise FraudStoreError("invalid_assessment_id", "assessment_id must be a non-empty string")
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM fraud_assessments WHERE assessment_id = ?", (assessment_id,)).fetchone()
            return self._assessment_from_row(row) if row is not None else None
        finally:
            conn.close()

    def require_assessment(self, assessment_id: str) -> dict[str, Any]:
        record = self.get_assessment(assessment_id)
        if record is None:
            raise FraudStoreError("assessment_not_found", f"fraud assessment {assessment_id!r} not found")
        return record

    def list_assessments(
        self,
        *,
        invoice_record_id: str | None = None,
        intent_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if type(limit) is not int or limit < 1:
            raise FraudStoreError("invalid_limit", "limit must be a positive integer")
        clauses: list[str] = []
        params: list[Any] = []
        if invoice_record_id is not None:
            clauses.append("invoice_record_id = ?")
            params.append(invoice_record_id)
        if intent_id is not None:
            clauses.append("intent_id = ?")
            params.append(intent_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM fraud_assessments{where} ORDER BY created_at ASC, assessment_id ASC LIMIT ?",
                params + [limit],
            ).fetchall()
            return [self._assessment_from_row(row) for row in rows]
        finally:
            conn.close()

    def count(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS n FROM fraud_assessments").fetchone()
            return int(row["n"]) if row is not None else 0
        finally:
            conn.close()

    # -- model registry ----------------------------------------------------

    def _model_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "model_version": row["model_version"],
            "backend": row["backend"],
            "artifact_format": row["artifact_format"],
            "artifact_file": row["artifact_file"],
            "artifact_sha256": row["artifact_sha256"],
            "feature_schema_version": row["feature_schema_version"],
            "feature_schema_hash": row["feature_schema_hash"],
            "dataset_version": row["dataset_version"],
            "dataset_hash": row["dataset_hash"],
            "training_config": _loads(row["training_config_json"]),
            "validation_metrics": _loads(row["validation_metrics_json"]),
            "created_at": row["created_at"],
            "registered_at": row["registered_at"],
        }

    def register_model(self, metadata: Mapping[str, Any], *, registered_at: int | None = None) -> dict[str, Any]:
        """Append model metadata to the registry (idempotent for identical version+hash)."""
        if not isinstance(metadata, Mapping):
            raise FraudStoreError("invalid_model_metadata", "model metadata must be a mapping")
        version = metadata.get("model_version")
        artifact_hash = metadata.get("artifact_sha256")
        schema_version = metadata.get("feature_schema_version")
        schema_hash = metadata.get("feature_schema_hash")
        for name, value in (
            ("model_version", version),
            ("artifact_sha256", artifact_hash),
            ("feature_schema_version", schema_version),
            ("feature_schema_hash", schema_hash),
        ):
            if not isinstance(value, str) or not value:
                raise FraudStoreError("invalid_model_metadata", f"{name} must be a non-empty string")
        if len(artifact_hash) != 64 or any(ch not in "0123456789abcdef" for ch in artifact_hash):
            raise FraudStoreError("invalid_model_metadata", "artifact_sha256 must be 64 lowercase hex characters")
        current = int(time.time()) if registered_at is None else registered_at
        if type(current) is not int or current < 0:
            raise FraudStoreError("invalid_model_metadata", "registered_at must be a non-negative integer")
        with self.atomic() as conn:
            existing = conn.execute("SELECT * FROM fraud_models WHERE model_version = ?", (version,)).fetchone()
            if existing is not None:
                row = self._model_from_row(existing)
                if row["artifact_sha256"] != artifact_hash:
                    raise FraudStoreError("model_version_conflict", f"model version {version!r} already exists with another artifact hash")
                return row
            conn.execute(
                """
                INSERT INTO fraud_models (
                    model_version, backend, artifact_format, artifact_file, artifact_sha256,
                    feature_schema_version, feature_schema_hash, dataset_version, dataset_hash,
                    training_config_json, validation_metrics_json, created_at, registered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    version,
                    metadata.get("backend") if isinstance(metadata.get("backend"), str) else None,
                    metadata.get("artifact_format") if isinstance(metadata.get("artifact_format"), str) else None,
                    metadata.get("artifact_file") if isinstance(metadata.get("artifact_file"), str) else None,
                    artifact_hash,
                    schema_version,
                    schema_hash,
                    metadata.get("dataset_version") if isinstance(metadata.get("dataset_version"), str) else None,
                    metadata.get("dataset_hash") if isinstance(metadata.get("dataset_hash"), str) else None,
                    _dumps(metadata.get("training_config") or {}),
                    _dumps(metadata.get("validation_metrics") or {}),
                    metadata.get("created_at") if isinstance(metadata.get("created_at"), int) else None,
                    current,
                ),
            )
            row = conn.execute("SELECT * FROM fraud_models WHERE model_version = ?", (version,)).fetchone()
            append_record_version(conn, "FRAUD_MODEL", version, dict(row), now=current)
            return self._model_from_row(row)

    def get_model(self, model_version: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM fraud_models WHERE model_version = ?", (model_version,)).fetchone()
            return self._model_from_row(row) if row is not None else None
        finally:
            conn.close()

    def list_models(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM fraud_models ORDER BY registered_at ASC, model_version ASC").fetchall()
            return [self._model_from_row(row) for row in rows]
        finally:
            conn.close()
