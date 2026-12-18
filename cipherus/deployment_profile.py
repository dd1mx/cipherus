"""Hardened deployment profile validation and diagnostic report (Milestone 010)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

from .independent_verifier import EXIT_CODES, PinnedVerifierConfig, verify_remote
from .security_runtime import PROFILE_SECURITY_HARDENED, SecurityProfileError


def validate_kms_config(spec: Any) -> dict[str, Any] | None:
    """Validate explicit KMS deployment declaration; no fake HSM/hardware claims allowed."""
    if spec is None:
        return None
    if not isinstance(spec, Mapping):
        raise SecurityProfileError("invalid_kms_config", "kms config must be an object")
    allowed = {"provider_type", "security_level", "hardware_backed", "key_db", "keys_dir", "notes"}
    unknown = set(spec) - allowed
    if unknown:
        raise SecurityProfileError("invalid_kms_config", f"unknown kms config field(s): {sorted(unknown)}")
    provider_type = spec.get("provider_type", "local_software")
    security_level = spec.get("security_level", "software_encrypted_local")
    if provider_type != "local_software" or security_level != "software_encrypted_local":
        raise SecurityProfileError(
            "hardware_kms_not_implemented",
            "only the local software KMS provider (software_encrypted_local) is implemented; HSM/external KMS is not available",
        )
    if spec.get("hardware_backed", False) is not False:
        raise SecurityProfileError(
            "hardware_kms_not_implemented",
            "hardware_backed=true is not supported; no hardware-backed key provider is implemented",
        )
    return {
        "provider_type": "local_software", "security_level": "software_encrypted_local",
        "hardware_backed": False, "external_kms": False,
        "note": "Encrypted local software KMS only; not an HSM and not hardware-backed.",
    }


def kms_security_status(mapping: Mapping[str, Any] | None, key_db: str | Path | None) -> dict[str, Any]:
    declared = validate_kms_config(mapping) if mapping is not None else None
    registered: list[dict[str, Any]] = []
    status = "not_configured"
    if key_db is not None and Path(key_db).exists():
        try:
            uri = Path(key_db).resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=10.0)
            conn.row_factory = sqlite3.Row
            try:
                tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "key_providers" in tables:
                    rows = conn.execute("SELECT provider_id, provider_type, security_level, hardware_backed, status FROM key_providers").fetchall()
                    registered = [dict(row) for row in rows]
            finally:
                conn.close()
        except sqlite3.Error:
            status = "registry_read_error"
    if registered:
        status = "registered"
    return {
        "status": status,
        "declared": declared,
        "registered_providers": registered,
        "security_level": "software_encrypted_local" if (declared or registered) else "not_configured",
        "hardware_backed": False,
        "external_kms": False,
        "note": "CIPHERUS M010 ships only encrypted local software KMS; no HSM/hardware-backed/external KMS provider is implemented or claimed.",
    }


def resolve_verifier_config(config: Mapping[str, Any], base_dir: Path | None = None) -> PinnedVerifierConfig | None:
    spec = config.get("independent_verifier")
    if spec is None:
        return None
    if isinstance(spec, str):
        path = Path(spec)
        if not path.is_absolute() and base_dir is not None:
            path = base_dir / path
        return PinnedVerifierConfig.from_file(path)
    if isinstance(spec, Mapping):
        data = dict(spec)
        if "config_file" in data:
            path = Path(str(data["config_file"]))
            if not path.is_absolute() and base_dir is not None:
                path = base_dir / path
            return PinnedVerifierConfig.from_file(path)
        return PinnedVerifierConfig.from_mapping(data)
    raise SecurityProfileError("invalid_verifier_config", "independent_verifier must be a config path, object or null")


DEPLOYMENT_EVIDENCE_SCHEMA = "cipherus-deployment-evidence-m011-v1"
MANDATORY_READINESS_FIELDS = (
    "external_anchor_deployed", "external_anchor_immutable", "independent_verification_passed",
    "external_alerting_deployed", "external_alert_delivery_verified",
    "persistent_supervisor_installed", "external_rollback_drill_passed",
)
READINESS_STATUS_FIELDS = MANDATORY_READINESS_FIELDS + ("hardware_backed_kms",)
_EVIDENCE_ALLOWED_FIELDS = {
    "evidence_schema", "generated_at", "milestone", *READINESS_STATUS_FIELDS,
    "blocked", "details", "secrets_included",
}


def validate_deployment_evidence(data: Any) -> dict[str, Any]:
    """Validate machine-readable evidence; statuses are booleans and hardware KMS cannot be claimed."""
    if not isinstance(data, Mapping):
        raise SecurityProfileError("invalid_deployment_evidence", "deployment evidence must be a JSON object")
    if data.get("evidence_schema") != DEPLOYMENT_EVIDENCE_SCHEMA:
        raise SecurityProfileError("invalid_deployment_evidence", f"deployment evidence schema must be {DEPLOYMENT_EVIDENCE_SCHEMA!r}")
    unknown = set(data) - _EVIDENCE_ALLOWED_FIELDS
    if unknown:
        raise SecurityProfileError("invalid_deployment_evidence", f"unknown deployment evidence field(s): {sorted(unknown)}")
    for name in READINESS_STATUS_FIELDS:
        if type(data.get(name)) is not bool:
            raise SecurityProfileError("invalid_deployment_evidence", f"{name} must be a boolean")
    if data.get("hardware_backed_kms") is not False:
        raise SecurityProfileError("invalid_deployment_evidence", "hardware_backed_kms must be false; hardware-backed KMS is out of scope and not implemented")
    if data.get("secrets_included", False) is not False:
        raise SecurityProfileError("invalid_deployment_evidence", "deployment evidence must not include secrets")
    blocked = data.get("blocked", [])
    if not isinstance(blocked, list) or any(not isinstance(item, str) for item in blocked):
        raise SecurityProfileError("invalid_deployment_evidence", "blocked must be a list of strings")
    if "details" in data and not isinstance(data["details"], Mapping):
        raise SecurityProfileError("invalid_deployment_evidence", "details must be an object")
    return dict(data)


def load_deployment_evidence(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SecurityProfileError("invalid_deployment_evidence", f"cannot read deployment evidence: {type(exc).__name__}") from exc
    return validate_deployment_evidence(data)


def resolve_deployment_evidence(
    config: Mapping[str, Any], *, base_dir: Path | None = None, evidence_file: str | Path | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    raw = evidence_file if evidence_file is not None else config.get("deployment_evidence_file")
    if raw is None:
        return None, None
    if not isinstance(raw, (str, Path)) or not str(raw):
        raise SecurityProfileError("invalid_deployment_evidence", "deployment_evidence_file must be a non-empty path")
    path = Path(raw)
    if not path.is_absolute() and base_dir is not None:
        path = base_dir / path
    return load_deployment_evidence(path), str(path)


def compute_readiness_statuses(evidence: Mapping[str, Any] | None, *, evidence_source: str | None = None, evidence_error: str | None = None) -> dict[str, Any]:
    """Derive explicit deployment statuses strictly from machine-readable evidence (never config intent)."""
    missing: list[str] = []
    blocked: list[str] = []
    statuses: dict[str, bool] = {}
    if evidence is None:
        for name in READINESS_STATUS_FIELDS:
            statuses[name] = False
        missing = list(MANDATORY_READINESS_FIELDS)
        if evidence_error:
            blocked.append(f"deployment_evidence_invalid:{evidence_error}")
        else:
            blocked.append("deployment_evidence_not_configured")
    else:
        for name in READINESS_STATUS_FIELDS:
            statuses[name] = bool(evidence.get(name, False)) if name != "hardware_backed_kms" else False
        missing = [name for name in MANDATORY_READINESS_FIELDS if not statuses[name]]
        blocked = [str(item) for item in evidence.get("blocked", [])]
    # hardware_backed_kms is explicitly out of scope for M011 and always reported false.
    statuses["hardware_backed_kms"] = False
    milestone_status = "COMPLETE" if not missing and not evidence_error else "PARTIALLY_COMPLETE"
    return {
        **statuses,
        "milestone_status": milestone_status,
        "complete_for_m011": milestone_status == "COMPLETE",
        "production_ready": False,
        "missing_requirements": missing,
        "blocked": blocked,
        "evidence_source": evidence_source,
        "evidence_configured": evidence_source is not None,
        "evidence_error": evidence_error,
        "evidence_generated_at": evidence.get("generated_at") if evidence is not None else None,
        "note": "Statuses are derived from machine-readable deployment evidence, not from config intent or loopback tests. Hardware-backed KMS is out of scope for M011 and remains false.",
    }


def build_deployment_report(
    runtime: Any,
    config: Mapping[str, Any],
    *,
    now: int | None = None,
    base_dir: str | Path | None = None,
    evidence_file: str | Path | None = None,
) -> dict[str, Any]:
    """Produce the operational deployment report (no secrets) with evidence-backed readiness statuses."""
    health = runtime.health(now=now)
    base = Path(base_dir) if base_dir is not None else Path.cwd()
    evidence: dict[str, Any] | None = None
    evidence_source: str | None = None
    evidence_error: str | None = None
    try:
        evidence, evidence_source = resolve_deployment_evidence(config, base_dir=base, evidence_file=evidence_file)
    except SecurityProfileError as exc:
        evidence_error = exc.code
    readiness = compute_readiness_statuses(evidence, evidence_source=evidence_source, evidence_error=evidence_error)
    verifier_result: dict[str, Any] | None = None
    verifier_error: dict[str, Any] | None = None
    verifier_config: PinnedVerifierConfig | None = None
    try:
        verifier_config = resolve_verifier_config(config, base)
        if verifier_config is not None:
            verifier_result = verify_remote(verifier_config, now=now)
    except Exception as exc:  # noqa: BLE001
        verifier_error = {"code": getattr(exc, "code", type(exc).__name__), "message": str(getattr(exc, "message", str(exc)))[:300]}
    independent_verified = bool(verifier_result and verifier_result.get("outcome") == "VALID_INDEPENDENTLY_RETRIEVED_CHAIN")
    configured_hardened = bool(health.get("hardened_mode_active"))
    freshness = health.get("freshness") or {}
    gate = health.get("trust_gate") or {}
    alerting = health.get("alerting") or {"configured": False, "external_alerting_deployed": False}
    scheduler_health = health.get("scheduler") or (runtime.scheduler_status(now=now) if getattr(runtime, "scheduler", None) is not None else {"configured": False, "ok": False})
    recovery = runtime.recovery_status(now=now)
    kms = kms_security_status(config.get("kms"), getattr(runtime, "key_db", None))
    unresolved = list(health.get("unresolved_trust_incidents") or health.get("unresolved_incidents") or [])
    if verifier_error:
        unresolved.append({"code": "independent_verification_error", "detail": verifier_error["code"]})
    elif verifier_config is not None and not independent_verified:
        unresolved.append({"code": "independent_verification_not_valid", "outcome": verifier_result.get("outcome") if verifier_result else None})
    if alerting.get("undelivered_alerts", 0):
        unresolved.append({"code": "alert_delivery_pending", "count": int(alerting["undelivered_alerts"])})
    checks = {
        "hardened_profile": configured_hardened and (health.get("profile") == PROFILE_SECURITY_HARDENED),
        "provider_available": bool((health.get("active_trust_provider") or {}).get("available")),
        "fresh_checkpoint": bool(freshness.get("fresh", False)),
        "trust_gate_normal": gate.get("trust_state") in ("NORMAL", "RECOVERED") and bool(gate.get("owned_by_active_runtime")),
        "scheduler_configured": bool(scheduler_health.get("configured", True) and scheduler_health.get("ok", False)),
        "independent_verification": independent_verified,
        "alerting_external_configured": bool(alerting.get("provider", {}).get("external")),
        "kms_software_explicit": kms.get("hardware_backed") is False,
        "recovery_state_valid": recovery.get("events_valid", {}).get("valid", False) if isinstance(recovery.get("events_valid"), Mapping) else False,
        "no_unresolved_incidents": not unresolved,
    }
    # external_anchor_deployed is only true when a hardened provider with an explicit operator
    # administration attestation is configured, the endpoint is not loopback, AND an independent pinned
    # verifier actually retrieved and validated the remote chain in this report run.
    provider_spec = config.get("provider") if isinstance(config.get("provider"), Mapping) else {}
    base_url = str(provider_spec.get("base_url") or "")
    deployment_scope = "local_or_test"
    try:
        from urllib.parse import urlparse

        host = (urlparse(base_url).hostname or "").lower() if base_url else ""
        if host in ("127.0.0.1", "localhost", "::1"):
            deployment_scope = "loopback_test_only"
        elif base_url:
            deployment_scope = "remote_configured"
    except Exception:  # noqa: BLE001
        deployment_scope = "local_or_test"
    runtime_deployment_attested = bool(
        health.get("external_anchor_deployed") and health.get("independent_administration_established")
    )
    runtime_verification_passed = bool(
        configured_hardened and independent_verified and runtime_deployment_attested
        and deployment_scope == "remote_configured" and checks["provider_available"] and checks["fresh_checkpoint"]
    )
    # Fail closed if evidence claims an external anchor while this runtime is non-hardened or loopback-only.
    evidence_conflicts: list[str] = []
    if readiness["external_anchor_deployed"] and (deployment_scope != "remote_configured" or not configured_hardened):
        evidence_conflicts.append("external_anchor_deployed_evidence_conflicts_with_non_external_or_non_hardened_runtime")
        readiness = dict(readiness)
        for field_name in ("external_anchor_deployed", "external_anchor_immutable", "independent_verification_passed"):
            readiness[field_name] = False
        readiness["missing_requirements"] = sorted(set(readiness["missing_requirements"]) | {"external_anchor_deployed", "external_anchor_immutable", "independent_verification_passed"})
        readiness["blocked"] = list(readiness["blocked"]) + evidence_conflicts
        readiness["milestone_status"] = "PARTIALLY_COMPLETE"
        readiness["complete_for_m011"] = False
        readiness["evidence_conflicts"] = evidence_conflicts
    # M011: explicit external statuses reflect machine-readable evidence, never runtime/config intent alone.
    external_anchor_deployed = bool(readiness["external_anchor_deployed"])
    external_alerting_deployed = bool(readiness["external_alerting_deployed"])
    independent_verification_passed = bool(readiness["independent_verification_passed"])
    external_anchor_immutable = bool(readiness["external_anchor_immutable"])
    external_alert_delivery_verified = bool(readiness["external_alert_delivery_verified"])
    persistent_supervisor_installed = bool(readiness["persistent_supervisor_installed"])
    external_rollback_drill_passed = bool(readiness["external_rollback_drill_passed"])
    return {
        "ok": all(value for key, value in checks.items() if key not in ("alerting_external_configured", "no_unresolved_incidents")),
        "report_schema": "cipherus-deployment-report-v1",
        "generated_at": health.get("checked_at"),
        "active_security_profile": health.get("profile"),
        "security_status": health.get("security_status"),
        "active_anchor_provider": health.get("active_trust_provider"),
        "independent_anchor_status": {
            "external_anchor_deployed": external_anchor_deployed,
            "independent_administration_established_by_runtime": bool(health.get("independent_administration_established")),
            "independently_verified_by_pinned_verifier": independent_verified,
            "verifier_configured": verifier_config is not None,
            "verifier_outcome": verifier_result.get("outcome") if verifier_result else None,
            "verifier_error": verifier_error,
            "deployment_scope": deployment_scope,
            "runtime_administration_attestation_present": runtime_deployment_attested,
            "runtime_verification_candidate_passed": runtime_verification_passed,
            "evidence_based_deployment": readiness["external_anchor_deployed"],
            "evidence_based_immutable": readiness["external_anchor_immutable"],
            "evidence_based_independent_verification": readiness["independent_verification_passed"],
            "note": "Deployment is not claimed from provider self-report, config intent or loopback tests; external_anchor_deployed and related M011 statuses require machine-readable evidence of real external infrastructure and independent verification.",
        },
        "latest_confirmed_checkpoint": health.get("latest_remotely_confirmed_checkpoint") or health.get("latest_local_checkpoint"),
        "checkpoint_freshness": freshness,
        "trust_gate": gate,
        "scheduler_health": scheduler_health,
        "external_alerting": {
            "configured": bool(alerting.get("configured", alerting.get("provider", {}).get("provider") is not None)),
            "configured_provider_external": bool((alerting.get("provider") or {}).get("external")),
            "deployed": external_alerting_deployed,
            "external_alerting_deployed": external_alerting_deployed,
            "external_alert_delivery_verified": external_alert_delivery_verified,
            "provider": alerting.get("provider"),
            "status": alerting.get("by_status"),
        },
        "kms_security": kms,
        "recovery_status": recovery,
        "unresolved_incidents": unresolved,
        "deployment_checks": checks,
        "external_anchor_deployed": external_anchor_deployed,
        "external_anchor_immutable": external_anchor_immutable,
        "independent_verification_passed": independent_verification_passed,
        "external_alerting_deployed": external_alerting_deployed,
        "external_alerting_deployed_flag": external_alerting_deployed,
        "external_alert_delivery_verified": external_alert_delivery_verified,
        "persistent_supervisor_installed": persistent_supervisor_installed,
        "external_rollback_drill_passed": external_rollback_drill_passed,
        "hardware_backed_kms": False,
        "milestone_status": readiness["milestone_status"],
        "complete_for_m011": readiness["complete_for_m011"],
        "production_ready": False,
        "deployment_readiness": readiness,
        "evidence_conflicts": evidence_conflicts,
        "secrets_included": False,
    }
