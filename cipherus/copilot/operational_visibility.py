"""Read-only operational visibility and derived lifecycle views for M014.

All data is read from existing deterministic stores/services. Missing components are
explicitly reported as unavailable; nothing is fabricated. Lifecycle views are derived
from authoritative PaymentStore/PolicyStore/approval records and never form a second
financial state machine. No mutation, wallet signing, KMS signing, policy edit or
reconciliation action exists in this module.
"""

from __future__ import annotations

import dataclasses
import time
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from .context import ContextError
from .schemas import CLASS_CONFIDENTIAL
from .ui_views import UiViewService, _integrity, _iso, _not_available, _safe

OPERATIONAL_SCHEMA = "cipherus-operational-view-v1"


class OperationalVisibilityService:
    def __init__(
        self,
        core: Any,
        *,
        clock: Callable[[], float] = time.time,
        config: Mapping[str, Any] | None = None,
        wallet_backend: Any = None,
        wallet_init_error: str | None = None,
        security_runtime: Any = None,
        anchor_provider: Any = None,
        alert_manager: Any = None,
        scheduler: Any = None,
        supervisor: Any = None,
        kms_config: Mapping[str, Any] | None = None,
        kms_key_db: str | None = None,
        external_verification: Mapping[str, Any] | None = None,
        external_deployment_evidence: Mapping[str, Any] | None = None,
        config_errors: Mapping[str, Any] | None = None,
    ):
        self.core = core
        self.context = core.context
        self.audit_store = core.audit_store
        self._clock = clock
        self.config = dict(config or {})
        self.wallet_backend = wallet_backend
        self.wallet_init_error = wallet_init_error
        self.security_runtime = security_runtime
        self.anchor_provider = anchor_provider or getattr(security_runtime, "provider", None)
        self.alert_manager = alert_manager or getattr(security_runtime, "alert_manager", None)
        self.scheduler = scheduler or getattr(security_runtime, "scheduler", None)
        self.supervisor = supervisor
        self.kms_config = kms_config
        self.kms_key_db = kms_key_db
        self.external_verification = dict(external_verification or {})
        self.external_deployment_evidence = dict(external_deployment_evidence or {})
        self.config_errors = dict(config_errors or {})

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise ValueError("now must be a non-negative integer Unix timestamp")
        return current

    def _envelope(self, capability: str, data: Any, *, available: bool, reason: str | None, source: str, now: int,
                  provenance: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ui_view_schema": "cipherus-ui-view-v1",
            "operational_view_schema": OPERATIONAL_SCHEMA,
            "capability": capability,
            "available": bool(available),
            "reason": reason,
            "data_source": source,
            "provenance": dict(provenance or {"services": [source], "authority": "deterministic_backend_read_only"}),
            "generated_at": now,
            "generated_at_iso": _iso(now),
            "read_only": True,
            "execution_authority": "none",
            "secrets_included": False,
            "data": data,
        }

    # -- wallet -------------------------------------------------------------

    def wallet(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        base: dict[str, Any] = {
            "network": "zcash-testnet",
            "asset": "ZEC",
            "backend_configured": self.wallet_backend is not None,
            "connected": False,
            "rpc_connected": False,
            "capabilities_available": False,
            "capabilities": None,
            "network_info": None,
            "balance_available": False,
            "balance": None,
            "last_successful_sync_at": None,
            "last_successful_sync_at_iso": None,
            "freshness": "unavailable",
            "freshness_seconds": None,
            "error": None,
            "limitations": [
                "Read-only wallet visibility only; no signing/send/recovery operation is exposed by this API.",
                "RPC URLs, usernames, passwords, wallet files and keys are never returned.",
            ],
        }
        if self.wallet_backend is None:
            code = self.wallet_init_error or "wallet_backend_not_configured"
            base["error"] = {"code": code, "message": "No Zcash wallet/RPC backend is configured for operational visibility."}
            return self._envelope("wallet", base, available=False, reason=code, source="ZcashBackend capability/network/balance (not configured)", now=current)
        try:
            capabilities = self.wallet_backend.get_capabilities()
            caps_dict = capabilities.to_dict() if hasattr(capabilities, "to_dict") else _safe(capabilities)
            base["capabilities"] = caps_dict
            base["capabilities_available"] = True
            if not isinstance(caps_dict, Mapping) or caps_dict.get("network") != "zcash-testnet":
                base["error"] = {"code": "unsupported_network", "message": "Wallet backend does not report supported zcash-testnet network; failing closed."}
                return self._envelope("wallet", base, available=False, reason="unsupported_network", source="ZcashBackend capability/network (unsupported network)", now=current)
            network_info = self.wallet_backend.get_network_info()
            info_dict = network_info.to_dict() if hasattr(network_info, "to_dict") else _safe(network_info)
            if not isinstance(info_dict, Mapping) or info_dict.get("network") != "zcash-testnet":
                base["error"] = {"code": "wrong_network", "message": "Wallet backend reported a network other than zcash-testnet; failing closed."}
                return self._envelope("wallet", base, available=False, reason="wrong_network", source="ZcashBackend network_info (wrong network)", now=current)
            base["network_info"] = info_dict
            base["connected"] = True
            base["rpc_connected"] = True
            base["freshness"] = "live"
            base["last_successful_sync_at"] = current
            base["last_successful_sync_at_iso"] = _iso(current)
            base["freshness_seconds"] = 0
            if caps_dict.get("supports_balance") is True:
                balance = self.wallet_backend.get_balance()
                balance_dict = balance.to_dict() if hasattr(balance, "to_dict") else _safe(balance)
                base["balance"] = balance_dict
                base["balance_available"] = True
            else:
                base["balance_note"] = "Configured backend does not advertise balance support."
            return self._envelope("wallet", base, available=True, reason=None, source="ZcashBackend.get_capabilities/get_network_info/get_balance", now=current)
        except Exception as exc:  # noqa: BLE001
            code = str(getattr(exc, "code", None) or f"wallet_backend_unavailable:{type(exc).__name__}")[:120]
            base["error"] = {"code": code, "message": "Wallet backend capability/network/balance read failed safely."}
            base["last_successful_sync_at"] = None
            base["freshness"] = "unavailable"
            return self._envelope("wallet", base, available=False, reason=code, source="ZcashBackend (read failed safely)", now=current)

    # -- trust --------------------------------------------------------------

    def _local_store_integrity(self) -> dict[str, Any]:
        checks = {
            "copilot_audit": _integrity(self.audit_store),
            "payments": _integrity(self.context.payment_store),
            "policy": _integrity(self.context.policy_store),
            "invoices": _integrity(self.context.invoice_store),
            "fraud": _integrity(self.context.fraud_store),
        }
        try:
            chain = self.audit_store.verify_chain()
            audit_valid = bool(chain.get("valid"))
            checks["copilot_audit"] = {
                "available": True,
                "status": "VERIFIED" if audit_valid else "FAILED",
                "chain_valid": audit_valid,
                "event_count": chain.get("event_count"),
                "records_checked": chain.get("event_count"),
                "reason": None,
            }
        except Exception as exc:  # noqa: BLE001
            audit_valid = False
            checks["copilot_audit"] = {
                "available": False, "status": "ERROR", "chain_valid": False, "event_count": 0,
                "reason": f"audit_chain_check_failed:{type(exc).__name__}",
            }
        configured_statuses = [item.get("status") for name, item in checks.items() if name != "copilot_audit" and item.get("available")]
        failed = any(status == "FAILED" for status in [checks["copilot_audit"].get("status"), *configured_statuses])
        status = "FAILED" if failed or not audit_valid else ("VERIFIED" if all(status == "VERIFIED" for status in configured_statuses) else "PARTIAL")
        return {"status": status, "audit_chain_valid": audit_valid, "checks": checks, "scope": "local_only"}

    @staticmethod
    def _checkpoint_view(checkpoint: Mapping[str, Any] | None, *, scope: str, now: int, freshness: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(checkpoint, Mapping):
            return {
                "available": False, "status": "NO_CHECKPOINT_AVAILABLE", "scope": scope,
                "checkpoint_id": None, "sequence": None, "created_at": None, "created_at_iso": None,
                "age_seconds": None, "fresh": None, "independently_verified": False,
            }
        created_at = checkpoint.get("created_at")
        age = max(0, now - int(created_at)) if type(created_at) is int else (freshness or {}).get("checkpoint_age_seconds")
        fresh = (freshness or {}).get("fresh") if freshness is not None else None
        return {
            "available": True, "scope": scope,
            "checkpoint_id": checkpoint.get("checkpoint_id"), "sequence": checkpoint.get("sequence"),
            "created_at": created_at, "created_at_iso": _iso(created_at), "age_seconds": age,
            "fresh": fresh, "checkpoint_hash": checkpoint.get("checkpoint_hash"),
            "application_id": checkpoint.get("application_id"), "network": checkpoint.get("network"),
            "provider_identity": checkpoint.get("provider_identity"), "anchor_id": checkpoint.get("anchor_id"),
            "independently_verified": False,
            "note": "Checkpoint metadata as reported/stored by the local service; local checkpoints are not independent external trust.",
        }

    def trust(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        local_integrity = self._local_store_integrity()
        warnings: list[str] = []
        if local_integrity["status"] == "FAILED":
            warnings.append("Local integrity verification failed for at least one configured store/audit chain.")
        elif local_integrity["status"] == "PARTIAL":
            warnings.append("Some configured stores are not available for local integrity verification.")

        runtime = self.security_runtime
        freshness: dict[str, Any] | None = None
        health: Mapping[str, Any] = {}
        trust_gate = {"available": False, "configured": False, "status": "NOT_CONFIGURED", "scope": "local_development", "reason": "trust_gate_not_configured", "trust_state": None, "owned_by_active_runtime": False, "execution_allowed": None}
        recovery = {"available": False, "configured": False, "status": "NOT_CONFIGURED", "state": None, "events_valid": None}
        external_anchor = {
            "available": False, "deployed": False, "status": "NOT_DEPLOYED", "scope": "external",
            "provider": None, "independent_administration_established": False,
            "reason": "external_anchor_provider_not_configured",
            "note": "No independently administered external anchor is deployed. External anchor/alerting/supervisor/real drill remain M011 BLOCKED.",
        }
        local_checkpoint = self._checkpoint_view(None, scope="local_development", now=current)
        external_checkpoint = self._checkpoint_view(None, scope="external_provider_reported", now=current)
        independent_verification = {"available": False, "verified": False, "status": "NOT_PERFORMED", "outcome": None, "source": "independent_verifier", "checked_at": current}

        if runtime is not None:
            try:
                health = runtime.health(now=current)
            except Exception as exc:  # noqa: BLE001
                health = {}
                warnings.append(f"trust runtime health unavailable: {type(exc).__name__}")
            freshness = health.get("freshness") or health.get("trust_gate", {}).get("freshness")
            if isinstance(freshness, Mapping) and not freshness.get("fresh", False):
                warnings.append("Trust checkpoint/verification freshness policy is not satisfied: " + "; ".join(str(r) for r in (freshness.get("reasons") or [])[:3]))
            tg = health.get("trust_gate") if isinstance(health.get("trust_gate"), Mapping) else {}
            if tg.get("configured"):
                gate = getattr(runtime, "gate", None)
                execution_allowed = None
                try:
                    execution_allowed = bool(gate.is_allowed("payment.execute")) if gate is not None else None
                    if freshness is not None and not freshness.get("fresh", True):
                        execution_allowed = False
                except Exception:  # noqa: BLE001
                    execution_allowed = False
                trust_gate = {
                    "available": True, "configured": True, "status": str(tg.get("trust_state") or "UNKNOWN"),
                    "scope": "local_runtime", "trust_state": tg.get("trust_state"),
                    "owned_by_active_runtime": bool(tg.get("owned_by_active_runtime")),
                    "execution_allowed": execution_allowed,
                    "freshness": freshness,
                }
            else:
                trust_gate = {**trust_gate, "reason": "runtime_trust_gate_not_configured"}
            try:
                rec = runtime.recovery_status(now=current)
                recovery = {
                    "available": True, "configured": bool(rec.get("configured")),
                    "status": (rec.get("state") or {}).get("state") if isinstance(rec.get("state"), Mapping) else ("CONFIGURED" if rec.get("configured") else "NOT_CONFIGURED"),
                    "state": _safe(rec.get("state")), "events_valid": rec.get("events_valid"),
                    "recovery_auth_configured": bool(rec.get("recovery_auth_configured")),
                }
            except Exception as exc:  # noqa: BLE001
                recovery = {**recovery, "reason": f"recovery_status_error:{type(exc).__name__}"}
            deployed = bool(health.get("external_anchor_deployed")) and bool(health.get("independent_administration_established"))
            provider_info = health.get("active_trust_provider") if isinstance(health.get("active_trust_provider"), Mapping) else {}
            external_anchor = {
                "available": True, "deployed": deployed,
                "status": "DEPLOYED" if deployed else "NOT_DEPLOYED", "scope": "external",
                "provider": dict(provider_info), "independent_administration_established": bool(health.get("independent_administration_established")),
                "reason": None if deployed else "external_anchor_not_deployed_or_not_independently_attested",
                "note": "Deployment is only claimed when hardened runtime + independent administration attestation are established; otherwise NOT_DEPLOYED.",
            }
            remote_cp = health.get("latest_remotely_confirmed_checkpoint")
            local_cp = health.get("latest_local_checkpoint") or (health.get("latest_remotely_confirmed_checkpoint") if deployed else None)
            local_checkpoint = self._checkpoint_view(local_cp, scope="local_runtime", now=current, freshness=freshness)
            external_checkpoint = self._checkpoint_view(remote_cp, scope="external_provider_reported", now=current, freshness=freshness)
        elif self.anchor_provider is not None:
            try:
                ph = self.anchor_provider.health()
                ph_dict = ph.to_dict() if hasattr(ph, "to_dict") else _safe(ph)
                caps = self.anchor_provider.get_capabilities()
                caps_dict = caps.to_dict() if hasattr(caps, "to_dict") else _safe(caps)
                provider_type = str((caps_dict or {}).get("provider_type") or (ph_dict or {}).get("provider_type") or "unknown")
                external_anchor = {
                    "available": True, "deployed": False,
                    "status": "CONFIGURED_NOT_DEPLOYED", "scope": "external" if provider_type == "http" else "local_development",
                    "provider": {"health": ph_dict, "capabilities": caps_dict, "provider_type": provider_type},
                    "independent_administration_established": False,
                    "reason": "anchor_provider_configured_without_hardened_runtime_deployment_attestation",
                    "note": "A provider is configured, but external anchor deployment is NOT claimed without hardened runtime/independent verification evidence.",
                }
                latest = None
                if (ph_dict or {}).get("available"):
                    try:
                        latest = self.anchor_provider.get_latest_checkpoint()
                    except Exception:  # noqa: BLE001
                        latest = None
                if provider_type == "http":
                    external_checkpoint = self._checkpoint_view(latest, scope="external_provider_reported", now=current)
                else:
                    local_checkpoint = self._checkpoint_view(latest, scope="local_development", now=current)
                    if latest is not None:
                        warnings.append("Latest checkpoint is from a local/development/fake provider; it is NOT independent external trust.")
                if not (ph_dict or {}).get("available"):
                    warnings.append("Configured trust anchor provider is unavailable.")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"Trust anchor provider read failed safely: {type(exc).__name__}")
        else:
            warnings.append("Trust runtime/anchor provider is not configured; only local integrity verification is available.")
            warnings.append("External anchor is NOT_DEPLOYED (M011 external tasks remain BLOCKED).")
        if not external_anchor.get("deployed"):
            not_deployed_warning = "External anchor is NOT_DEPLOYED; local integrity, local checkpoints or provider self-report are not independent external trust."
            if not_deployed_warning not in warnings:
                warnings.append(not_deployed_warning)

        # Explicit independent verification evidence only (never inferred from provider self-report).
        if self.external_verification:
            verified = bool(self.external_verification.get("verified") or self.external_verification.get("independent_verification_passed"))
            independent_verification = {
                "available": True, "verified": verified,
                "status": self.external_verification.get("status") or ("VERIFIED" if verified else "FAILED"),
                "outcome": self.external_verification.get("outcome"), "source": self.external_verification.get("source", "independent_verifier"),
                "checked_at": self.external_verification.get("checked_at", current),
            }
            external_checkpoint = {**external_checkpoint, "independently_verified": verified}
            if not verified:
                warnings.append("Independent external checkpoint verification did not pass.")
        if self.external_deployment_evidence:
            deployed_flag = bool(self.external_deployment_evidence.get("external_anchor_deployed")) and bool(external_anchor.get("deployed"))
            if not deployed_flag and self.external_deployment_evidence.get("external_anchor_deployed"):
                warnings.append("Deployment evidence claims external_anchor_deployed but runtime/provider attestation is absent; failing closed to NOT_DEPLOYED.")
        data = {
            "local_integrity_verification": local_integrity,
            "local_checkpoint": {**local_checkpoint, "independently_verified": False},
            "external_provider_checkpoint": external_checkpoint,
            "independent_external_verification": independent_verification,
            "external_anchor_deployment": external_anchor,
            "trust_gate": trust_gate,
            "recovery": recovery,
            "freshness": _safe(freshness) if freshness is not None else {"fresh": None, "degraded": None, "reasons": ["trust runtime not configured"]},
            "warnings": warnings,
            "trust_scope_summary": {
                "local_integrity_verified": local_integrity["status"] == "VERIFIED",
                "local_checkpoint_available": bool(local_checkpoint.get("available")),
                "local_checkpoint_is_external_trust": False,
                "independently_verified_external_checkpoint": bool(independent_verification.get("verified")),
                "external_anchor_deployed": bool(external_anchor.get("deployed")),
                "production_trust_claim": False,
            },
        }
        return self._envelope("trust", data, available=True, reason=None, source="CopilotAuditStore/store integrity + SecurityRuntime/TrustAnchorProvider visibility", now=current)

    # -- infrastructure / health / capabilities -----------------------------

    def _alert_state(self, now: int) -> dict[str, Any]:
        if self.alert_manager is None:
            return {"available": False, "status": "NOT_CONFIGURED", "reason": "alert_manager_not_configured", "provenance": {"source": "AlertManager", "checked_at": now}}
        try:
            status = self.alert_manager.status(now=now)
            return {"available": True, "status": "CONFIGURED", "provider": status.get("provider"), "external_alerting_deployed": bool(status.get("external_alerting_deployed", False)), "detail": _safe(status), "provenance": {"source": "AlertManager.status", "checked_at": now}}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "status": "ERROR", "reason": f"alert_status_failed:{type(exc).__name__}", "provenance": {"source": "AlertManager.status", "checked_at": now}}

    def _scheduler_state(self, now: int) -> dict[str, Any]:
        scheduler = self.scheduler
        if scheduler is None and self.security_runtime is not None:
            try:
                status = self.security_runtime.scheduler_status(now=now)
                configured = bool(status.get("configured"))
                return {"available": configured, "status": "CONFIGURED" if configured else "NOT_CONFIGURED", "reason": None if configured else "scheduler_not_configured", "detail": _safe(status), "provenance": {"source": "SecurityRuntime.scheduler_status", "checked_at": now}}
            except Exception as exc:  # noqa: BLE001
                return {"available": False, "status": "ERROR", "reason": f"scheduler_status_failed:{type(exc).__name__}", "provenance": {"source": "SecurityRuntime.scheduler_status", "checked_at": now}}
        if scheduler is None:
            return {"available": False, "status": "NOT_CONFIGURED", "reason": "scheduler_not_configured", "provenance": {"source": "CheckpointScheduler", "checked_at": now}}
        try:
            detail = scheduler.monitor_health(now) if hasattr(scheduler, "monitor_health") else {}
            return {"available": True, "status": "CONFIGURED", "detail": _safe(detail), "provenance": {"source": "CheckpointScheduler.monitor_health", "checked_at": now}}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "status": "ERROR", "reason": f"scheduler_status_failed:{type(exc).__name__}", "provenance": {"source": "CheckpointScheduler.monitor_health", "checked_at": now}}

    def _supervisor_state(self, now: int) -> dict[str, Any]:
        supervisor = self.supervisor
        if supervisor is None:
            return {"available": False, "status": "NOT_INSTALLED_OR_NOT_CONFIGURED", "reason": "supervisor_status_not_configured", "provenance": {"source": "ProcessSupervisor.status", "checked_at": now}}
        try:
            status = supervisor.status() if hasattr(supervisor, "status") else (supervisor if isinstance(supervisor, Mapping) else None)
            if not isinstance(status, Mapping):
                raise ValueError("invalid_status")
            state = str(status.get("state") or "unknown")
            return {"available": True, "status": state, "detail": _safe(status), "provenance": {"source": "ProcessSupervisor.status", "checked_at": now}}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "status": "ERROR", "reason": f"supervisor_status_failed:{type(exc).__name__}", "provenance": {"source": "ProcessSupervisor.status", "checked_at": now}}

    def _kms_state(self, now: int) -> dict[str, Any]:
        try:
            from ..deployment_profile import kms_security_status
            status = kms_security_status(self.kms_config, self.kms_key_db)
            configured = status.get("status") != "not_configured"
            return {
                "available": configured, "status": status.get("status"), "security_level": status.get("security_level"),
                "hardware_backed": False, "external_kms": False,
                "declared": _safe(status.get("declared")), "registered_provider_count": len(status.get("registered_providers") or []),
                "reason": None if configured else "kms_key_registry_not_configured",
                "note": status.get("note"), "provenance": {"source": "deployment_profile.kms_security_status", "checked_at": now},
            }
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "status": "ERROR", "reason": f"kms_status_failed:{type(exc).__name__}", "hardware_backed": False, "external_kms": False, "provenance": {"source": "deployment_profile.kms_security_status", "checked_at": now}}

    @staticmethod
    def _copilot_state(core: Any, now: int) -> dict[str, Any]:
        try:
            health = core.provider_health(now=now)
            return {
                "available": True, "status": "CONFIGURED", "real_inference_status": health.get("real_inference_status"),
                "real_inference_available": bool(health.get("real_inference_available")),
                "deterministic_mock_available": bool(health.get("deterministic_mock_available")),
                "provider_classes_present": health.get("provider_classes_present"),
                "providers": [
                    {
                        "provider_id": p.get("provider_id"), "provider_class": p.get("provider_class"),
                        "configured_provider_class": p.get("configured_provider_class"),
                        "available": (p.get("health") or {}).get("available"), "provider_type": (p.get("capabilities") or {}).get("provider_type"),
                    } for p in health.get("providers", [])
                ],
                "local_runtime_probe": health.get("local_runtime_probe"),
                "provenance": {"source": "CopilotCore.provider_health", "checked_at": now},
            }
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "status": "ERROR", "reason": f"copilot_status_failed:{type(exc).__name__}", "provenance": {"source": "CopilotCore.provider_health", "checked_at": now}}

    def infrastructure(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        wallet_env = self.wallet(now=current)
        trust_env = self.trust(now=current)
        wallet_data = wallet_env.get("data", {})
        trust_data = trust_env.get("data", {})
        kms = self._kms_state(current)
        alerting = self._alert_state(current)
        scheduler = self._scheduler_state(current)
        supervisor = self._supervisor_state(current)
        copilot = self._copilot_state(self.core, current)
        network = {
            "available": True, "network": "zcash-testnet", "asset": "ZEC", "mainnet_allowed": False,
            "provenance": {"source": "supported_network_constant", "checked_at": current},
            "note": "Only zcash-testnet is supported; no mainnet configuration or live RPC status is inferred.",
        }
        zcash_backend = {
            "available": bool(wallet_env.get("available")), "status": "CONNECTED" if wallet_env.get("available") else "UNAVAILABLE",
            "reason": wallet_env.get("reason"), "network": "zcash-testnet",
            "backend": (wallet_data.get("capabilities") or {}).get("backend_id") if isinstance(wallet_data.get("capabilities"), Mapping) else None,
            "provider_type": (wallet_data.get("capabilities") or {}).get("provider_type") if isinstance(wallet_data.get("capabilities"), Mapping) else None,
            "capabilities": wallet_data.get("capabilities"), "network_info": wallet_data.get("network_info"),
            "error": wallet_data.get("error"), "provenance": {"source": "ZcashBackend", "checked_at": current},
        }
        rpc = {
            "available": bool(wallet_data.get("rpc_connected")), "connected": bool(wallet_data.get("rpc_connected")),
            "status": "CONNECTED" if wallet_data.get("rpc_connected") else "UNAVAILABLE",
            "reason": None if wallet_data.get("rpc_connected") else wallet_env.get("reason"),
            "endpoint_exposed": False, "credentials_exposed": False, "provenance": {"source": "wallet backend read-only connectivity", "checked_at": current},
        }
        external_anchor = trust_data.get("external_anchor_deployment", {})
        components = {
            "wallet": {"available": bool(wallet_env.get("available")), "status": "CONNECTED" if wallet_env.get("available") else "UNAVAILABLE", "reason": wallet_env.get("reason"), "provenance": {"source": "ZcashBackend", "checked_at": current}},
            "zcash_backend": {"available": bool(zcash_backend["available"]), "status": zcash_backend["status"], "reason": zcash_backend["reason"], "provenance": zcash_backend["provenance"]},
            "external_anchor_provider": {"available": bool(external_anchor.get("available")), "status": external_anchor.get("status") or "NOT_CONFIGURED", "deployed": bool(external_anchor.get("deployed")), "reason": external_anchor.get("reason"), "provenance": {"source": "TrustAnchorProvider/SecurityRuntime", "checked_at": current}},
            "alerting": {"available": bool(alerting.get("available")), "status": alerting.get("status"), "reason": alerting.get("reason"), "provenance": alerting.get("provenance")},
            "scheduler": {"available": bool(scheduler.get("available")), "status": scheduler.get("status"), "reason": scheduler.get("reason"), "provenance": scheduler.get("provenance")},
            "supervisor": {"available": bool(supervisor.get("available")), "status": supervisor.get("status"), "reason": supervisor.get("reason"), "provenance": supervisor.get("provenance")},
            "kms": {"available": bool(kms.get("available")), "status": kms.get("status"), "reason": kms.get("reason"), "security_level": kms.get("security_level"), "hardware_backed": False, "external_kms": False, "provenance": kms.get("provenance")},
            "copilot": {"available": bool(copilot.get("available")), "status": copilot.get("real_inference_status") or copilot.get("status"), "reason": copilot.get("reason"), "provenance": copilot.get("provenance")},
        }
        warnings = []
        for name, item in components.items():
            if not item.get("available"):
                warnings.append(f"{name}: unavailable ({item.get('reason') or item.get('status')})")
        if not external_anchor.get("deployed"):
            warnings.append("External trust anchor is NOT_DEPLOYED (M011 external tasks remain BLOCKED).")
        if not copilot.get("real_inference_available"):
            warnings.append("Real/local LLM inference is not available; deterministic mock provider is not real AI inference.")
        if not kms.get("available"):
            warnings.append("KMS key registry is not configured for operational visibility; hardware-backed KMS is not implemented.")
        data = {
            "network": network, "wallet": wallet_env, "zcash_backend": zcash_backend, "rpc": rpc,
            "alerting": alerting, "scheduler": scheduler, "supervisor": supervisor, "kms": kms,
            "external_anchor_provider": {**external_anchor, "provenance": {"source": "SecurityRuntime/TrustAnchorProvider", "checked_at": current}},
            "copilot": copilot, "components": components, "warnings": warnings,
            "config_errors": _safe(self.config_errors),
        }
        return self._envelope("infrastructure", data, available=True, reason=None, source="ZcashBackend/SecurityRuntime/AlertManager/CheckpointScheduler/ProcessSupervisor/KMS/Copilot read-only state", now=current)

    def health(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        infra = self.infrastructure(now=current)
        trust = self.trust(now=current)
        local_integrity = trust["data"]["local_integrity_verification"]
        components = {
            name: {"available": bool(item.get("available")), "status": item.get("status"), "reason": item.get("reason")}
            for name, item in infra["data"]["components"].items()
        }
        components["local_integrity"] = {"available": True, "status": local_integrity["status"], "reason": None}
        unavailable = [name for name, item in components.items() if not item["available"]]
        readiness = "operational_but_degraded" if unavailable or not trust["data"]["trust_scope_summary"]["external_anchor_deployed"] else "operational"
        data = {
            "api": {"status": "ok", "local_loopback": True},
            "network": "zcash-testnet",
            "operational_readiness": readiness,
            "components": components,
            "unavailable_components": unavailable,
            "local_integrity_status": local_integrity["status"],
            "warnings": list(dict.fromkeys(list(infra["data"]["warnings"]) + list(trust["data"]["warnings"])))[:20],
            "production_ready": False,
            "note": "Read-only operational health summary; unavailable optional/external components are reported explicitly, not fabricated.",
        }
        return self._envelope("health", data, available=True, reason=None, source="OperationalVisibilityService", now=current)

    def capabilities(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        wallet = self.wallet(now=current)
        trust = self.trust(now=current)
        auth_service = getattr(self.core, "auth_service", None)
        base = list(UiViewService._capabilities())
        override = {
            "wallet_balance_rpc": {
                "id": "wallet_balance_rpc", "label": "Wallet balance / live RPC status",
                "available": bool(wallet.get("available")), "mode": "read_only" if wallet.get("available") else None,
                "reason": None if wallet.get("available") else wallet.get("reason", "wallet_backend_not_configured"),
            },
            "external_anchor": {
                "id": "external_anchor", "label": "Independent external trust anchor",
                "available": False, "reason": "external_trust_anchor_not_deployed_m011_blocked",
                "runtime_status": trust["data"]["external_anchor_deployment"].get("status"),
            },
            "trust_gate_status": {
                "id": "trust_gate_status", "label": "TrustGate status",
                "available": bool(trust["data"]["trust_gate"].get("available")),
                "mode": "read_only" if trust["data"]["trust_gate"].get("available") else None,
                "reason": None if trust["data"]["trust_gate"].get("available") else trust["data"]["trust_gate"].get("reason", "trust_gate_not_configured"),
            },
        }
        merged = []
        seen = set()
        for item in base:
            item_id = item.get("id")
            merged.append(override.get(item_id, item))
            seen.add(item_id)
        for item in override.values():
            if item["id"] not in seen:
                merged.append(item)
        merged.extend([
            {"id": "operational_visibility", "label": "Wallet, trust, infrastructure and operations visibility", "available": True, "mode": "read_only"},
            {"id": "derived_operation_lifecycle", "label": "Derived read-only operation lifecycle/reconciliation view", "available": True, "mode": "derived_read_only"},
            {"id": "local_dev_auth", "label": "Local-development operator auth/RBAC/session adapter", "available": bool(auth_service is not None), "mode": "local_dev_sessions" if auth_service is not None else "not_enabled", "reason": None if auth_service is not None else "legacy_token_or_loopback_mode"},
            {"id": "production_identity_provider", "label": "Production OIDC/SAML/mTLS identity provider", "available": False, "reason": "no_identity_provider_configured_local_dev_adapter_only"},
            {"id": "controlled_payment_workflow", "label": "HTTP payment intent/policy/approval/execution/reconciliation workflow", "available": False, "reason": "no_authorized_http_write_workflow_wired_wallet_kms_issuer_unavailable"},
            {"id": "external_alerting", "label": "External alerting deployment", "available": False, "reason": "external_alerting_not_deployed_m011_blocked"},
            {"id": "persistent_supervisor", "label": "Persistent supervisor installation", "available": False, "reason": "persistent_supervisor_installed_false_m011_blocked"},
            {"id": "external_rollback_drill", "label": "Real external-anchor rollback drill", "available": False, "reason": "external_rollback_drill_not_performed_m011_blocked"},
        ])
        data = {"capabilities": merged, "network": "zcash-testnet", "auth_mode": "local_dev_sessions" if auth_service is not None else "legacy_token_or_loopback", "production_identity_provider": False}
        return self._envelope("capabilities", data, available=True, reason=None, source="OperationalVisibilityService + UiViewService capability matrix", now=current)

    # -- operations lifecycle ----------------------------------------------

    def _trust_execution_state(self) -> dict[str, Any]:
        runtime = self.security_runtime
        if runtime is None:
            gate = getattr(self.core, "trust_gate", None)
            if gate is None:
                return {"available": False, "allows_execution": None, "reason": "trust_gate_not_configured_for_visibility"}
            return {"available": True, "allows_execution": bool(gate.is_allowed("payment.execute")), "state": getattr(gate, "state", None), "reason": None if gate.is_allowed("payment.execute") else "operation_blocked_by_trust_state"}
        try:
            health = runtime.health(now=int(self._clock()))
            tg = health.get("trust_gate") or {}
            gate = getattr(runtime, "gate", None)
            allowed = bool(gate.is_allowed("payment.execute")) if gate is not None else None
            freshness = health.get("freshness")
            if isinstance(freshness, Mapping) and not freshness.get("fresh", True):
                allowed = False
                reason = "trust_checkpoint_stale_or_not_fresh"
            elif allowed is False:
                reason = "operation_blocked_by_trust_state"
            else:
                reason = None
            return {"available": True, "allows_execution": allowed, "state": tg.get("trust_state"), "reason": reason}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "allows_execution": None, "reason": f"trust_gate_error:{type(exc).__name__}"}

    def _derive_operation(self, intent_id: str, *, now: int, trust_state: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
        payment_store = self.context.payment_store
        policy_store = self.context.policy_store
        record = None
        if payment_store is not None:
            try:
                record = payment_store.get(intent_id)
            except Exception:  # noqa: BLE001
                record = None
        decisions = []
        if policy_store is not None:
            try:
                decisions = list(policy_store.list_decisions_for_intent(intent_id))
            except Exception:  # noqa: BLE001
                decisions = []
        if record is None and not decisions:
            return None
        decision = decisions[-1] if decisions else None
        if decision is None and record is not None and record.policy_decision_id and policy_store is not None:
            try:
                decision = policy_store.get_decision(record.policy_decision_id)
            except Exception:  # noqa: BLE001
                decision = None
        approval = None
        try:
            approval_item = self.context.get_approval_status(intent_id=intent_id, now=now) if record is not None else self.context.get_approval_status(decision_id=decision.decision_id, now=now)
            approval = dict(approval_item.data)
        except ContextError:
            approval = None
        payment_status = record.status if record is not None else None
        policy_outcome = decision.decision if decision is not None else None
        approval_status = (approval or {}).get("approval_status") or ("NOT_AVAILABLE" if approval is None else "UNKNOWN")
        approvals_count = (approval or {}).get("approvals_count", record.approvals_count if record is not None else None)
        required_approvals = (approval or {}).get("required_approvals", record.required_approvals if record is not None else None)
        required_roles = list((approval or {}).get("required_roles") or ())
        approval_roles = list((approval or {}).get("approval_roles") or ())
        ambiguous = payment_status in ("broadcast_unknown", "broadcasting")
        manual_review = ambiguous or bool(record is not None and record.review_note) or payment_status == "broadcast_unknown"
        recon_required = ambiguous
        trust_state = dict(trust_state or self._trust_execution_state())

        if policy_outcome == "BLOCK":
            eligibility = {"status": "BLOCKED", "reason": "blocked_by_treasury_policy", "detail": "Deterministic Treasury Policy decision is BLOCK."}
        elif ambiguous:
            eligibility = {"status": "BLOCKED", "reason": "broadcast_unknown_reconciliation_required", "detail": "Broadcast outcome is uncertain; reconciliation is required and automatic rebroadcast is prohibited."}
        elif payment_status == "confirmed":
            eligibility = {"status": "NOT_APPLICABLE", "reason": "already_confirmed", "detail": "Payment is already confirmed."}
        elif payment_status in ("failed", "expired"):
            eligibility = {"status": "NOT_ELIGIBLE", "reason": f"payment_{payment_status}", "detail": f"Payment status is {payment_status}."}
        elif policy_outcome == "REQUIRE_APPROVAL" and approval_status not in ("SATISFIED",):
            eligibility = {"status": "BLOCKED", "reason": f"approvals_{str(approval_status).lower()}", "detail": f"Approvals {approvals_count if approvals_count is not None else '—'}/{required_approvals if required_approvals is not None else '—'}; status {approval_status}."}
        elif trust_state.get("available") and trust_state.get("allows_execution") is False:
            eligibility = {"status": "BLOCKED", "reason": trust_state.get("reason") or "trust_gate_blocked", "detail": "Execution is blocked by TrustGate/freshness state."}
        elif payment_status == "approved":
            eligibility = {"status": "ELIGIBLE_PENDING_EXECUTION", "reason": "no_http_execution_endpoint", "detail": "Deterministic prerequisites appear recorded; execution is only possible through existing backend orchestration, not this UI/API."}
        elif payment_status in ("broadcast", "confirmed"):
            eligibility = {"status": "EXECUTED", "reason": None, "detail": "Payment has been broadcast/confirmed according to PaymentStore."}
        elif policy_outcome == "ALLOW" and record is None:
            eligibility = {"status": "POLICY_ALLOWED_NO_PAYMENT_RECORD", "reason": "payment_not_created", "detail": "Policy ALLOW decision exists but no PaymentStore record is present."}
        else:
            eligibility = {"status": "UNKNOWN_OR_PENDING", "reason": "insufficient_authoritative_state", "detail": "Authoritative backend records do not establish execution eligibility."}

        if ambiguous:
            lifecycle_state = "BROADCAST_UNKNOWN" if payment_status == "broadcast_unknown" else "BROADCASTING_IN_FLIGHT"
        elif payment_status == "confirmed":
            lifecycle_state = "CONFIRMED"
        elif payment_status == "broadcast":
            lifecycle_state = "BROADCAST_AWAITING_CONFIRMATION"
        elif payment_status == "failed":
            lifecycle_state = "FAILED"
        elif payment_status == "expired":
            lifecycle_state = "EXPIRED"
        elif payment_status == "approved":
            lifecycle_state = "AWAITING_EXECUTION" if eligibility["status"] == "ELIGIBLE_PENDING_EXECUTION" else "BLOCKED_PENDING_PREREQUISITES"
        elif policy_outcome == "BLOCK":
            lifecycle_state = "BLOCKED_BY_POLICY"
        elif policy_outcome == "REQUIRE_APPROVAL":
            lifecycle_state = "AWAITING_APPROVALS" if approval_status not in ("SATISFIED",) else "APPROVALS_SATISFIED"
        elif policy_outcome == "ALLOW" and record is None:
            lifecycle_state = "POLICY_ALLOWED_NO_PAYMENT_RECORD"
        elif approval_status == "SATISFIED":
            lifecycle_state = "APPROVALS_SATISFIED"
        else:
            lifecycle_state = "UNKNOWN_OR_PENDING"

        explanation_parts = []
        if decision is not None:
            explanation_parts.append(f"Treasury Policy decision is {policy_outcome} (decision_id={decision.decision_id}, policy_version={decision.policy_version}).")
        else:
            explanation_parts.append("No deterministic Treasury Policy decision is recorded for this operation.")
        if approval is not None:
            explanation_parts.append(f"Approval status is {approval_status}: {approvals_count if approvals_count is not None else '—'}/{required_approvals if required_approvals is not None else '—'} recorded approval(s), required roles={required_roles}, recorded roles={approval_roles}.")
        else:
            explanation_parts.append("Approval status is not available from the configured stores.")
        if record is not None:
            explanation_parts.append(f"PaymentStore status is {payment_status} with {record.confirmations} confirmation(s).")
        else:
            explanation_parts.append("No PaymentStore record exists for this intent.")
        if trust_state.get("available"):
            explanation_parts.append(f"TrustGate execution state: allows={trust_state.get('allows_execution')} (state={trust_state.get('state')}, reason={trust_state.get('reason')}).")
        else:
            explanation_parts.append("TrustGate execution state is not available to this visibility layer; execution authorization must be enforced by deterministic backend services.")
        if ambiguous:
            explanation_parts.append("Broadcast outcome is unknown/in-flight; reconciliation is required. CIPHERUS never automatically rebroadcasts an uncertain payment.")
        elif payment_status == "broadcast":
            explanation_parts.append("Payment is broadcast and awaiting confirmations.")
        if manual_review:
            explanation_parts.append("Manual reconciliation/review is required; no automatic retry is offered.")

        stages = [
            {"stage": "payment_intent_creation", "status": "RECORDED" if (record is not None or decision is not None) else "MISSING", "source": "PaymentStore/PolicyStore"},
            {"stage": "policy_evaluation", "status": "RECORDED" if decision is not None else "MISSING", "outcome": policy_outcome, "policy_version": decision.policy_version if decision is not None else None, "decision_id": decision.decision_id if decision is not None else None},
            {"stage": "approval_collection", "status": approval_status, "approvals_count": approvals_count, "required_approvals": required_approvals, "required_roles": required_roles, "approval_roles": approval_roles, "required": policy_outcome == "REQUIRE_APPROVAL"},
            {"stage": "execution_eligibility", **eligibility},
            {"stage": "broadcast", "status": "AMBIGUOUS" if ambiguous else ("RECORDED" if payment_status in ("broadcast", "confirmed") else ("FAILED" if payment_status == "failed" else "NOT_BROADCAST")), "txid": record.txid if record is not None else None, "broadcast_at": record.broadcast_at if record is not None else None},
            {"stage": "confirmation", "status": "CONFIRMED" if (record is not None and record.confirmed) else ("PENDING_CONFIRMATIONS" if payment_status == "broadcast" else ("AMBIGUOUS" if ambiguous else "NOT_APPLICABLE")), "confirmations": record.confirmations if record is not None else None},
            {"stage": "reconciliation", "status": "REQUIRED" if recon_required else "NOT_REQUIRED", "manual_review_required": manual_review, "requires_confirmation": bool(record is not None and payment_status == "broadcast")},
        ]
        decision_public = None
        if decision is not None:
            decision_public = {
                "decision_id": decision.decision_id, "decision": decision.decision, "decision_hash": decision.decision_hash,
                "intent_id": decision.intent_id, "intent_invoice_id": decision.intent_invoice_id,
                "reason_codes": list(decision.reason_codes or ()), "explanation": (decision.explanation or "")[:900],
                "required_approvals": decision.required_approvals, "required_roles": list(decision.required_roles or ()),
                "allowed_roles": list(decision.allowed_roles or ()), "policy_id": decision.policy_id,
                "policy_version": decision.policy_version, "policy_hash": decision.policy_hash,
                "evaluated_at": decision.evaluated_at, "spending": _safe(decision.spending.to_dict() if hasattr(decision.spending, "to_dict") else {}),
            }
        record_public = None
        if record is not None:
            record_public = {
                "intent_id": record.intent_id, "invoice_id": record.invoice_id, "status": record.status,
                "amount_zatoshis": record.amount_zatoshis, "asset": "ZEC", "network": "zcash-testnet",
                "recipient_address": record.recipient_address, "memo": (record.memo or "")[:256] or None,
                "txid": record.txid, "confirmations": record.confirmations, "confirmed": bool(record.confirmed),
                "terminal": bool(record.terminal), "created_at": record.created_at, "updated_at": record.updated_at,
                "approved_at": record.approved_at, "broadcast_at": record.broadcast_at, "confirmed_at": record.confirmed_at,
                "expires_at": record.expires_at, "block_height": record.block_height, "block_hash": record.block_hash,
                "policy_decision_id": record.policy_decision_id, "policy_id": record.policy_id,
                "policy_version": record.policy_version, "policy_hash": record.policy_hash,
                "approvals_count": record.approvals_count, "approval_roles": list(record.approval_roles or ()),
                "required_approvals": record.required_approvals, "last_error": (record.last_error or "")[:240] or None,
                "review_note": (record.review_note or "")[:240] or None,
                "ambiguous_broadcast": ambiguous, "requires_reconciliation": recon_required,
            }
        reconciliation = {
            "required": recon_required, "manual_review_required": manual_review,
            "status": "REQUIRED" if recon_required else "NOT_REQUIRED",
            "txid": record.txid if record is not None else None,
            "confirmations": record.confirmations if record is not None else None,
            "last_error": (record.last_error or "")[:240] if record is not None and record.last_error else None,
            "review_note": (record.review_note or "")[:240] if record is not None and record.review_note else None,
            "updated_at": record.updated_at if record is not None else (decision.evaluated_at if decision is not None else None),
            "evidence_source": "PaymentStore + PolicyStore + FinancialContextEngine approval summary",
            "automatic_rebroadcast": False,
            "note": "Derived reconciliation view only; ambiguous broadcasts are never automatically retried/rebroadcast.",
        }
        updated_at = int(record.updated_at) if record is not None else int(decision.evaluated_at) if decision is not None else now
        return {
            "operation_id": intent_id, "intent_id": intent_id,
            "invoice_id": record.invoice_id if record is not None else (decision.intent_invoice_id if decision is not None else None),
            "lifecycle_state": lifecycle_state,
            "payment_status": payment_status, "policy_decision": policy_outcome,
            "policy_decision_id": decision.decision_id if decision is not None else (record.policy_decision_id if record is not None else None),
            "approval_status": approval_status, "approvals_count": approvals_count, "required_approvals": required_approvals,
            "required_roles": required_roles, "approval_roles": approval_roles,
            "broadcast_unknown": ambiguous, "manual_review_required": manual_review, "reconciliation_required": recon_required,
            "execution_eligibility": eligibility,
            "derived_explanation": " ".join(explanation_parts),
            "stages": stages, "reconciliation": reconciliation,
            "trust_gate": trust_state,
            "payment": record_public, "decision": decision_public, "approval": approval,
            "created_at": record.created_at if record is not None else (decision.evaluated_at if decision is not None else None),
            "updated_at": updated_at, "updated_at_iso": _iso(updated_at),
            "expires_at": record.expires_at if record is not None else None,
            "derived_view_only": True, "new_financial_state_machine": False,
            "authoritative_sources": ["PaymentStore", "PolicyStore", "FinancialContextEngine.get_approval_status"],
            "execution_authority": "none",
        }

    def operations(self, *, now: int | None = None, status: str | None = None, q: str | None = None, limit: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        max_items = 100 if limit is None else (int(limit) if isinstance(limit, str) and limit.isdigit() else limit)
        if type(max_items) is not int or not (1 <= max_items <= 200):
            raise ValueError("limit must be an integer in 1..200")
        if status is not None and (not isinstance(status, str) or len(status) > 64):
            raise ValueError("status must be a string up to 64 characters")
        if q is not None and (not isinstance(q, str) or len(q) > 128):
            raise ValueError("q must be a string up to 128 characters")
        payment_store = self.context.payment_store
        policy_store = self.context.policy_store
        if payment_store is None and policy_store is None:
            return self._envelope("operations", {"items": [], "total": 0}, available=False, reason="payment_and_policy_stores_not_configured", source="PaymentStore/PolicyStore derived lifecycle", now=current)
        intent_ids: list[str] = []
        try:
            if payment_store is not None:
                intent_ids.extend(str(rec.intent_id) for rec in payment_store.list_all())
            if policy_store is not None:
                for dec in policy_store.list_decisions(limit=500):
                    if dec.intent_id and dec.intent_id not in intent_ids:
                        intent_ids.append(dec.intent_id)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("operations", {"items": []}, available=False, reason=f"operations_read_failed:{type(exc).__name__}", source="PaymentStore/PolicyStore", now=current)
        trust_state = self._trust_execution_state()
        items = []
        for intent_id in intent_ids:
            item = self._derive_operation(intent_id, now=current, trust_state=trust_state)
            if item is None:
                continue
            if status and item["lifecycle_state"] != status:
                continue
            if q:
                haystack = " ".join(str(v or "") for v in (
                    item["operation_id"], item["invoice_id"], item["policy_decision_id"], item["payment_status"], item["policy_decision"], item["approval_status"], item["lifecycle_state"],
                )).lower()
                if q.lower() not in haystack:
                    continue
            items.append(item)
        items.sort(key=lambda item: (int(item.get("updated_at") or 0), str(item.get("operation_id"))), reverse=True)
        status_counts: dict[str, int] = {}
        for item in items:
            key = str(item["lifecycle_state"])
            status_counts[key] = status_counts.get(key, 0) + 1
        data = {
            "items": items[:max_items], "total": len(intent_ids), "returned": min(len(items), max_items),
            "lifecycle_state_counts": dict(sorted(status_counts.items())),
            "filter": {"status": status, "q": q, "limit": max_items},
            "derived_view_note": "Derived read-only lifecycle view over authoritative PaymentStore, PolicyStore and approval summaries; not a second financial state machine and not execution authority.",
            "automatic_rebroadcast": False,
            "limitations": [
                "No HTTP endpoint creates intents, approves/signs, executes, broadcasts or reconciles payments.",
                "Derived eligibility is explanatory only; existing deterministic orchestrator/TrustGate remain authoritative.",
            ],
        }
        return self._envelope("operations", data, available=True, reason=None, source="Derived from PaymentStore + PolicyStore + FinancialContextEngine approval summaries", now=current)

    def operation_detail(self, operation_id: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(operation_id, str) or not operation_id or len(operation_id) > 128:
            raise ValueError("operation_id must be a non-empty string up to 128 characters")
        if self.context.payment_store is None and self.context.policy_store is None:
            return self._envelope("operation_detail", {"found": False, "operation": None}, available=False, reason="payment_and_policy_stores_not_configured", source="PaymentStore/PolicyStore derived lifecycle", now=current)
        item = self._derive_operation(operation_id, now=current)
        if item is None:
            return self._envelope("operation_detail", {"found": False, "operation": None}, available=True, reason=None, source="Derived lifecycle", now=current)
        data = {"found": True, "operation": item, "evidence_scope": "Derived read-only lifecycle from deterministic backend records; no AI state and no wallet/KMS execution.", "execution_authority": "none"}
        return self._envelope("operation_detail", data, available=True, reason=None, source="Derived from PaymentStore + PolicyStore + approval summary", now=current)

    # -- Copilot operational context ---------------------------------------

    def copilot_context(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        wallet_env = self.wallet(now=current)
        trust_env = self.trust(now=current)
        infra_env = self.infrastructure(now=current)
        ops_env = self.operations(now=current, limit=20)
        wallet = wallet_env.get("data", {})
        trust = trust_env.get("data", {})
        infra = infra_env.get("data", {})
        ops = ops_env.get("data", {})
        warnings = list(dict.fromkeys(list(trust.get("warnings") or []) + list(infra.get("warnings") or [])))[:20]
        return {
            "context_schema": "cipherus-operational-copilot-context-v1",
            "classification": CLASS_CONFIDENTIAL,
            "retrieved_at": current,
            "source": "OperationalVisibilityService (read-only deterministic services)",
            "wallet": {
                "available": bool(wallet_env.get("available")), "reason": wallet_env.get("reason"),
                "network": wallet.get("network"), "connected": bool(wallet.get("connected")), "rpc_connected": bool(wallet.get("rpc_connected")),
                "balance_available": bool(wallet.get("balance_available")), "balance": wallet.get("balance") if wallet.get("balance_available") else None,
                "freshness": wallet.get("freshness"), "last_successful_sync_at": wallet.get("last_successful_sync_at"),
                "error": wallet.get("error") if not wallet_env.get("available") else None,
            },
            "trust": {
                "available": bool(trust_env.get("available")), "reason": trust_env.get("reason"),
                "local_integrity_status": (trust.get("local_integrity_verification") or {}).get("status"),
                "local_checkpoint": {k: (trust.get("local_checkpoint") or {}).get(k) for k in ("available", "sequence", "fresh", "created_at", "age_seconds")},
                "external_anchor_deployment": trust.get("external_anchor_deployment"),
                "independent_external_verification": trust.get("independent_external_verification"),
                "trust_gate": trust.get("trust_gate"), "recovery": trust.get("recovery"),
                "trust_scope_summary": trust.get("trust_scope_summary"),
                "warnings": trust.get("warnings"),
            },
            "infrastructure": {
                "available": bool(infra_env.get("available")), "operational_readiness": (self.health(now=current).get("data") or {}).get("operational_readiness"),
                "components": {name: {"available": item.get("available"), "status": item.get("status"), "reason": item.get("reason")} for name, item in (infra.get("components") or {}).items()},
                "alerting": {"available": (infra.get("alerting") or {}).get("available"), "status": (infra.get("alerting") or {}).get("status")},
                "scheduler": {"available": (infra.get("scheduler") or {}).get("available"), "status": (infra.get("scheduler") or {}).get("status")},
                "supervisor": {"available": (infra.get("supervisor") or {}).get("available"), "status": (infra.get("supervisor") or {}).get("status")},
                "kms": {"available": (infra.get("kms") or {}).get("available"), "status": (infra.get("kms") or {}).get("status"), "security_level": (infra.get("kms") or {}).get("security_level"), "hardware_backed": False},
                "copilot": {"available": (infra.get("copilot") or {}).get("available"), "real_inference_status": (infra.get("copilot") or {}).get("real_inference_status")},
                "warnings": infra.get("warnings"),
            },
            "operations": {
                "available": bool(ops_env.get("available")), "reason": ops_env.get("reason"),
                "total": ops.get("total"), "lifecycle_state_counts": ops.get("lifecycle_state_counts"),
                "items": [
                    {
                        "operation_id": item.get("operation_id"), "lifecycle_state": item.get("lifecycle_state"),
                        "payment_status": item.get("payment_status"), "policy_decision": item.get("policy_decision"),
                        "approval_status": item.get("approval_status"), "broadcast_unknown": item.get("broadcast_unknown"),
                        "reconciliation_required": item.get("reconciliation_required"), "derived_explanation": item.get("derived_explanation"),
                    } for item in (ops.get("items") or [])[:10]
                ],
                "automatic_rebroadcast": False,
            },
            "warnings": warnings,
            "limitations": [
                "Operational context is derived read-only information for advisory explanation; deterministic backend records remain authoritative.",
                "AI cannot approve, sign, execute, broadcast, modify policies/roles/keys/TrustGate, perform recovery or trigger automatic rebroadcast.",
                "Unavailable components are reported as unavailable; no wallet balance/trust deployment is invented.",
            ],
        }


def build_operational_visibility(core: Any, config: Mapping[str, Any] | None = None, *, clock: Callable[[], float] = time.time, **injected: Any) -> OperationalVisibilityService:
    """Build visibility service from optional, explicitly configured components.

    Config presence is intent only; availability is determined by live read-only checks.
    Any error is captured as a safe code and surfaced as unavailable/explicit status.
    """
    config = dict(config or {})
    ops_cfg = config.get("operations") if isinstance(config, Mapping) else None
    if ops_cfg is not None and not isinstance(ops_cfg, Mapping):
        raise ValueError("operations config must be an object")
    ops_cfg = dict(ops_cfg or {})
    allowed = {"wallet", "runtime_config", "anchor_provider", "kms", "kms_key_db", "supervisor_state_file", "deployment_evidence_file"}
    unknown = set(ops_cfg) - allowed
    if unknown:
        raise ValueError(f"unknown operations config field(s): {sorted(unknown)}")
    wallet_backend = injected.get("wallet_backend")
    wallet_init_error = None
    config_errors: dict[str, str] = {}
    if wallet_backend is None and isinstance(ops_cfg.get("wallet"), Mapping):
        wallet_spec = ops_cfg["wallet"]
        if wallet_spec.get("backend") != "zecd_env":
            config_errors["wallet"] = "unsupported_wallet_backend"
        else:
            try:
                from ..zcash_backend import ZecdBackend
                wallet_backend = ZecdBackend.from_env()
            except Exception as exc:  # noqa: BLE001
                wallet_init_error = str(getattr(exc, "code", None) or f"wallet_backend_unavailable:{type(exc).__name__}")[:120]
                config_errors["wallet"] = wallet_init_error
    security_runtime = injected.get("security_runtime")
    if security_runtime is None and ops_cfg.get("runtime_config"):
        try:
            from ..operational_config import build_runtime_from_config, load_json_config
            runtime_cfg = load_json_config(str(ops_cfg["runtime_config"]))
            security_runtime = build_runtime_from_config(runtime_cfg, clock=clock, activate=False)
        except Exception as exc:  # noqa: BLE001
            config_errors["runtime_config"] = str(getattr(exc, "code", None) or f"runtime_config_error:{type(exc).__name__}")[:120]
    anchor_provider = injected.get("anchor_provider")
    if anchor_provider is None and isinstance(ops_cfg.get("anchor_provider"), Mapping):
        try:
            from ..operational_config import build_provider_from_spec
            anchor_provider = build_provider_from_spec(ops_cfg["anchor_provider"])
        except Exception as exc:  # noqa: BLE001
            config_errors["anchor_provider"] = str(getattr(exc, "code", None) or f"anchor_provider_error:{type(exc).__name__}")[:120]
    supervisor = injected.get("supervisor")
    if supervisor is None and ops_cfg.get("supervisor_state_file"):
        try:
            import json
            from pathlib import Path
            raw = json.loads(Path(str(ops_cfg["supervisor_state_file"])).read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                supervisor = raw
            else:
                config_errors["supervisor_state_file"] = "invalid_supervisor_state"
        except Exception as exc:  # noqa: BLE001
            config_errors["supervisor_state_file"] = f"supervisor_state_unreadable:{type(exc).__name__}"
    kms_config = injected.get("kms_config", ops_cfg.get("kms"))
    kms_key_db = injected.get("kms_key_db", ops_cfg.get("kms_key_db"))
    if kms_config is not None and not isinstance(kms_config, Mapping):
        config_errors["kms"] = "invalid_kms_config"
        kms_config = None
    return OperationalVisibilityService(
        core, clock=clock, config=ops_cfg, wallet_backend=wallet_backend, wallet_init_error=wallet_init_error,
        security_runtime=security_runtime, anchor_provider=anchor_provider,
        alert_manager=injected.get("alert_manager"), scheduler=injected.get("scheduler"), supervisor=supervisor,
        kms_config=kms_config, kms_key_db=kms_key_db,
        external_verification=injected.get("external_verification"), external_deployment_evidence=injected.get("external_deployment_evidence"),
        config_errors=config_errors,
    )
