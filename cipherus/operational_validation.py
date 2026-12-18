"""M015 read-only environment preflight and strict testnet network isolation.

This module is a validation layer only. It never creates, signs, approves,
broadcasts, reconciles or otherwise mutates financial state. It composes the
existing deterministic services and reports explicit classifications:

``READY`` / ``DEGRADED`` / ``BLOCKED`` / ``NOT_CONFIGURED`` / ``UNKNOWN``

``UNKNOWN`` is never treated as ``READY``. All execution preconditions must be
positively ``READY`` before ``live_execution_allowed`` can be true. Any
wallet/backend error is reduced to a safe code; RPC URLs, credentials, keys,
seed phrases and raw exception messages are never returned.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Mapping

from .zcash_backend import NETWORK_TESTNET

READY = "READY"
DEGRADED = "DEGRADED"
BLOCKED = "BLOCKED"
NOT_CONFIGURED = "NOT_CONFIGURED"
UNKNOWN = "UNKNOWN"
STATUSES = (READY, DEGRADED, BLOCKED, NOT_CONFIGURED, UNKNOWN)
MAINNET_NETWORKS = frozenset({"zcash-mainnet", "mainnet", "main", "main-net", "zcash-main"})
EXPECTED_NETWORK = NETWORK_TESTNET
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ROLES = frozenset({"operator", "approver", "admin"})


class NetworkIsolationError(RuntimeError):
    """Raised when testnet isolation cannot be positively verified."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _safe_error(exc: BaseException) -> str:
    code = getattr(exc, "code", None)
    if isinstance(code, str) and 0 < len(code) <= 80:
        return code
    return type(exc).__name__


def _sanitize_text(value: Any, *, limit: int = 240) -> str:
    text = str(value)[:limit]
    text = re.sub(r"https?://\S+", "[redacted-url]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"(?i)(password|passphrase|token|secret|credential|rpc[_-]?user|rpc[_-]?password)\s*[=:]\s*\S+",
        r"\1=[redacted]",
        text,
    )
    return text


def _network_value(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return normalized or None


def verify_testnet_isolation(
    configured_network: Any,
    backend_network: Any,
    wallet_network: Any,
) -> dict[str, Any]:
    """Positively verify configured, backend and wallet networks are testnet.

    Only the exact logical network ``zcash-testnet`` is accepted. Mainnet names
    or any other/missing value fail closed with no fallback. This helper is
    pure and read-only; callers must not perform transaction-related actions
    unless ``allowed`` is true.
    """
    inputs = {
        "configured_network": configured_network,
        "backend_network": backend_network,
        "wallet_network": wallet_network,
    }
    checks: dict[str, dict[str, Any]] = {}
    reasons: list[str] = []
    mainnet_detected = False
    for name, raw in inputs.items():
        normalized = _network_value(raw)
        if normalized == NETWORK_TESTNET:
            status = READY
            reason = None
        elif normalized is None:
            status = UNKNOWN
            reason = f"{name}_not_verified"
        elif normalized in MAINNET_NETWORKS or "mainnet" in normalized:
            status = BLOCKED
            reason = "mainnet_forbidden"
            mainnet_detected = True
        else:
            status = BLOCKED
            reason = "wrong_network"
        checks[name] = {
            "status": status,
            "reported": _sanitize_text(raw, limit=80) if raw is not None else None,
            "expected": EXPECTED_NETWORK,
            "reason": reason,
        }
        if reason:
            reasons.append(reason)
    allowed = not reasons
    if allowed:
        overall = READY
        reason = None
    elif mainnet_detected:
        overall = BLOCKED
        reason = "mainnet_forbidden"
    elif any(item["status"] == BLOCKED for item in checks.values()):
        overall = BLOCKED
        reason = "wrong_network_or_network_mismatch"
    else:
        overall = BLOCKED
        reason = "network_not_positively_verified"
    return {
        "allowed": allowed,
        "status": overall,
        "reason": reason,
        "reasons": reasons,
        "expected_network": EXPECTED_NETWORK,
        "mainnet_allowed": False,
        "fallback_to_mainnet_allowed": False,
        "checks": checks,
        "secrets_included": False,
    }


def require_testnet_isolation(configured_network: Any, backend_network: Any, wallet_network: Any) -> dict[str, Any]:
    """Return the verification result or raise :class:`NetworkIsolationError`."""
    result = verify_testnet_isolation(configured_network, backend_network, wallet_network)
    if not result["allowed"]:
        raise NetworkIsolationError(result["reason"] or "network_not_positively_verified", "testnet isolation could not be positively verified")
    return result


def _check(status: str, *, reason: str | None = None, details: Mapping[str, Any] | None = None, critical: bool = True) -> dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"invalid preflight status {status!r}")
    return {
        "status": status,
        "reason": reason,
        "critical": critical,
        "details": dict(details or {}),
    }


def _safe_mapping(value: Any, keys: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    return {key: value[key] for key in keys if key in value and isinstance(value[key], (str, int, bool, float, type(None)))}


class EnvironmentPreflight:
    """Read-only operational preflight for M015 integrated validation.

    All constructor arguments are optional existing components/probes. Missing
    components are reported as ``NOT_CONFIGURED``; they are never invented.
    """

    def __init__(
        self,
        *,
        configured_network: Any = None,
        wallet_backend: Any = None,
        wallet_sync_probe: Callable[[], Any] | None = None,
        fee_policy: Mapping[str, Any] | None = None,
        payment_store: Any = None,
        policy_store: Any = None,
        key_management: Any = None,
        trust_gate: Any = None,
        security_runtime: Any = None,
        auth_service: Any = None,
        operator: Any = None,
        extra_audit_stores: Mapping[str, Any] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.configured_network = configured_network
        self.wallet_backend = wallet_backend
        self.wallet_sync_probe = wallet_sync_probe
        self.fee_policy = dict(fee_policy) if isinstance(fee_policy, Mapping) else None
        self.payment_store = payment_store
        self.policy_store = policy_store
        self.key_management = key_management
        self.trust_gate = trust_gate
        self.security_runtime = security_runtime
        self.auth_service = auth_service
        self.operator = operator
        self.extra_audit_stores = dict(extra_audit_stores or {})
        self._clock = clock

    # -- component probes (read-only) ------------------------------------
    def _probe_backend(self) -> dict[str, Any]:
        out: dict[str, Any] = {"present": self.wallet_backend is not None, "caps": None, "caps_error": None, "network_info": None, "network_error": None, "balance": None, "balance_error": None}
        backend = self.wallet_backend
        if backend is None:
            return out
        try:
            out["caps"] = backend.get_capabilities()
        except Exception as exc:  # noqa: BLE001 - report safe code only
            out["caps_error"] = _safe_error(exc)
        try:
            out["network_info"] = backend.get_network_info()
        except Exception as exc:  # noqa: BLE001
            out["network_error"] = _safe_error(exc)
        caps = out["caps"]
        if caps is not None and bool(getattr(caps, "supports_balance", False)):
            try:
                out["balance"] = backend.get_balance()
            except Exception as exc:  # noqa: BLE001
                out["balance_error"] = _safe_error(exc)
        return out

    def _probe_sync(self, backend_probe: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        if self.wallet_sync_probe is not None:
            try:
                value = self.wallet_sync_probe()
                if not isinstance(value, Mapping):
                    return None, "sync_probe_invalid_response"
                return dict(value), None
            except Exception as exc:  # noqa: BLE001
                return None, _safe_error(exc)
        backend = self.wallet_backend
        wallet = getattr(backend, "wallet", None) if backend is not None else None
        if wallet is not None and callable(getattr(wallet, "wallet_info", None)):
            try:
                value = wallet.wallet_info()
                if not isinstance(value, Mapping):
                    return None, "wallet_info_invalid_response"
                return dict(value), None
            except Exception as exc:  # noqa: BLE001
                return None, _safe_error(exc)
        return None, "sync_state_not_exposed"

    def _active_policy(self) -> tuple[Any | None, str | None]:
        if self.policy_store is None:
            return None, "policy_store_not_configured"
        try:
            return self.policy_store.get_active_policy("cipherus-treasury"), None
        except Exception as exc:  # noqa: BLE001
            return None, _safe_error(exc)

    def _verify_one_audit(self, name: str, component: Any) -> dict[str, Any]:
        if component is None:
            return {"name": name, "status": NOT_CONFIGURED, "reason": "not_configured"}
        try:
            if name == "kms" and callable(getattr(component, "verify_audit", None)):
                result = component.verify_audit()
            elif callable(getattr(component, "verify_integrity", None)):
                result = component.verify_integrity()
            elif callable(getattr(component, "verify_chain", None)):
                result = component.verify_chain()
            elif callable(getattr(component, "verify_events", None)):
                result = component.verify_events()
            else:
                return {"name": name, "status": UNKNOWN, "reason": "verification_method_unavailable"}
            if isinstance(result, Mapping):
                valid = result.get("valid")
                if valid is None and isinstance(result.get("report"), Mapping):
                    valid = result["report"].get("valid")
                if valid is None and hasattr(result, "valid"):
                    valid = result.valid
            else:
                valid = getattr(result, "valid", None)
            if valid is True:
                return {"name": name, "status": READY, "reason": None}
            if valid is False:
                return {"name": name, "status": BLOCKED, "reason": "integrity_verification_failed"}
            return {"name": name, "status": UNKNOWN, "reason": "verification_result_missing"}
        except Exception as exc:  # noqa: BLE001
            return {"name": name, "status": BLOCKED, "reason": _safe_error(exc)}

    def run(self, *, now: int | None = None) -> dict[str, Any]:
        current = int(self._clock()) if now is None else int(now)
        if current < 0:
            raise ValueError("now must be a non-negative integer")
        checks: dict[str, dict[str, Any]] = {}
        backend_probe = self._probe_backend()
        caps = backend_probe["caps"]
        network_info = backend_probe["network_info"]
        caps_network = getattr(caps, "network", None) if caps is not None else None
        runtime_network = getattr(network_info, "network", None) if network_info is not None else None

        # 1. Explicit configured network.
        configured_norm = _network_value(self.configured_network)
        if configured_norm == NETWORK_TESTNET:
            checks["testnet_configuration"] = _check(READY, details={"configured_network": NETWORK_TESTNET})
        elif configured_norm is None:
            checks["testnet_configuration"] = _check(UNKNOWN, reason="network_configuration_not_verified", details={"configured_network": None})
        elif configured_norm in MAINNET_NETWORKS or "mainnet" in configured_norm:
            checks["testnet_configuration"] = _check(BLOCKED, reason="mainnet_forbidden", details={"configured_network": _sanitize_text(self.configured_network, limit=80)})
        else:
            checks["testnet_configuration"] = _check(BLOCKED, reason="wrong_network", details={"configured_network": _sanitize_text(self.configured_network, limit=80), "expected_network": EXPECTED_NETWORK})

        # 2. Network isolation: configured/backend/wallet all positively testnet.
        isolation = verify_testnet_isolation(self.configured_network, caps_network, runtime_network)
        checks["network_isolation"] = _check(
            READY if isolation["allowed"] else BLOCKED,
            reason=isolation["reason"],
            details={
                "allowed": isolation["allowed"],
                "expected_network": EXPECTED_NETWORK,
                "mainnet_allowed": False,
                "checks": isolation["checks"],
            },
        )

        # 3. Backend identity.
        if not backend_probe["present"]:
            checks["backend_identity"] = _check(NOT_CONFIGURED, reason="wallet_backend_not_configured")
        elif backend_probe["caps_error"] is not None:
            checks["backend_identity"] = _check(BLOCKED, reason="capabilities_unavailable", details={"error_code": backend_probe["caps_error"]})
        elif caps is None:
            checks["backend_identity"] = _check(UNKNOWN, reason="capabilities_missing")
        else:
            caps_backend_id = getattr(caps, "backend_id", None)
            info_backend_id = getattr(network_info, "backend_id", None) if network_info is not None else None
            if not isinstance(caps_backend_id, str) or not caps_backend_id:
                checks["backend_identity"] = _check(BLOCKED, reason="backend_identity_missing")
            elif network_info is not None and info_backend_id != caps_backend_id:
                checks["backend_identity"] = _check(BLOCKED, reason="backend_identity_mismatch", details={"capabilities_backend_id": _sanitize_text(caps_backend_id, limit=80), "network_info_backend_id": _sanitize_text(info_backend_id, limit=80)})
            else:
                checks["backend_identity"] = _check(READY, details={
                    "backend_id": _sanitize_text(caps_backend_id, limit=80),
                    "provider_type": _sanitize_text(getattr(caps, "provider_type", None), limit=80),
                    "api_version": _sanitize_text(getattr(caps, "api_version", None), limit=80),
                    "network": _sanitize_text(caps_network, limit=80),
                })

        # 4. Wallet connectivity and 5. RPC availability.
        if not backend_probe["present"]:
            checks["wallet_connectivity"] = _check(NOT_CONFIGURED, reason="wallet_backend_not_configured")
            checks["rpc_availability"] = _check(NOT_CONFIGURED, reason="wallet_backend_not_configured")
        elif backend_probe["network_error"] is not None:
            checks["wallet_connectivity"] = _check(BLOCKED, reason="wallet_backend_unavailable", details={"error_code": backend_probe["network_error"]})
            checks["rpc_availability"] = _check(BLOCKED, reason="rpc_read_failed", details={"error_code": backend_probe["network_error"]})
        elif network_info is None:
            checks["wallet_connectivity"] = _check(UNKNOWN, reason="network_info_missing")
            checks["rpc_availability"] = _check(UNKNOWN, reason="rpc_state_unknown")
        else:
            checks["wallet_connectivity"] = _check(READY, details={
                "connected": True,
                "network": _sanitize_text(getattr(network_info, "network", None), limit=80),
                "chain": _sanitize_text(getattr(network_info, "chain", None), limit=40),
                "block_height": getattr(network_info, "block_height", None),
                "connections": getattr(network_info, "connections", None),
            })
            checks["rpc_availability"] = _check(READY, reason=None, details={"rpc_read_succeeded": True, "rpc_endpoint_exposed": False})

        # 6. Wallet synchronization state.
        if not backend_probe["present"]:
            checks["wallet_sync_state"] = _check(NOT_CONFIGURED, reason="wallet_backend_not_configured")
        else:
            sync, sync_error = self._probe_sync(backend_probe)
            if sync is None:
                checks["wallet_sync_state"] = _check(UNKNOWN, reason=sync_error or "sync_state_unknown")
            else:
                scanning = sync.get("scanning")
                synced = sync.get("synced")
                if scanning is True:
                    checks["wallet_sync_state"] = _check(DEGRADED, reason="wallet_scanning", details={"scanning": True, "synced": synced})
                elif scanning is False and synced is not False:
                    checks["wallet_sync_state"] = _check(READY, details={"scanning": False, "synced": synced if isinstance(synced, bool) else None, "sync_source": "wallet_read_only_probe"})
                elif synced is False:
                    checks["wallet_sync_state"] = _check(DEGRADED, reason="wallet_not_synced", details={"scanning": scanning, "synced": False})
                else:
                    checks["wallet_sync_state"] = _check(UNKNOWN, reason="sync_state_not_exposed", details={"scanning": scanning if isinstance(scanning, bool) else None})

        # 7. Wallet balance (positive spendable balance required for live send).
        if not backend_probe["present"]:
            checks["wallet_balance"] = _check(NOT_CONFIGURED, reason="wallet_backend_not_configured")
        elif caps is None:
            checks["wallet_balance"] = _check(UNKNOWN, reason="capabilities_missing")
        elif not bool(getattr(caps, "supports_balance", False)):
            checks["wallet_balance"] = _check(NOT_CONFIGURED, reason="balance_capability_unavailable")
        elif backend_probe["balance_error"] is not None:
            checks["wallet_balance"] = _check(BLOCKED, reason="wallet_balance_unavailable", details={"error_code": backend_probe["balance_error"]})
        elif backend_probe["balance"] is None:
            checks["wallet_balance"] = _check(UNKNOWN, reason="balance_response_missing")
        else:
            balance = backend_probe["balance"]
            spendable = getattr(balance, "spendable_zats", None)
            if type(spendable) is not int or spendable < 0:
                checks["wallet_balance"] = _check(BLOCKED, reason="invalid_balance_response")
            elif spendable == 0:
                checks["wallet_balance"] = _check(BLOCKED, reason="insufficient_spendable_balance", details={"spendable_zats": 0})
            else:
                checks["wallet_balance"] = _check(READY, details={
                    "spendable_zats": spendable,
                    "trusted_zats": getattr(balance, "trusted_zats", None),
                    "untrusted_pending_zats": getattr(balance, "untrusted_pending_zats", None),
                    "immature_zats": getattr(balance, "immature_zats", None),
                    "balance_source": "configured_wallet_backend_read_only",
                })

        # 8. Fee estimation or explicit safe fee policy.
        if caps is None:
            checks["fee_estimation"] = _check(NOT_CONFIGURED, reason="wallet_backend_or_capabilities_not_configured")
        elif bool(getattr(caps, "fee_reporting", False)):
            checks["fee_estimation"] = _check(READY, details={"mode": "backend_fee_reporting"})
        elif self.fee_policy:
            safe_policy = _safe_mapping(self.fee_policy, ("source", "mode", "max_fee_zats", "fee_zats", "note"))
            if any(key in self.fee_policy for key in ("max_fee_zats", "fee_zats")):
                checks["fee_estimation"] = _check(READY, details={"mode": "configured_safe_fee_policy", "fee_policy": safe_policy})
            else:
                checks["fee_estimation"] = _check(NOT_CONFIGURED, reason="fee_policy_missing_bounded_fee", details={"fee_policy": safe_policy})
        else:
            checks["fee_estimation"] = _check(NOT_CONFIGURED, reason="fee_estimation_unavailable_no_fee_policy", details={"backend_fee_reporting": False})

        # 9. KMS availability and audit chain.
        if self.key_management is None:
            checks["kms_availability"] = _check(NOT_CONFIGURED, reason="kms_not_configured")
        else:
            kms_audit = self._verify_one_audit("kms", self.key_management)
            caps_obj = getattr(self.key_management, "capabilities", None)
            provider_obj = getattr(self.key_management, "provider", None)
            provider_id_value = getattr(provider_obj, "provider_id", None)
            if callable(provider_id_value):
                try:
                    provider_id_value = provider_id_value()
                except Exception:  # noqa: BLE001
                    provider_id_value = None
            if not isinstance(provider_id_value, str):
                provider_id_value = None
            kms_details = {
                "provider_id": _sanitize_text(provider_id_value, limit=80) if provider_id_value is not None else None,
                "provider_type": _sanitize_text(getattr(caps_obj, "provider_type", None), limit=80),
                "security_level": _sanitize_text(getattr(caps_obj, "security_level", None), limit=80),
                "hardware_backed": bool(getattr(caps_obj, "hardware_backed", False)),
                "external_kms": bool(getattr(caps_obj, "external_kms", False)),
                "audit_chain_status": kms_audit["status"],
            }
            if kms_audit["status"] != READY:
                checks["kms_availability"] = _check(BLOCKED, reason=kms_audit["reason"] or "kms_audit_invalid", details=kms_details)
            else:
                try:
                    keys = self.key_management.list_keys_view(now=current) if callable(getattr(self.key_management, "list_keys_view", None)) else []
                    kms_details["registered_key_count"] = len(keys)
                except Exception as exc:  # noqa: BLE001
                    checks["kms_availability"] = _check(BLOCKED, reason="kms_registry_unreadable", details={**kms_details, "error_code": _safe_error(exc)})
                else:
                    checks["kms_availability"] = _check(READY, details=kms_details)

        # 10/11. Approval and policy configuration from active policy.
        policy, policy_error = self._active_policy()
        if self.policy_store is None:
            checks["policy_configuration"] = _check(NOT_CONFIGURED, reason="policy_store_not_configured")
            checks["approval_configuration"] = _check(NOT_CONFIGURED, reason="policy_store_not_configured")
        elif policy is None:
            checks["policy_configuration"] = _check(BLOCKED if policy_error != "policy_store_not_configured" else NOT_CONFIGURED, reason=policy_error or "active_policy_missing")
            checks["approval_configuration"] = _check(BLOCKED if policy_error != "policy_store_not_configured" else NOT_CONFIGURED, reason=policy_error or "active_policy_missing")
        else:
            policy_hash = getattr(policy, "policy_hash", None)
            policy_details = {
                "policy_id": _sanitize_text(getattr(policy, "policy_id", None), limit=80),
                "policy_version": getattr(policy, "version", None),
                "policy_hash": policy_hash if isinstance(policy_hash, str) else None,
                "effective_from": getattr(policy, "effective_from", None),
                "expires_at": getattr(policy, "expires_at", None),
            }
            if not isinstance(policy_hash, str) or not _HEX64.match(policy_hash):
                checks["policy_configuration"] = _check(BLOCKED, reason="policy_hash_invalid", details=policy_details)
            else:
                checks["policy_configuration"] = _check(READY, details=policy_details)
            allowed_roles = tuple(getattr(policy, "allowed_approval_roles", ()) or ())
            required_roles = tuple(getattr(policy, "required_approval_roles", ()) or ())
            tiers = tuple(getattr(policy, "approval_tiers", ()) or ())
            approval_details = {
                "allowed_approval_roles": list(allowed_roles),
                "required_approval_roles": list(required_roles),
                "approval_tiers_count": len(tiers),
                "managed_approvals_required": self.key_management is not None,
            }
            if not allowed_roles:
                checks["approval_configuration"] = _check(BLOCKED, reason="approval_roles_not_configured", details=approval_details)
            elif any(role not in allowed_roles for role in required_roles):
                checks["approval_configuration"] = _check(BLOCKED, reason="required_role_not_allowed", details=approval_details)
            else:
                checks["approval_configuration"] = _check(READY, details=approval_details)

        # 12. TrustGate status.
        gate_freshness: dict[str, Any] | None = None
        if self.trust_gate is None:
            checks["trust_gate_status"] = _check(NOT_CONFIGURED, reason="trust_gate_not_configured")
        else:
            try:
                gate_state = self.trust_gate.state() if callable(getattr(self.trust_gate, "state", None)) else None
                allowed = bool(self.trust_gate.is_allowed("payment.execute"))
                gate_error = None
                freshness_fn = getattr(self.trust_gate, "freshness_status", None)
                if callable(freshness_fn):
                    gate_freshness = freshness_fn()
                if allowed and callable(getattr(self.trust_gate, "require", None)):
                    try:
                        self.trust_gate.require("payment.execute")
                    except Exception as exc:  # noqa: BLE001 - freshness/state authorization failed closed
                        allowed = False
                        gate_error = _safe_error(exc)
                if allowed:
                    checks["trust_gate_status"] = _check(READY, details={"trust_state": gate_state, "payment_execute_allowed": True})
                else:
                    details = {"trust_state": gate_state, "payment_execute_allowed": False, "freshness": self._safe_freshness(gate_freshness)}
                    if gate_error is not None:
                        details["error_code"] = gate_error
                    checks["trust_gate_status"] = _check(BLOCKED, reason="trust_gate_denied", details=details)
            except Exception as exc:  # noqa: BLE001
                checks["trust_gate_status"] = _check(BLOCKED, reason="trust_gate_error", details={"error_code": _safe_error(exc)})

        # 13. Checkpoint freshness.
        if self.security_runtime is not None:
            try:
                freshness = self.security_runtime.freshness(now=current)
                safe = self._safe_freshness(freshness)
                if freshness.get("fresh") is True and freshness.get("degraded") is not True:
                    checks["checkpoint_freshness"] = _check(READY, details=safe)
                elif freshness.get("degraded") is True:
                    checks["checkpoint_freshness"] = _check(BLOCKED, reason="checkpoint_not_fresh", details=safe)
                else:
                    checks["checkpoint_freshness"] = _check(UNKNOWN, reason="freshness_state_unknown", details=safe)
            except Exception as exc:  # noqa: BLE001
                checks["checkpoint_freshness"] = _check(BLOCKED, reason="freshness_check_failed", details={"error_code": _safe_error(exc)})
        elif gate_freshness is not None:
            safe = self._safe_freshness(gate_freshness)
            if gate_freshness.get("fresh") is True and gate_freshness.get("degraded") is not True:
                checks["checkpoint_freshness"] = _check(READY, details=safe)
            elif gate_freshness.get("degraded") is True:
                checks["checkpoint_freshness"] = _check(BLOCKED, reason="checkpoint_not_fresh", details=safe)
            else:
                checks["checkpoint_freshness"] = _check(UNKNOWN, reason="freshness_state_unknown", details=safe)
        else:
            checks["checkpoint_freshness"] = _check(NOT_CONFIGURED, reason="security_runtime_or_freshness_not_configured")

        # 14. Audit storage integrity (real stores only; missing stores are not fabricated).
        audit_components: dict[str, Any] = {}
        if self.payment_store is not None:
            audit_components["payments"] = self.payment_store
        if self.policy_store is not None:
            audit_components["policy"] = self.policy_store
        if self.key_management is not None:
            audit_components["kms"] = self.key_management
        audit_components.update(self.extra_audit_stores)
        if not audit_components:
            checks["audit_storage_integrity"] = _check(NOT_CONFIGURED, reason="audit_stores_not_configured")
        else:
            audit_results = [self._verify_one_audit(name, component) for name, component in audit_components.items()]
            if all(item["status"] == READY for item in audit_results):
                checks["audit_storage_integrity"] = _check(READY, details={"stores": audit_results})
            else:
                checks["audit_storage_integrity"] = _check(BLOCKED, reason="audit_or_store_integrity_failed", details={"stores": audit_results})

        # 15. Authentication and operator permissions.
        operator = self.operator
        if operator is None:
            checks["authentication_and_permissions"] = _check(NOT_CONFIGURED, reason="no_authenticated_operator")
        else:
            def op_get(name: str, default: Any = None) -> Any:
                if isinstance(operator, Mapping):
                    return operator.get(name, default)
                return getattr(operator, name, default)

            authenticated = op_get("authenticated") is True
            operator_id = op_get("operator_id")
            role = op_get("role")
            permissions = op_get("permissions") or []
            perm_set = set(permissions) if isinstance(permissions, (list, tuple, set, frozenset)) else set()
            auth_details = {
                "operator_id": _sanitize_text(operator_id, limit=80) if operator_id is not None else None,
                "role": role if isinstance(role, str) else None,
                "permissions": sorted(str(p) for p in perm_set)[:40],
                "auth_source": _sanitize_text(op_get("source", "unspecified"), limit=80),
                "production_identity_provider_configured": bool(op_get("production_identity_provider_configured", False)),
                "auth_service_attached": self.auth_service is not None,
            }
            if not authenticated:
                checks["authentication_and_permissions"] = _check(BLOCKED, reason="operator_not_authenticated", details=auth_details)
            elif not isinstance(operator_id, str) or not operator_id or role not in _SAFE_ROLES:
                checks["authentication_and_permissions"] = _check(BLOCKED, reason="operator_role_not_authorized", details=auth_details)
            elif "operations.read" not in perm_set:
                checks["authentication_and_permissions"] = _check(BLOCKED, reason="missing_operations_read_permission", details=auth_details)
            else:
                checks["authentication_and_permissions"] = _check(READY, details=auth_details)

        blocking = [name for name, item in checks.items() if item["critical"] and item["status"] != READY]
        if not blocking:
            overall = READY
        else:
            statuses = [checks[name]["status"] for name in blocking]
            if any(status in (BLOCKED, NOT_CONFIGURED, UNKNOWN) for status in statuses):
                overall = BLOCKED
            elif any(status == DEGRADED for status in statuses):
                overall = DEGRADED
            else:
                overall = BLOCKED
        warnings: list[str] = []
        if overall != READY:
            warnings.append("live execution is blocked: one or more critical preflight checks are not READY")
        if not checks["authentication_and_permissions"]["details"].get("production_identity_provider_configured", False):
            warnings.append("production identity provider is not configured; local-development auth or no operator session only")
        if checks.get("fee_estimation", {}).get("status") != READY:
            warnings.append("fee estimation or safe bounded fee policy is not configured")
        if checks["trust_gate_status"]["status"] == READY and not self._runtime_hardened():
            warnings.append("trust gate uses local/development profile; independent external anchor is NOT_DEPLOYED")

        return {
            "schema": "cipherus-preflight-m015-v1",
            "generated_at": current,
            "overall_status": overall,
            "live_execution_allowed": overall == READY,
            "checks": checks,
            "blocking_checks": blocking,
            "warnings": warnings,
            "network_isolation": isolation,
            "mainnet_allowed": False,
            "testnet_only": True,
            "secrets_included": False,
        }

    def _runtime_hardened(self) -> bool:
        runtime = self.security_runtime
        if runtime is None:
            return False
        return bool(getattr(runtime, "hardened", False))

    @staticmethod
    def _safe_freshness(value: Any) -> dict[str, Any] | None:
        if not isinstance(value, Mapping):
            return None
        out: dict[str, Any] = {}
        for key in ("fresh", "degraded", "now", "checkpoint_age_seconds", "verification_age_seconds", "provider_available", "last_checkpoint_id", "last_checkpoint_sequence", "max_checkpoint_age_seconds", "max_verification_age_seconds"):
            if key in value and isinstance(value[key], (str, int, bool, float, type(None))):
                out[key] = value[key]
        reasons = value.get("reasons")
        if isinstance(reasons, (list, tuple)):
            out["reasons"] = [_sanitize_text(reason, limit=180) for reason in reasons[:12]]
        return out
