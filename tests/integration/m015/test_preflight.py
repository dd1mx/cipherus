"""M015 environment preflight and strict testnet network-isolation validation."""
from __future__ import annotations

import json

import pytest

from cipherus.operational_validation import (
    BLOCKED,
    DEGRADED,
    NOT_CONFIGURED,
    READY,
    UNKNOWN,
    EnvironmentPreflight,
    NetworkIsolationError,
    require_testnet_isolation,
    verify_testnet_isolation,
)
from cipherus.zcash_backend import BackendBalance, BackendCapabilities, NetworkInfo

from .helpers import NOW, OPERATOR_FIXTURE, build_integrated_stack, preflight_for_stack, simulated_backend

pytestmark = [pytest.mark.m015, pytest.mark.m015_integration]
EXECUTION_TYPE = "INTEGRATION"
ENVIRONMENT = "real local preflight module + real local deterministic services; injected simulated backend where wallet is needed"
LIMITATIONS = "No live wallet/RPC or external anchor; classifications reflect injected/synthetic components in READY cases and actual missing environment in BLOCKED cases."


def test_preflight_missing_live_environment_is_blocked_and_unknown_is_never_ready():
    result = EnvironmentPreflight(configured_network="zcash-testnet", clock=lambda: NOW).run(now=NOW)
    assert result["schema"] == "cipherus-preflight-m015-v1"
    assert result["overall_status"] == BLOCKED
    assert result["live_execution_allowed"] is False
    assert result["secrets_included"] is False and result["mainnet_allowed"] is False
    checks = result["checks"]
    assert checks["testnet_configuration"]["status"] == READY
    assert checks["network_isolation"]["status"] == BLOCKED
    for name in (
        "backend_identity", "wallet_connectivity", "rpc_availability", "wallet_sync_state",
        "wallet_balance", "fee_estimation", "kms_availability", "policy_configuration",
        "approval_configuration", "trust_gate_status", "checkpoint_freshness",
        "audit_storage_integrity", "authentication_and_permissions",
    ):
        assert checks[name]["status"] in (NOT_CONFIGURED, BLOCKED, UNKNOWN), name
        assert checks[name]["status"] != READY, name
    assert result["blocking_checks"]
    assert any("live execution is blocked" in warning for warning in result["warnings"])
    # Explicit network not configured is UNKNOWN and remains blocked.
    unknown = EnvironmentPreflight(configured_network=None, clock=lambda: NOW).run(now=NOW)
    assert unknown["checks"]["testnet_configuration"]["status"] == UNKNOWN
    assert unknown["overall_status"] == BLOCKED and unknown["live_execution_allowed"] is False


@pytest.mark.parametrize(
    "configured,backend,wallet",
    [
        ("zcash-testnet", "zcash-testnet", "zcash-testnet"),
        ("zcash-mainnet", "zcash-testnet", "zcash-testnet"),
        ("zcash-testnet", "zcash-mainnet", "zcash-testnet"),
        ("zcash-testnet", "zcash-testnet", "zcash-mainnet"),
        ("mainnet", "zcash-testnet", "zcash-testnet"),
        ("zcash-testnet", "regtest", "zcash-testnet"),
        ("zcash-testnet", "zcash-testnet", "regtest"),
        ("zcash-testnet", "zcash-testnet", None),
        (None, "zcash-testnet", "zcash-testnet"),
        ("", "zcash-testnet", "zcash-testnet"),
    ],
)
def test_network_isolation_requires_positive_testnet_for_all_three_layers(configured, backend, wallet):
    result = verify_testnet_isolation(configured, backend, wallet)
    all_testnet = configured == backend == wallet == "zcash-testnet"
    assert result["allowed"] is all_testnet
    assert result["status"] == (READY if all_testnet else BLOCKED)
    assert result["mainnet_allowed"] is False and result["fallback_to_mainnet_allowed"] is False
    if any(isinstance(v, str) and "mainnet" in v.lower() for v in (configured, backend, wallet)):
        assert result["reason"] == "mainnet_forbidden"
    if all_testnet:
        assert require_testnet_isolation(configured, backend, wallet)["allowed"] is True
    else:
        with pytest.raises(NetworkIsolationError):
            require_testnet_isolation(configured, backend, wallet)


def test_preflight_simulated_stack_ready_and_fail_closed_on_role_fee_sync_balance_and_secrets(tmp_path):
    stack = build_integrated_stack(tmp_path / "stack", now=NOW)
    ready = preflight_for_stack(stack)
    assert ready["overall_status"] == READY and ready["live_execution_allowed"] is True
    assert all(item["status"] == READY for item in ready["checks"].values())
    assert ready["checks"]["network_isolation"]["details"]["allowed"] is True
    assert ready["checks"]["kms_availability"]["details"]["hardware_backed"] is False
    assert ready["checks"]["authentication_and_permissions"]["details"]["production_identity_provider_configured"] is False
    assert ready["checks"]["fee_estimation"]["details"]["mode"] == "configured_safe_fee_policy"

    common = dict(
        configured_network="zcash-testnet", wallet_backend=stack["backend"],
        wallet_sync_probe=lambda: {"scanning": False, "synced": True},
        fee_policy={"source": "m015_configured_safe_fee_policy", "max_fee_zats": 10_000},
        payment_store=stack["payment_store"], policy_store=stack["policy_store"],
        key_management=stack["key_service"], trust_gate=stack["gate"], security_runtime=stack["runtime"],
        clock=lambda: NOW,
    )
    # Unauthenticated / viewer operator cannot authorize live execution.
    no_operator = EnvironmentPreflight(**common).run(now=NOW)
    assert no_operator["overall_status"] == BLOCKED
    assert no_operator["checks"]["authentication_and_permissions"]["status"] == NOT_CONFIGURED
    viewer = EnvironmentPreflight(**{**common, "operator": {**OPERATOR_FIXTURE, "role": "viewer"}}).run(now=NOW)
    assert viewer["overall_status"] == BLOCKED
    assert viewer["checks"]["authentication_and_permissions"]["reason"] == "operator_role_not_authorized"
    unauthenticated = EnvironmentPreflight(**{**common, "operator": {**OPERATOR_FIXTURE, "authenticated": False}}).run(now=NOW)
    assert unauthenticated["checks"]["authentication_and_permissions"]["reason"] == "operator_not_authenticated"

    # Missing fee policy is not READY (fee_reporting=false on backend).
    no_fee = EnvironmentPreflight(**{**common, "operator": dict(OPERATOR_FIXTURE), "fee_policy": None}).run(now=NOW)
    assert no_fee["checks"]["fee_estimation"]["status"] == NOT_CONFIGURED
    assert no_fee["overall_status"] == BLOCKED and no_fee["live_execution_allowed"] is False

    # Wallet still scanning is DEGRADED and never READY/live-allowed.
    scanning = EnvironmentPreflight(**{**common, "operator": dict(OPERATOR_FIXTURE), "wallet_sync_probe": lambda: {"scanning": True, "synced": False}}).run(now=NOW)
    assert scanning["checks"]["wallet_sync_state"]["status"] == DEGRADED
    assert scanning["overall_status"] == DEGRADED and scanning["live_execution_allowed"] is False

    # Zero balance is BLOCKED.
    zero_backend = simulated_backend(balance_zats=0)
    zero = EnvironmentPreflight(**{**common, "operator": dict(OPERATOR_FIXTURE), "wallet_backend": zero_backend}).run(now=NOW)
    assert zero["checks"]["wallet_balance"]["status"] == BLOCKED
    assert zero["checks"]["wallet_balance"]["reason"] == "insufficient_spendable_balance"
    assert zero["overall_status"] == BLOCKED

    # Wrong network backend fails network isolation and is never READY.
    mainnet_caps = BackendCapabilities(
        api_version="cipherus-zcash-backend-v1", backend_id="m015-mainnet-test-double", provider_type="simulated_test_double",
        network="zcash-mainnet", supports_send=True, supports_shielded=True, supports_transparent=False,
        supports_orchard=True, supports_sapling=True, supports_ironwood=None, supports_memo=True,
        supports_history=True, supports_transaction_details=True, supports_address_validation=True,
        supports_balance=True, supports_network_info=True, fee_reporting=False, pool_selection_control=False,
    )
    mainnet_backend = simulated_backend(
        capability_override=mainnet_caps,
        network_info=NetworkInfo(
            network="zcash-mainnet", chain="main", block_height=1, backend_id="m015-mainnet-test-double",
            backend_version="test", protocol_version=170100, subversion="/fake/", connections=1,
        ),
    )
    mainnet = EnvironmentPreflight(**{**common, "operator": dict(OPERATOR_FIXTURE), "wallet_backend": mainnet_backend}).run(now=NOW)
    assert mainnet["overall_status"] == BLOCKED and mainnet["live_execution_allowed"] is False
    assert mainnet["checks"]["network_isolation"]["status"] == BLOCKED
    assert mainnet["network_isolation"]["reason"] == "mainnet_forbidden"
    assert "zcash-mainnet" in json.dumps(mainnet["checks"]["network_isolation"])

    # Exception text from backend must not leak secrets in preflight output.
    failing = simulated_backend(network_error=RuntimeError("rpc_password=canary-secret-value url=http://127.0.0.1:18232"))
    failed = EnvironmentPreflight(**{**common, "operator": dict(OPERATOR_FIXTURE), "wallet_backend": failing}).run(now=NOW)
    assert failed["overall_status"] == BLOCKED
    assert failed["checks"]["wallet_connectivity"]["reason"] == "wallet_backend_unavailable"
    serialized = json.dumps(failed).lower()
    assert "canary-secret-value" not in serialized and "18232" not in serialized and "rpc_password" not in serialized


def test_preflight_invalid_audit_stale_checkpoint_and_denied_trust_gate_fail_closed(tmp_path):
    stack = build_integrated_stack(tmp_path / "stack", now=NOW)

    class BrokenAudit:
        def verify_integrity(self):
            return {"valid": False}

    base = dict(
        configured_network="zcash-testnet", wallet_backend=stack["backend"],
        wallet_sync_probe=lambda: {"scanning": False, "synced": True},
        fee_policy={"source": "m015_configured_safe_fee_policy", "max_fee_zats": 10_000},
        payment_store=stack["payment_store"], policy_store=stack["policy_store"],
        key_management=stack["key_service"], trust_gate=stack["gate"], security_runtime=stack["runtime"],
        operator=dict(OPERATOR_FIXTURE), clock=lambda: NOW,
    )
    # Invalid audit store status blocks preflight.
    audit_failed = EnvironmentPreflight(**base, extra_audit_stores={"broken": BrokenAudit()}).run(now=NOW)
    assert audit_failed["overall_status"] == BLOCKED
    assert audit_failed["checks"]["audit_storage_integrity"]["status"] == BLOCKED
    assert audit_failed["checks"]["audit_storage_integrity"]["reason"] == "audit_or_store_integrity_failed"

    # Checkpoint older than max age (7200s > 3600s) is BLOCKED.
    stale = preflight_for_stack(stack, now=NOW + 7200)
    assert stale["checks"]["checkpoint_freshness"]["status"] == BLOCKED
    assert stale["checks"]["checkpoint_freshness"]["reason"] == "checkpoint_not_fresh"
    assert stale["overall_status"] == BLOCKED and stale["live_execution_allowed"] is False

    # Quarantined trust state denies TrustGate and preflight blocks.
    stack["manager"].record_trust_failure("ROLLBACK_DETECTED", "simulated rollback detection", now=NOW + 1)
    denied = preflight_for_stack(stack, now=NOW + 2)
    assert stack["gate"].is_allowed("payment.execute") is False
    assert denied["checks"]["trust_gate_status"]["status"] == BLOCKED
    assert denied["checks"]["trust_gate_status"]["reason"] == "trust_gate_denied"
    assert denied["checks"]["checkpoint_freshness"]["status"] == BLOCKED
    assert denied["overall_status"] == BLOCKED
