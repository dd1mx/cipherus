"""M015 integrated payment lifecycle validation through existing local services (SIMULATION)."""
from __future__ import annotations

import json

import pytest

from cipherus.managed_approvals import create_managed_approval
from cipherus.payments import PaymentError
from cipherus.zcash_backend import BackendCapabilities, NetworkInfo

from security.fault_injection import make_intent

from .helpers import (
    NOW, TXID, build_integrated_stack, preflight_for_stack, run_simulated_lifecycle,
    simulated_backend,
)

pytestmark = [pytest.mark.m015, pytest.mark.m015_simulation]
EXECUTION_TYPE = "SIMULATION"
ENVIRONMENT = "real local SQLite/KMS/Policy/Approval/TrustGate/PaymentOrchestrator services + injected simulated ZcashBackend test double + deterministic fake local anchor (development profile)"
LIMITATIONS = "No live Zcash wallet/RPC, no real testnet broadcast/fee/confirmation, no independent recipient wallet, no external anchor; data is temporary synthetic simulation."


def test_complete_policy_controlled_lifecycle_with_kms_trustgate_and_simulated_backend(tmp_path):
    result = run_simulated_lifecycle(tmp_path / "lifecycle", now=NOW)
    ev = result["evidence"]
    assert ev["schema"] == "cipherus-m015-lifecycle-evidence-v1"
    assert ev["execution_type"] == "SIMULATION"
    assert ev["live_testnet"] is False and ev["real_zcash_transaction"] is False and ev["mainnet_used"] is False
    assert ev["network"] == "zcash-testnet" and ev["secrets_included"] is False
    # 1-6. Intent, recipient, amount/asset, invoice metadata, policy decision and policy binding.
    assert ev["intent"]["verification"] == {"valid": True, "code": "ok"}
    assert ev["intent"]["network"] == "zcash-testnet" and ev["intent"]["asset"] == "ZEC"
    assert ev["intent"]["amount_zatoshis"] == 20_000
    assert ev["intent"]["recipient_validation"]["valid"] is True
    assert ev["invoice_context"]["verification_passed"] is True and ev["invoice_context"]["risk_level"] == "LOW"
    assert ev["policy"]["decision"] == "REQUIRE_APPROVAL"
    assert ev["policy"]["policy_hash"] == result["stack"]["policy"].policy_hash
    assert len(ev["policy"]["policy_hash"]) == 64
    assert ev["policy"]["active_policy_matches_decision"] is True
    assert ev["policy"]["required_approvals"] == 2
    assert set(ev["policy"]["required_roles"]) == {"treasury", "compliance"}
    assert ev["policy"]["reservation_final_status"] == "committed"
    # 7-10. Approvals via real local KMS keys, cryptographically and policy-bound verified.
    assert ev["approvals"]["statements_count"] == 2
    assert set(ev["approvals"]["roles"]) == {"treasury", "compliance"}
    assert ev["approvals"]["cryptographic_verification"]["valid"] is True
    assert ev["approvals"]["managed_kms_verification"]["valid"] is True
    assert ev["approvals"]["policy_binding_verified"] is True
    for statement in ev["approvals"]["statements"]:
        assert statement["intent_id"] == ev["intent"]["intent_id"]
        assert statement["intent_hash"] == ev["intent"]["intent_hash"]
        assert statement["policy_decision_id"] == ev["policy"]["decision_id"]
        assert statement["policy_hash"] == ev["policy"]["policy_hash"]
        assert statement["policy_version"] == ev["policy"]["policy_version"]
        assert statement["required_approvals"] == 2
        assert statement["signature_present"] is True
        assert len(statement["approver_public_key"]) > 20
    # 11-13. TrustGate authorization, local KMS boundary and idempotent approval/execution.
    assert ev["trust_gate"]["payment_execute_allowed_before"] is True
    assert ev["trust_gate"]["payment_execute_allowed_after"] is True
    assert ev["trust_gate"]["trust_state"] == "NORMAL"
    assert ev["trust_gate"]["profile"] == "development" and ev["trust_gate"]["hardened_mode_active"] is False
    assert ev["trust_gate"]["local_trust_evaluation_after"] == "TRUSTED"
    assert ev["trust_gate"]["external_anchor_deployed"] is False
    assert ev["kms"]["security_level"] == "software_encrypted_local" and ev["kms"]["hardware_backed"] is False
    assert ev["kms"]["audit_chain"]["valid"] is True
    assert len(ev["kms"]["sign_succeeded_events"]) == 2
    assert {event["identity_id"] for event in ev["kms"]["sign_succeeded_events"]} == {"treasury-1", "compliance-1"}
    assert all(event["statement_sha256"] for event in ev["kms"]["sign_succeeded_events"])
    # 14-19. One simulated broadcast, second execute never resends, reconciliation/confirmations captured.
    assert ev["backend"]["send_call_count"] == 1
    assert ev["execution"]["approved_record"]["status"] == "approved"
    assert ev["execution"]["broadcast_record"]["status"] == "broadcast"
    assert ev["execution"]["second_execute_idempotent"]["status"] in ("broadcast", "confirmed")
    assert ev["execution"]["second_execute_idempotent"]["send_calls_after"] == 1
    final = ev["execution"]["final_confirmed_record"]
    assert final["status"] == "confirmed" and final["txid"] == TXID
    assert final["confirmations"] == 2 and final["block_height"] == 4_746_000
    assert final["block_hash"] == "00" * 32 and final["send_call_count"] == 1
    assert ev["execution"]["backend_transaction_details"]["txid_matches"] is True
    assert ev["execution"]["recipient_side_verification"]["status"] == "NOT_SUPPORTED_IN_SINGLE_BACKEND_SIMULATION"
    assert ev["execution"]["fee"]["fee_zats"] is None and ev["execution"]["fee"]["fee_estimation_available"] is False
    # 20. Audit and local checkpoint/lifecycle evidence; local integrity is not external trust.
    assert ev["audit_integrity"]["payment_store"]["valid"] is True
    assert ev["audit_integrity"]["policy_store"]["valid"] is True
    assert ev["audit_integrity"]["kms_audit"]["valid"] is True
    assert ev["audit_integrity"]["trust_state_events"]["valid"] is True
    assert ev["checkpoints"]["initial"]["sequence"] == 1
    assert ev["checkpoints"]["post_lifecycle"]["sequence"] == 2
    assert ev["checkpoints"]["independent_external_trust"] is False
    assert ev["checkpoints"]["external_anchor_deployed"] is False
    assert ev["checkpoints"]["local_trust_evaluation_after"] == "TRUSTED"
    # Preflight READY applies only to the simulated stack; explicit note/labels are present.
    assert ev["preflight"]["overall_status"] == "READY"
    assert "simulated" in ev["preflight"]["note"].lower()
    # No secret material or private key fields in lifecycle evidence.
    serialized = json.dumps(ev)
    assert "correct-horse-battery-staple-test-only" not in serialized
    assert "private_key" not in serialized.lower() and '"seed"' not in serialized.lower()
    assert "rpc_password" not in serialized.lower() and "passphrase" not in serialized.lower()


def test_lifecycle_fails_closed_on_wrong_network_before_broadcast(tmp_path):
    wrong_caps = BackendCapabilities(
        api_version="cipherus-zcash-backend-v1", backend_id="m015-wrong-network-double", provider_type="simulated_test_double",
        network="zcash-mainnet", supports_send=True, supports_shielded=True, supports_transparent=False,
        supports_orchard=True, supports_sapling=True, supports_ironwood=None, supports_memo=True,
        supports_history=True, supports_transaction_details=True, supports_address_validation=True,
        supports_balance=True, supports_network_info=True, fee_reporting=False, pool_selection_control=False,
    )
    wrong_backend = simulated_backend(
        capability_override=wrong_caps,
        network_info=NetworkInfo(
            network="zcash-mainnet", chain="main", block_height=1, backend_id="m015-wrong-network-double",
            backend_version="test", protocol_version=170100, subversion="/fake/", connections=1,
        ),
    )
    stack = build_integrated_stack(tmp_path / "wrongnet", now=NOW, backend=wrong_backend)
    preflight = preflight_for_stack(stack)
    assert preflight["overall_status"] == "BLOCKED" and preflight["live_execution_allowed"] is False
    assert preflight["network_isolation"]["allowed"] is False
    assert preflight["checks"]["network_isolation"]["status"] == "BLOCKED"
    # Even a direct service call (bypassing preflight) must fail closed before any send.
    intent = make_intent(invoice_id="INV-M015-WRONG-NET", now=NOW)
    decision = stack["engine"].evaluate(intent, now=NOW)
    approvals = [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 3)
    assert exc.value.code == "broadcast_rejected"
    assert wrong_backend.send_calls == []
    record = stack["payment_store"].get(intent["intent_id"])
    assert record is not None and record.status == "failed" and record.txid is None
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "released"
