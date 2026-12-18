"""M015 approval failure-path validation: policy binding, signatures, roles, expiry (SIMULATION)."""
from __future__ import annotations

import copy

import pytest

from cipherus.managed_approvals import create_managed_approval, evaluate_managed_approvals
from cipherus.payments import PaymentError
from cipherus.policies import TreasuryPolicy

from security.fault_injection import make_intent

from .helpers import NOW, build_integrated_stack

pytestmark = [pytest.mark.m015, pytest.mark.m015_simulation]
EXECUTION_TYPE = "SIMULATION"
ENVIRONMENT = "real local SQLite PolicyStore/PolicyEngine/PaymentStore/PaymentOrchestrator + real local software KMS/approval verification + simulated ZcashBackend test double"
LIMITATIONS = "Approval failures are exercised deterministically in-process with a simulated backend; no live broadcast."


def _valid_approvals(stack, intent, decision, *, now=NOW + 1, ttl_seconds=600):
    return [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=now, ttl_seconds=ttl_seconds, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=now, ttl_seconds=ttl_seconds, decision=decision),
    ]


def test_approval_failure_matrix_blocks_missing_wrong_role_expired_and_tampered(tmp_path):
    stack = build_integrated_stack(tmp_path / "approvals", now=NOW)
    intent = make_intent(invoice_id="INV-M015-APPROVALS", now=NOW)
    decision = stack["orchestrator"].evaluate_policy(intent, now=NOW)
    policy = stack["engine"].approval_policy_for(decision)
    treasury = create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=NOW + 1, decision=decision)
    compliance = create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=NOW + 1, decision=decision)

    # Missing / insufficient approval count.
    result = evaluate_managed_approvals(stack["key_service"], intent, [treasury], policy, now=NOW + 2, decision=decision)
    assert result.valid is False and result.code == "insufficient_approvals"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent, [treasury], decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "insufficient_approvals"
    assert stack["payment_store"].get(intent["intent_id"]) is None

    # Wrong role (risk instead of required compliance).
    risk = create_managed_approval(stack["key_service"], intent, "risk-1", "risk", now=NOW + 1, decision=decision)
    result = evaluate_managed_approvals(stack["key_service"], intent, [treasury, risk], policy, now=NOW + 2, decision=decision)
    assert result.valid is False and result.code == "missing_required_role"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent, [treasury, risk], decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "missing_required_role"

    # Expired approval (intent still valid; approval TTL elapsed).
    expired_approvals = _valid_approvals(stack, intent, decision, now=NOW + 1, ttl_seconds=10)
    result = evaluate_managed_approvals(stack["key_service"], intent, expired_approvals, policy, now=NOW + 200, decision=decision)
    assert result.valid is False and result.code == "approval_expired"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent, expired_approvals, decision_id=decision.decision_id, now=NOW + 200)
    assert exc.value.code == "approval_expired"

    # Invalid signature / tampering after signing.
    tampered_sig = copy.deepcopy([treasury, compliance])
    tampered_sig[0]["signature"] = "A" * 86
    result = evaluate_managed_approvals(stack["key_service"], intent, tampered_sig, policy, now=NOW + 2, decision=decision)
    assert result.valid is False and result.code == "invalid_signature"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent, tampered_sig, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "invalid_signature"

    # Approval bound to another policy hash/version is rejected by policy binding verification.
    wrong_policy = copy.deepcopy([treasury, compliance])
    wrong_policy[1]["policy_hash"] = "11" * 32
    result = evaluate_managed_approvals(stack["key_service"], intent, wrong_policy, policy, now=NOW + 2, decision=decision)
    assert result.valid is False and result.code in ("policy_hash_mismatch", "invalid_signature")
    assert stack["payment_store"].get(intent["intent_id"]) is None
    assert stack["backend"].send_calls == []


def test_approval_bound_to_another_intent_or_old_policy_version_is_rejected(tmp_path):
    stack = build_integrated_stack(tmp_path / "approval-binding", now=NOW)
    intent_a = make_intent(invoice_id="INV-M015-BIND-A", now=NOW)
    intent_b = make_intent(invoice_id="INV-M015-BIND-B", now=NOW)
    decision_a = stack["orchestrator"].evaluate_policy(intent_a, now=NOW)
    decision_b = stack["orchestrator"].evaluate_policy(intent_b, now=NOW)
    approvals_a = _valid_approvals(stack, intent_a, decision_a)
    policy_b = stack["engine"].approval_policy_for(decision_b)

    # Valid approvals for A presented with B/decision B.
    cross = evaluate_managed_approvals(stack["key_service"], intent_b, approvals_a, policy_b, now=NOW + 2, decision=decision_b)
    assert cross.valid is False and cross.code in ("intent_mismatch", "invalid_signature", "policy_decision_required")
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent_b, approvals_a, decision_id=decision_b.decision_id, now=NOW + 2)
    assert exc.value.code in ("intent_mismatch", "decision_intent_mismatch", "invalid_signature", "approval_not_bound_to_policy")
    assert stack["payment_store"].get(intent_b["intent_id"]) is None

    # Approvals bound to a decision from an old policy version are rejected after policy update.
    stack["policy_store"].add_policy(stack["policy"].next_version(max_amount_zatoshis=5 * 100_000_000), now=NOW + 3)
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent_a, approvals_a, decision_id=decision_a.decision_id, now=NOW + 4)
    assert exc.value.code == "policy_superseded"
    assert stack["payment_store"].get(intent_a["intent_id"]) is None
    assert stack["backend"].send_calls == []
