"""M015 TrustGate, checkpoint, KMS and local audit/integrity failure-path validation (SIMULATION)."""
from __future__ import annotations

import sqlite3

import pytest

from cipherus.key_management import KeyManagementError
from cipherus.key_revocation import revoke_key
from cipherus.managed_approvals import create_managed_approval, evaluate_managed_approvals
from cipherus.payments import PaymentError
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state, evaluate_trust
from cipherus.trust_recovery import TrustError

from security.fault_injection import make_intent

from .helpers import APP_ID, NETWORK, NOW, build_integrated_stack, preflight_for_stack

pytestmark = [pytest.mark.m015, pytest.mark.m015_simulation]
EXECUTION_TYPE = "SIMULATION"
ENVIRONMENT = "real local SQLite/KMS/Policy/Payment/TrustState/TrustGate/SecurityRuntime services + deterministic fake local anchor provider + simulated ZcashBackend test double"
LIMITATIONS = "Trust/KMS/audit failure injection is deterministic in-process; fake/local checkpoints are local-only and never independent external trust; no live wallet/RPC."


def _approve_intent(stack, invoice_id: str, *, now=NOW):
    intent = make_intent(invoice_id=invoice_id, now=now)
    decision = stack["orchestrator"].evaluate_policy(intent, now=now)
    approvals = [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=now + 1, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=now + 1, decision=decision),
    ]
    record = stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=now + 2)
    return intent, decision, approvals, record


def test_trust_gate_stale_freshness_and_checkpoint_rollback_block_execution(tmp_path):
    stack = build_integrated_stack(tmp_path / "trust", now=NOW)
    intent, decision, approvals, record = _approve_intent(stack, "INV-M015-TRUST")
    assert record.status == "approved"

    # Stale checkpoint freshness through the TrustGate blocks without changing payment state.
    original_freshness = stack["gate"]._freshness_check
    stack["gate"].set_freshness_check(lambda: {"fresh": False, "degraded": True, "reasons": ["checkpoint stale"]})
    with pytest.raises(TrustError) as gate_exc:
        stack["gate"].require("payment.execute")
    assert gate_exc.value.code == "trust_checkpoint_stale"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 3)
    assert exc.value.code == "trust_checkpoint_stale"
    assert stack["backend"].send_calls == []
    assert stack["payment_store"].get(intent["intent_id"]).status == "approved"
    stack["gate"].set_freshness_check(original_freshness)

    # Real local rollback/stale-state detection against a newer checkpoint (local/fake provider, not external trust).
    old_snapshot = collect_local_state(policy_db=stack["policy_db"], key_db=stack["key_db"], store_paths=stack["state_paths"])
    second_intent = make_intent(invoice_id="INV-M015-TRUST-NEWER", now=NOW + 2)
    stack["engine"].evaluate(second_intent, now=NOW + 2)
    newer_snapshot = collect_local_state(policy_db=stack["policy_db"], key_db=stack["key_db"], store_paths=stack["state_paths"])
    cp2 = create_checkpoint_from_local_state(
        stack["provider"], newer_snapshot, created_at=NOW + 2, application_id=APP_ID, network=NETWORK,
    )
    assert cp2["sequence"] == 2
    evaluation = evaluate_trust(
        old_snapshot, stack["provider"], expected_application_id=APP_ID, expected_network=NETWORK,
    )
    assert evaluation.outcome in ("ROLLBACK_DETECTED", "STALE_LOCAL_STATE")
    stack["manager"].record_trust_failure(evaluation.outcome, evaluation.message, now=NOW + 3)
    assert stack["manager"].state() == "QUARANTINED"
    assert stack["gate"].is_allowed("payment.execute") is False
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 4)
    assert exc.value.code == "operation_blocked_by_trust_state"
    assert stack["backend"].send_calls == []
    assert stack["payment_store"].get(intent["intent_id"]).status == "approved"
    assert stack["manager"].verify_events()["valid"] is True
    preflight = preflight_for_stack(stack, now=NOW + 5)
    assert preflight["overall_status"] == "BLOCKED"
    assert preflight["checks"]["trust_gate_status"]["status"] == "BLOCKED"
    assert preflight["checks"]["trust_gate_status"]["reason"] == "trust_gate_denied"
    assert preflight["checks"]["checkpoint_freshness"]["status"] == "BLOCKED"
    # No external trust is claimed for the local/fake anchor.
    assert stack["checkpoint"]["sequence"] == 1
    assert evaluation.outcome != "TRUSTED"


def test_kms_revoked_key_and_provider_unavailable_block_approval(tmp_path):
    stack = build_integrated_stack(tmp_path / "kms-revoked", now=NOW)
    intent = make_intent(invoice_id="INV-M015-KMS-REVOKED", now=NOW)
    decision = stack["orchestrator"].evaluate_policy(intent, now=NOW)
    approvals = [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    compliance_key = stack["team"]["compliance"]["key"]["key_id"]
    revoke_key(stack["key_service"], "admin-primary", compliance_key, reason="compromise test", now=NOW + 2)
    result = evaluate_managed_approvals(
        stack["key_service"], intent, approvals, stack["engine"].approval_policy_for(decision),
        now=NOW + 3, decision=decision,
    )
    assert result.valid is False and result.code == "key_revoked"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 3)
    assert exc.value.code == "key_revoked"
    assert stack["payment_store"].get(intent["intent_id"]) is None
    assert stack["backend"].send_calls == []
    assert stack["key_service"].verify_audit().valid is True

    # KMS provider unavailable/locked during signing fails closed with safe code and no approval/payment.
    stack2 = build_integrated_stack(tmp_path / "kms-unavailable", now=NOW)
    intent2 = make_intent(invoice_id="INV-M015-KMS-UNAVAILABLE", now=NOW)
    decision2 = stack2["orchestrator"].evaluate_policy(intent2, now=NOW)
    stack2["key_service"].provider.close()
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(stack2["key_service"], intent2, "treasury-1", "treasury", now=NOW + 1, decision=decision2)
    assert exc.value.code == "provider_locked"
    assert stack2["payment_store"].get(intent2["intent_id"]) is None
    assert stack2["backend"].send_calls == []
    assert stack2["key_service"].verify_audit().valid is True


def test_local_integrity_tampering_and_checkpoint_mismatch_quarantine_blocks_broadcast(tmp_path):
    stack = build_integrated_stack(tmp_path / "integrity", now=NOW)
    intent, decision, approvals, record = _approve_intent(stack, "INV-M015-INTEGRITY")
    assert record.status == "approved"
    # Tamper a live payment row while keeping the application running.
    conn = sqlite3.connect(str(stack["payments_db"]), isolation_level=None)
    try:
        conn.execute("UPDATE payments SET amount_zatoshis = 1 WHERE intent_id = ?", (intent["intent_id"],))
    finally:
        conn.close()
    payment_integrity = stack["payment_store"].verify_integrity()
    assert payment_integrity.valid is False
    # Runtime local verification detects mismatch against the trusted local checkpoint and quarantines TrustGate.
    verification = stack["runtime"].verify_now(now=NOW + 10)
    assert verification.outcome in ("CHECKPOINT_MISMATCH", "VERIFICATION_FAILED")
    assert stack["manager"].state() == "QUARANTINED"
    assert stack["gate"].is_allowed("payment.execute") is False
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 11)
    assert exc.value.code == "operation_blocked_by_trust_state"
    assert stack["backend"].send_calls == []
    # Read-only preflight exposes both integrity and trust-gate failures; no fabricated READY.
    preflight = preflight_for_stack(stack, now=NOW + 12)
    assert preflight["overall_status"] == "BLOCKED" and preflight["live_execution_allowed"] is False
    assert preflight["checks"]["audit_storage_integrity"]["status"] == "BLOCKED"
    assert preflight["checks"]["trust_gate_status"]["status"] == "BLOCKED"
    assert preflight["checks"]["checkpoint_freshness"]["status"] == "BLOCKED"
    assert stack["manager"].verify_events()["valid"] is True
    assert decision.decision_id and len(approvals) == 2
