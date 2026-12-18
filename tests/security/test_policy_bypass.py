"""Milestone 007: Treasury Policy Engine and approval bypass attempts."""

from __future__ import annotations

import copy
import json
import sqlite3

import pytest

from cipherus.approvals import ApprovalError, create_approval, evaluate_approvals
from key_fixtures import setup_team
from cipherus.key_revocation import revoke_key
from cipherus.managed_approvals import create_managed_approval
from cipherus.payment_intent import IssuerKeyPair
from cipherus.payments import (
    PaymentError,
    PaymentOrchestrator,
    PaymentStore,
    STATUS_APPROVED,
    STATUS_BROADCAST,
    STATUS_FAILED as PAYMENT_FAILED,
)
from cipherus.policies import (
    AMOUNT_ABOVE_MAXIMUM,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    PolicyError,
    TreasuryPolicy,
)
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from security.fault_injection import (
    COMPLIANCE,
    NOW,
    RECIPIENT,
    RISK,
    TAZ,
    TREASURY,
    FaultyWallet,
    PolicyStack,
    approval_set,
    make_intent,
)


def test_direct_orchestrator_calls_cannot_bypass_approval_or_policy(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-BYPASS-1")
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 5)
    assert exc.value.code == "not_approved"
    assert stack.wallet.send_calls == []
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, approval_set(intent), now=NOW + 5)
    assert exc.value.code == "policy_decision_required"
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, approval_set(intent), decision_id="pd_does_not_exist", now=NOW + 5)
    assert exc.value.code == "decision_not_found"
    assert stack.payment_store.get(intent["intent_id"]) is None
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 5)
    assert stack.wallet.send_calls == []


def test_block_decision_cannot_be_approved_or_executed(tmp_path):
    policy = TreasuryPolicy(max_amount_zatoshis=10_000)
    stack = PolicyStack(tmp_path, policy=policy)
    intent = make_intent(amount=20_000, invoice_id="INV-BLOCK")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    assert decision.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in decision.reason_codes
    # The approval builder itself refuses to create statements for a BLOCK decision.
    with pytest.raises(ApprovalError) as build_exc:
        approval_set(intent, decision, roles=("treasury", "compliance"))
    assert build_exc.value.code == "policy_blocked"
    # Even with an empty/arbitrary approval list the orchestrator refuses the BLOCK decision.
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "policy_blocked"
    assert stack.payment_store.get(intent["intent_id"]) is None
    assert stack.policy_store.get_reservation(decision.decision_id) is None
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 3)
    assert stack.wallet.send_calls == []


def test_missing_or_modified_policy_records_fail_closed(tmp_path):
    stack = PolicyStack(tmp_path)
    db = tmp_path / "state.sqlite3"
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER treasury_policies_no_update")
        row = conn.execute("SELECT policy_json FROM treasury_policies WHERE version = 1").fetchone()
        data = json.loads(row[0])
        data["max_amount_zatoshis"] = 21_000_000 * TAZ  # loosen the limit
        conn.execute("UPDATE treasury_policies SET policy_json = ? WHERE version = 1", (json.dumps(data),))
    finally:
        conn.close()
    with pytest.raises(PolicyError) as exc:
        stack.engine.evaluate(make_intent(invoice_id="INV-TAMPER-POLICY"), now=NOW + 1)
    assert exc.value.code == "policy_integrity_error"
    # Restarting the engine does not silently repair the tampered row.
    with pytest.raises(PolicyError):
        PolicyEngine(PolicyStore(db)).evaluate(make_intent(invoice_id="INV-TAMPER-POLICY-2"), now=NOW + 1)


def test_modified_policy_decision_row_is_detected_before_use(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-DECISION-TAMPER")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    approvals = approval_set(intent, decision, now=NOW + 1)
    db = tmp_path / "state.sqlite3"
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        conn.execute("UPDATE policy_decisions SET decision = 'ALLOW' WHERE decision_id = ?", (decision.decision_id,))
    finally:
        conn.close()
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "decision_integrity_error"
    assert stack.payment_store.get(intent["intent_id"]) is None


def test_superseded_policy_invalidates_pending_authorization_and_releases_budget(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-SUPERSEDE")
    decision, record = stack.approve_default(intent, now=NOW + 1)
    assert record.status == STATUS_APPROVED
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "reserved"
    new_policy = TreasuryPolicy(version=2, previous_hash=stack.policy.policy_hash, max_amount_zatoshis=5 * TAZ)
    stack.policy_store.add_policy(new_policy, now=NOW + 2)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 3)
    assert exc.value.code == "policy_superseded"
    failed = stack.payment_store.get(intent["intent_id"])
    assert failed.status == PAYMENT_FAILED and failed.txid is None
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "released"
    assert stack.wallet.send_calls == []
    with pytest.raises(PaymentError):
        stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 1), decision_id=decision.decision_id, now=NOW + 4)


def test_expired_policy_decision_and_intent_cannot_authorize_or_execute(tmp_path):
    policy = TreasuryPolicy(expires_at=NOW + 100)
    stack = PolicyStack(tmp_path, policy=policy)
    intent = make_intent(invoice_id="INV-POL-EXP", ttl=3_600)
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 150)
    assert exc.value.code == "policy_expired"
    assert stack.payment_store.get(intent["intent_id"]).status == PAYMENT_FAILED
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "released"
    assert stack.wallet.send_calls == []

    stack2 = PolicyStack(tmp_path, name="state2")
    short_intent = make_intent(invoice_id="INV-INT-EXP", ttl=100)
    decision2 = stack2.engine.evaluate(short_intent, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack2.orchestrator.approve(
            short_intent, approval_set(short_intent, decision2, now=NOW + 1), decision_id=decision2.decision_id, now=NOW + 150
        )
    assert exc.value.code == "invalid_intent"
    assert stack2.wallet.send_calls == []


def test_approvals_cannot_be_replayed_across_intents_invoices_or_decisions(tmp_path):
    stack = PolicyStack(tmp_path)
    intent_a = make_intent(invoice_id="INV-A")
    intent_b = make_intent(invoice_id="INV-B")
    decision_a = stack.engine.evaluate(intent_a, now=NOW + 1)
    decision_b = stack.engine.evaluate(intent_b, now=NOW + 1)
    approvals_a = approval_set(intent_a, decision_a, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent_b, approvals_a, decision_id=decision_b.decision_id, now=NOW + 2)
    assert exc.value.code == "intent_mismatch"
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent_a, approvals_a, decision_id=decision_b.decision_id, now=NOW + 2)
    assert exc.value.code == "decision_intent_mismatch"
    swapped = copy.deepcopy(approvals_a)
    swapped[0]["role"] = "risk" if swapped[0]["role"] != "risk" else "treasury"
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent_a, swapped, decision_id=decision_a.decision_id, now=NOW + 2)
    assert exc.value.code in ("invalid_signature", "role_not_allowed", "missing_required_role")
    assert stack.payment_store.get(intent_a["intent_id"]) is None
    assert stack.wallet.send_calls == []


def test_threshold_manipulation_and_role_substitution_are_rejected(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-THRESHOLD")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    assert decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 2
    approvals = approval_set(intent, decision, now=NOW + 1)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, approvals[:1], decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "insufficient_approvals"
    duplicate = [approvals[0], create_approval(intent, TREASURY, "compliance", now=NOW + 1, decision=decision)]
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, duplicate, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "duplicate_approver"
    downgraded = copy.deepcopy(approvals)
    downgraded[0]["required_approvals"] = 1
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, downgraded, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "approval_config_mismatch"
    # Disallowed role is refused even before signing.
    with pytest.raises(Exception) as exc:
        create_approval(intent, RISK, "issuer", now=NOW + 1, decision=decision)
    assert getattr(exc.value, "code", None) == "role_not_allowed"
    assert stack.payment_store.get(intent["intent_id"]) is None


def test_required_roles_v1_approvals_and_duplicate_approver_rejected(tmp_path):
    policy = TreasuryPolicy(required_approval_roles=("treasury", "compliance"))
    stack = PolicyStack(tmp_path, policy=policy)
    intent = make_intent(invoice_id="INV-ROLES")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    assert decision.required_approvals == 2 and tuple(sorted(decision.required_roles)) == ("compliance", "treasury")
    wrong = [
        create_approval(intent, TREASURY, "treasury", now=NOW + 1, decision=decision),
        create_approval(intent, RISK, "risk", now=NOW + 1, decision=decision),
    ]
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, wrong, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "missing_required_role"
    v1 = [
        create_approval(intent, TREASURY, "treasury", now=NOW + 1),
        create_approval(intent, COMPLIANCE, "compliance", now=NOW + 1),
    ]
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, v1, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "approval_not_bound_to_policy"
    ephemeral = IssuerKeyPair.from_private_bytes(bytes([44]) * 32)
    duplicated = [
        create_approval(intent, ephemeral, "treasury", now=NOW + 1, decision=decision),
        create_approval(intent, ephemeral, "compliance", now=NOW + 1, decision=decision),
    ]
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, duplicated, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "duplicate_approver"


def test_managed_enforcement_rejects_unauthorized_role_and_unregistered_approvals(tmp_path):
    env = setup_team(tmp_path / "kms")
    service = env["service"]
    stack = PolicyStack(tmp_path, key_management=service, name="managed")
    intent = make_intent(invoice_id="INV-MANAGED-ROLE")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    # treasury identity cannot sign a compliance approval.
    with pytest.raises(Exception) as exc:
        create_managed_approval(service, intent, "treasury-1", "compliance", now=NOW + 1, decision=decision)
    assert getattr(exc.value, "code", None) == "role_not_authorized"
    # Legacy/unregistered approval keys rejected when KMS enforcement enabled.
    legacy = [
        create_approval(intent, TREASURY, "treasury", now=NOW + 1, decision=decision),
        create_approval(intent, COMPLIANCE, "compliance", now=NOW + 1, decision=decision),
    ]
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, legacy, decision_id=decision.decision_id, now=NOW + 2)
    assert exc.value.code == "unknown_approver_key"
    assert stack.payment_store.get(intent["intent_id"]) is None


def test_managed_revoked_key_approvals_cannot_authorize_new_payment(tmp_path):
    env = setup_team(tmp_path / "kms2")
    service = env["service"]
    stack = PolicyStack(tmp_path, key_management=service, name="managed2")
    intent = make_intent(invoice_id="INV-MANAGED-REV")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    approvals = [
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    revoke_key(service, "admin-primary", env["treasury"]["key"]["key_id"], reason="compromise", now=NOW + 2)
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 3)
    assert exc.value.code == "key_revoked"
    assert stack.payment_store.get(intent["intent_id"]) is None
    assert stack.wallet.send_calls == []


def test_changed_amount_recipient_or_invoice_after_approval_is_rejected_before_broadcast(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-CHANGED")
    stack.approve_default(intent, now=NOW + 1)
    variants = []
    for field, value in (
        ("amount", 20_001), ("recipient_address", "utest1different"), ("invoice_id", "INV-OTHER"),
        ("purpose", "Changed purpose"), ("expires_at", intent["expires_at"] + 1),
    ):
        changed = copy.deepcopy(intent)
        changed[field] = value
        variants.append(changed)
    for changed in variants:
        with pytest.raises(PaymentError) as exc:
            stack.orchestrator.execute(changed, now=NOW + 5)
        assert exc.value.code in ("intent_conflict", "invalid_intent")
    assert stack.wallet.send_calls == []
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_APPROVED


def test_changed_memo_at_execution_is_impossible_and_stored_memo_is_used(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-MEMO")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    approvals = approval_set(intent, decision, now=NOW + 1)
    record = stack.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, memo="approved memo", now=NOW + 2)
    assert "approved memo" in record.memo
    # execute has no memo parameter; a caller cannot alter the stored memo at broadcast time.
    with pytest.raises(TypeError):
        stack.orchestrator.execute(intent, memo="attacker memo", now=NOW + 3)  # type: ignore[call-arg]
    executed = stack.orchestrator.execute(intent, now=NOW + 3)
    assert executed.status == STATUS_BROADCAST
    assert stack.wallet.send_calls == [(RECIPIENT, 20_000, executed.memo)]
    assert "approved memo" in stack.wallet.send_calls[0][2]


def test_legacy_mode_requires_explicit_configuration_and_managed_mode_has_no_silent_fallback(tmp_path):
    wallet = FaultyWallet()
    store = PolicyStore(tmp_path / "legacy.sqlite3")
    store.add_policy(TreasuryPolicy(), now=NOW)
    legacy = PaymentOrchestrator(wallet, PaymentStore(tmp_path / "legacy-pay.sqlite3"), clock=lambda: NOW, sleep=lambda _s: None)
    intent = make_intent(invoice_id="INV-LEGACY-ONLY")
    approvals = approval_set(intent, now=NOW + 1)
    record = legacy.approve(intent, approvals, now=NOW + 2)
    assert record.status == STATUS_APPROVED and record.policy_decision_id is None
    # Policy-mode orchestrator never silently accepts a decision-less approval.
    stack = PolicyStack(tmp_path, name="policy-mode")
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, approvals, now=NOW + 3)
    assert exc.value.code == "policy_decision_required"
    # Enabling KMS enforcement rejects the same unregistered legacy approvals instead of falling back.
    env = setup_team(tmp_path / "kms3")
    managed = PaymentOrchestrator(
        FaultyWallet(), PaymentStore(tmp_path / "managed-pay.sqlite3"), policy_engine=stack.engine,
        key_management=env["service"], clock=lambda: NOW, sleep=lambda _s: None,
    )
    other = make_intent(invoice_id="INV-MANAGED-LEGACY")
    decision = stack.engine.evaluate(other, now=NOW + 4)
    v2 = approval_set(other, decision, now=NOW + 4)
    assert evaluate_approvals(other, v2, now=NOW + 5, decision=decision).valid is True
    with pytest.raises(PaymentError) as exc:
        managed.approve(other, v2, decision_id=decision.decision_id, now=NOW + 5)
    assert exc.value.code == "unknown_approver_key"
