"""M015 policy failure-path validation through existing deterministic services (SIMULATION)."""
from __future__ import annotations

import copy

import pytest

from cipherus.payment_intent import verify_payment_intent
from cipherus.payments import PaymentError
from cipherus.policies import (
    AMOUNT_ABOVE_MAXIMUM,
    DAILY_LIMIT_EXCEEDED,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DUPLICATE_INVOICE,
    NEW_RECIPIENT,
    POLICY_SUPERSEDED,
    TreasuryPolicy,
)
from cipherus.replay_store import IntentStore
from cipherus.managed_approvals import create_managed_approval

from security.fault_injection import RECIPIENT, make_intent

from .helpers import (
    CONFIRMED_STATUS, NOW, build_integrated_stack, simulated_backend,
)

pytestmark = [pytest.mark.m015, pytest.mark.m015_simulation]
EXECUTION_TYPE = "SIMULATION"
ENVIRONMENT = "real local SQLite PolicyStore/PolicyEngine/PaymentStore/PaymentOrchestrator + simulated ZcashBackend test double; no live network"
LIMITATIONS = "Failure behavior uses deterministic local services and a simulated backend; no live testnet RPC/broadcast failure was injected."


def _approvals(stack, intent, decision, *, now=NOW + 1):
    return [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=now, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=now, decision=decision),
    ]


def test_policy_failure_matrix_blocks_or_requires_approvals_without_broadcast(tmp_path):
    # Recipient not trusted/allowlisted: deterministic approval requirement, never silent ALLOW.
    stack = build_integrated_stack(tmp_path / "new-recipient", now=NOW)
    intent = make_intent(invoice_id="INV-M015-NEW-RECIPIENT", now=NOW)
    decision = stack["orchestrator"].evaluate_policy(intent, now=NOW)
    assert decision.decision == DECISION_REQUIRE_APPROVAL and NEW_RECIPIENT in decision.reason_codes
    assert stack["backend"].send_calls == []

    # Amount exceeds policy maximum: deterministic BLOCK, approval and execution impossible.
    capped = build_integrated_stack(tmp_path / "over-limit", now=NOW, policy=TreasuryPolicy(max_amount_zatoshis=100))
    large = make_intent(amount=20_000, invoice_id="INV-M015-OVER-LIMIT", now=NOW)
    blocked = capped["orchestrator"].evaluate_policy(large, now=NOW)
    assert blocked.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in blocked.reason_codes
    assert capped["policy_store"].get_reservation(blocked.decision_id) is None
    with pytest.raises(PaymentError) as exc:
        capped["orchestrator"].approve(large, [], decision_id=blocked.decision_id, now=NOW + 2)
    assert exc.value.code == "policy_blocked"
    with pytest.raises(PaymentError) as exc:
        capped["orchestrator"].execute(large, now=NOW + 3)
    assert exc.value.code == "not_approved"
    assert capped["backend"].send_calls == []

    # Budget exhausted: first ALLOW commits daily budget; second same-day intent is BLOCKed.
    budget = build_integrated_stack(
        tmp_path / "budget", now=NOW, backend=simulated_backend(statuses=[CONFIRMED_STATUS]),
        policy=TreasuryPolicy(
            trusted_recipients=(RECIPIENT,), daily_limit_zatoshis=20_000, monthly_limit_zatoshis=100_000,
            recipient_limit_zatoshis=100_000, max_amount_zatoshis=20_000, trusted_recipient_approval_reduction=1,
        ),
    )
    first = make_intent(amount=20_000, invoice_id="INV-M015-BUDGET-1", now=NOW)
    first_decision = budget["orchestrator"].evaluate_policy(first, now=NOW)
    assert first_decision.decision == DECISION_ALLOW
    budget["orchestrator"].approve(first, [], decision_id=first_decision.decision_id, now=NOW + 1)
    budget["orchestrator"].execute(first, now=NOW + 2)
    assert budget["orchestrator"].reconcile(first["intent_id"], now=NOW + 3).status == "confirmed"
    assert budget["policy_store"].get_reservation(first_decision.decision_id)["status"] == "committed"
    second = make_intent(amount=20_000, invoice_id="INV-M015-BUDGET-2", now=NOW + 4)
    second_decision = budget["orchestrator"].evaluate_policy(second, now=NOW + 4)
    assert second_decision.decision == DECISION_BLOCK and DAILY_LIMIT_EXCEEDED in second_decision.reason_codes
    assert len(budget["backend"].send_calls) == 1

    # Duplicate invoice: second distinct intent for the same invoice is blocked by policy.
    duplicate = build_integrated_stack(
        tmp_path / "duplicate", now=NOW, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,)),
    )
    dup_first = make_intent(amount=20_000, invoice_id="INV-M015-DUP", now=NOW)
    dup_first_decision = duplicate["orchestrator"].evaluate_policy(dup_first, now=NOW)
    assert dup_first_decision.decision == DECISION_ALLOW
    dup_second = make_intent(amount=20_000, invoice_id="INV-M015-DUP", now=NOW + 1)
    dup_second_decision = duplicate["orchestrator"].evaluate_policy(dup_second, now=NOW + 1)
    assert dup_second_decision.decision == DECISION_BLOCK and DUPLICATE_INVOICE in dup_second_decision.reason_codes
    assert duplicate["backend"].send_calls == []

    # Duplicate Payment Intent: persistent replay store rejects second verification/processing.
    replay = IntentStore(tmp_path / "intents.sqlite3")
    replay_intent = make_intent(invoice_id="INV-M015-REPLAY", now=NOW)
    assert verify_payment_intent(replay_intent, now=NOW, store=replay).valid is True
    replay_result = verify_payment_intent(replay_intent, now=NOW + 1, store=replay)
    assert replay_result.valid is False and replay_result.code == "duplicate_intent"

    # Unsupported network / asset / tampered signed fields never verify.
    tampered_network = copy.deepcopy(intent)
    tampered_network["network"] = "zcash-mainnet"
    network_result = verify_payment_intent(tampered_network, now=NOW)
    assert network_result.valid is False and network_result.code in ("unsupported_network", "invalid_signature", "wrong_network")
    tampered_asset = copy.deepcopy(intent)
    tampered_asset["asset"] = "BTC"
    asset_result = verify_payment_intent(tampered_asset, now=NOW)
    assert asset_result.valid is False and asset_result.code in ("unsupported_asset", "invalid_signature")
    bad_signature = copy.deepcopy(intent)
    bad_signature["signature"] = "A" * 86
    assert verify_payment_intent(bad_signature, now=NOW).valid is False


def test_policy_changed_after_approval_blocks_execution_and_releases_budget(tmp_path):
    stack = build_integrated_stack(tmp_path / "policy-change", now=NOW)
    intent = make_intent(invoice_id="INV-M015-POLICY-CHANGE", now=NOW)
    decision = stack["orchestrator"].evaluate_policy(intent, now=NOW)
    approvals = _approvals(stack, intent, decision)
    record = stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == "approved" and stack["backend"].send_calls == []
    active = stack["policy_store"].get_active_policy("cipherus-treasury")
    v2 = active.next_version(trusted_recipients=(RECIPIENT,))
    stack["policy_store"].add_policy(v2, now=NOW + 3)
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 4)
    assert exc.value.code == "policy_superseded"
    failed = stack["payment_store"].get(intent["intent_id"])
    assert failed is not None and failed.status == "failed" and failed.txid is None
    assert "policy_superseded" in (failed.last_error or "")
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "released"
    assert stack["backend"].send_calls == []
    # Old decision/approvals cannot be used again after supersession.
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 5)
    assert exc.value.code == "policy_superseded"
    reevaluated = stack["engine"].evaluate(intent, now=NOW + 6)
    assert reevaluated.decision == DECISION_BLOCK and POLICY_SUPERSEDED in reevaluated.reason_codes
    assert stack["policy_store"].get_reservation(reevaluated.decision_id) is None
    assert stack["backend"].send_calls == []
