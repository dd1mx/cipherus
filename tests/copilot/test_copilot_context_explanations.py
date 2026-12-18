"""Milestone 012: Financial Context Engine and grounded explanation integration tests."""

from __future__ import annotations

import json

import pytest

from cipherus.copilot.core import CopilotError
from cipherus.fraud_store import FraudStore
from cipherus.invoice_store import InvoiceStore
from cipherus.payments import PaymentOrchestrator, PaymentError, PaymentStore
from cipherus.policy_store import PolicyStore
from cipherus.policies import TreasuryPolicy
from copilot_helpers import (
    ADDRESS_A, CLEAR_TEXT, NOW, audit_events_for, core_with_env, make_core, make_state_env,
)
from security.fault_injection import FaultyWallet, approval_set, make_intent


def _state_core(tmp_path):
    state = make_state_env(tmp_path)
    core = core_with_env(tmp_path, state)
    return state, core


def test_invoice_explanation_is_grounded_and_minimized(tmp_path):
    state, core = _state_core(tmp_path)
    record_id = state["invoice_record_id"]
    store_record = InvoiceStore(state["env"].invoice_db).get_record(record_id)
    response = core.explain_invoice(None, record_id=record_id, now=NOW + 50)
    assert response["status"] == "OK" and response["task_category"] == "INVOICE_EXPLANATION"
    assert response["executable"] is False and response["approved"] is False and response["broadcast"] is False
    assert response["execution_authority"] == "none"
    assert response["ai_interpretation"] and isinstance(response["advisory_recommendations"], list)
    verified = response["verified_facts"]
    deterministic = response["deterministic_decision"]
    assert verified["invoice_fields"]["invoice_id"] == store_record["normalized"]["invoice_id"]["value"]
    assert deterministic["verification"]["valid"] == store_record["verification"]["valid"]
    assert deterministic["verification"]["status"] == store_record["verification"]["status"]
    assert deterministic["duplicates"]["outcome"] == store_record["duplicates"]["outcome"]
    assert deterministic["risk"]["risk_score"] == store_record["risk"]["risk_score"]
    assert deterministic["risk"]["risk_level"] == store_record["risk"]["risk_level"]
    assert deterministic["risk"]["recommended_action"] == store_record["risk"]["recommended_action"]
    assert deterministic["risk"]["score_is_probability"] is False
    assert response["evidence"][0]["data_source"] == "invoice_intelligence"
    assert response["evidence"][0]["object_id"] == record_id
    assert response["evidence"][0]["integrity_status"] == "VERIFIED"
    assert "source_text" not in json.dumps(response)
    assert "raw_value" not in json.dumps(response)
    # Lookup by invoice_id also works and remains read-only.
    invoice_id = store_record["normalized"]["invoice_id"]["value"]
    by_invoice = core.explain_invoice(None, invoice_id=invoice_id, now=NOW + 51)
    assert by_invoice["status"] == "OK" and by_invoice["evidence"][0]["object_id"] == record_id


def test_fraud_risk_explanation_preserves_deterministic_separation_and_limitations(tmp_path):
    state, core = _state_core(tmp_path)
    assessment_id = state["fraud_assessment_id"]
    stored = FraudStore(state["env"].fraud_db).get_assessment(assessment_id)
    response = core.explain_risk(None, assessment_id=assessment_id, now=NOW + 60)
    assert response["status"] == "OK" and response["task_category"] == "RISK_EXPLANATION"
    dec = response["deterministic_decision"]
    assert dec["status"] == stored["status"] and dec["risk_level"] == stored["risk_level"]
    assert dec["risk_score"] == stored["risk_score"] and dec["recommended_action"] == stored["recommended_action"]
    assert dec["combined_risk_level"] == stored["combined_risk_level"]
    assert dec["reason_codes"] == stored["reason_codes"]
    assert isinstance(dec["contributions"], list)
    assert response["verified_facts"]["score_is_probability"] is False
    limits = " ".join(response["verified_facts"]["limitations"]).lower()
    assert "synthetic" in limits or "calibrated" in limits or "probability" in limits
    assert any("not a calibrated probability" in text.lower() for text in response["uncertainties"] + [response["ai_interpretation"]])
    assert "AI-generated interpretation is advisory" in " ".join(response["uncertainties"])
    # By invoice record lookup also works.
    by_invoice = core.explain_risk(None, invoice_record_id=state["invoice_record_id"], now=NOW + 61)
    assert by_invoice["status"] == "OK" and by_invoice["deterministic_decision"]["risk_level"] == stored["risk_level"]


def test_policy_explanation_cites_actual_decision_and_rules(tmp_path):
    state, core = _state_core(tmp_path)
    env = state["env"]
    decision = PolicyStore(env.policy_db).get_decision(env.decision_id)
    response = core.explain_policy(None, decision_id=env.decision_id, now=NOW + 70)
    assert response["status"] == "OK" and response["task_category"] == "POLICY_EXPLANATION"
    dec = response["deterministic_decision"]
    assert dec["decision_id"] == decision.decision_id and dec["decision"] == decision.decision
    assert dec["reason_codes"] == list(decision.reason_codes)
    assert dec["required_approvals"] == decision.required_approvals
    assert dec["required_roles"] == list(decision.required_roles)
    assert dec["decision_hash"] == decision.decision_hash and dec["policy_hash"] == decision.policy_hash
    rules = response["verified_facts"]["policy_rules"]
    assert response["verified_facts"]["policy_rule_snapshot_available"] is True
    policy = PolicyStore(env.policy_db).get_active_policy("cipherus-treasury")
    assert rules["max_amount_zatoshis"] == policy.max_amount_zatoshis
    assert rules["daily_limit_zatoshis"] == policy.daily_limit_zatoshis
    assert rules["approval_tiers"] == [[threshold, count] for threshold, count in policy.approval_tiers]
    statement = response["ai_interpretation"]
    assert decision.decision in statement and dec["decision_id"] in statement
    if decision.decision == "REQUIRE_APPROVAL":
        assert any(str(decision.required_approvals) in text and "approval" in text.lower() for text in response["advisory_recommendations"])
    assert response["executable"] is False and response["approved"] is False
    # Intent lookup resolves the same decision.
    by_intent = core.explain_policy(None, intent_id=env.intent["intent_id"], now=NOW + 71)
    assert by_intent["status"] == "OK" and by_intent["deterministic_decision"]["decision_id"] == env.decision_id


def test_payment_explanation_and_ambiguous_broadcast_guidance(tmp_path):
    state, core = _state_core(tmp_path)
    env = state["env"]
    intent_id = env.intent["intent_id"]
    stored = PaymentStore(env.payments_db).get(intent_id)
    response = core.explain_payment(None, intent_id=intent_id, now=NOW + 80)
    assert response["status"] == "OK" and response["task_category"] == "TREASURY_SUMMARY"
    facts = response["verified_facts"]["payment_status"]
    assert facts["intent_id"] == intent_id and facts["status"] == stored.status
    assert facts["txid"] == stored.txid and facts["confirmations"] == stored.confirmations
    assert response["deterministic_decision"]["confirmed"] is stored.confirmed
    # Create a new ambiguous broadcast in disposable environment.
    intent = make_intent(invoice_id="INV-M012-AMBIG", recipient=ADDRESS_A, amount=20_000, now=NOW + 81)
    decision = env.stack.engine.evaluate(intent, now=NOW + 81)
    env.stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 81), decision_id=decision.decision_id, now=NOW + 82)
    ambiguous_wallet = FaultyWallet(send_behavior=TimeoutError("RPC timeout after possible submission"))
    ambiguous_orchestrator = PaymentOrchestrator(
        ambiguous_wallet, env.stack.payment_store, policy_engine=env.stack.engine,
        clock=lambda: NOW + 83, sleep=lambda _s: None, confirm_timeout_seconds=120, poll_interval_seconds=1,
    )
    with pytest.raises(PaymentError) as exc:
        ambiguous_orchestrator.execute(intent, now=NOW + 83)
    assert exc.value.code == "broadcast_outcome_unknown"
    ambiguous = core.explain_payment(None, intent_id=intent["intent_id"], now=NOW + 84)
    assert ambiguous["status"] == "OK"
    assert ambiguous["verified_facts"]["payment_status"]["status"] == "broadcast_unknown"
    assert ambiguous["deterministic_decision"]["ambiguous_broadcast"] is True
    joined = " ".join(ambiguous["advisory_recommendations"]).lower()
    assert "reconcile" in joined and "never automatically rebroadcast" in joined or "never auto-rebroadcast" in joined or "never automatically" in joined
    assert len(ambiguous_wallet.send_calls) == 1
    assert PaymentStore(env.payments_db).get(intent["intent_id"]).txid is None


def test_treasury_summary_minimizes_context_and_reports_unresolved(tmp_path):
    state, core = _state_core(tmp_path)
    env = state["env"]
    payments = PaymentStore(env.payments_db).list_all()
    response = core.treasury_summary(None, limit=10, now=NOW + 90)
    assert response["status"] == "OK" and response["task_category"] == "TREASURY_SUMMARY"
    facts = response["verified_facts"]["transaction_history_summary"]
    assert facts["total_payment_count"] == len(payments)
    assert facts["status_counts"].get("confirmed", 0) >= 1
    dec = response["deterministic_decision"]
    assert dec["total_payment_count"] == len(payments) and dec["unresolved_broadcast_count"] == 0
    rendered = json.dumps(response)
    stored = PaymentStore(env.payments_db).get(env.intent["intent_id"])
    assert stored.recipient_address not in rendered
    assert stored.memo not in rendered
    assert "recipient_address" not in facts["recent"][0] and "memo" not in facts["recent"][0]
    assert any("no ambiguous broadcast" in text.lower() for text in response["advisory_recommendations"])


def test_approval_and_context_services_are_read_only_and_integrity_checked(tmp_path):
    state, core = _state_core(tmp_path)
    env = state["env"]
    history = core.context.get_transaction_history_summary(limit=5, now=NOW + 100)
    assert history.integrity_status == "VERIFIED"
    assert history.data["total_payment_count"] == len(PaymentStore(env.payments_db).list_all())
    filtered = core.context.get_transaction_history_summary(limit=5, status="confirmed", now=NOW + 101)
    assert all(item["status"] == "confirmed" for item in filtered.data["recent"])
    approval = core.context.get_approval_status(intent_id=env.intent["intent_id"], now=NOW + 102)
    assert approval.integrity_status == "VERIFIED"
    record = PaymentStore(env.payments_db).get(env.intent["intent_id"])
    decision = PolicyStore(env.policy_db).get_decision(env.decision_id)
    if decision.decision == "ALLOW":
        assert approval.data["approval_status"] == "NOT_REQUIRED"
    else:
        expected_satisfied = record.approvals_count >= decision.required_approvals and set(decision.required_roles).issubset(set(record.approval_roles))
        assert approval.data["approval_status"] == ("SATISFIED" if expected_satisfied else "INSUFFICIENT")
    assert approval.data["evidence_scope"].startswith("recorded counts/roles only")
    current_policy = core.context.get_current_policy_summary(now=NOW + 103)
    assert current_policy.integrity_status == "VERIFIED"
    assert current_policy.data["policy_rules"]["policy_id"] == "cipherus-treasury"


def test_session_audit_isolation_retention_behavior_and_context_not_found(tmp_path):
    state, core = _state_core(tmp_path)
    env = state["env"]
    session_a = core.create_session(now=NOW + 110)["session_id"]
    session_b = core.create_session(now=NOW + 111)["session_id"]
    parse_a = core.parse_intent(session_a, CLEAR_TEXT, now=NOW + 112)
    parse_b = core.parse_intent(session_b, CLEAR_TEXT.replace("INV-1200", "INV-1200B"), now=NOW + 113)
    assert parse_a["session_id"] == session_a and parse_b["session_id"] == session_b
    audit_a = core.explain_audit_summary(session_a, limit=20, now=NOW + 114)
    audit_b = core.explain_audit_summary(session_b, limit=20, now=NOW + 115)
    assert audit_a["status"] == "OK" and audit_b["status"] == "OK"
    text_a = json.dumps(audit_a["verified_facts"])
    text_b = json.dumps(audit_b["verified_facts"])
    assert parse_a["request_id"] in text_a and parse_a["request_id"] not in text_b
    assert parse_b["request_id"] in text_b and parse_b["request_id"] not in text_a
    assert "Copilot operational audit" in audit_a["verified_facts"]["copilot_audit_summary"]["source_type"]
    # History isolation
    history_a = core.get_history(session_a, now=NOW + 116)
    request_ids_a = {item["request_id"] for item in history_a["history"]}
    assert parse_a["request_id"] in request_ids_a and parse_b["request_id"] not in request_ids_a
    with pytest.raises(CopilotError) as exc:
        core.get_history("cs_does_not_exist")
    assert exc.value.code == "session_not_found"
    # Audit events preserve validation outcomes and provider metadata without raw prompt/context.
    events = audit_events_for(core, session_a)
    event_types = [event["event_type"] for event in events]
    assert "request_received" in event_types and "provider_routed" in event_types and "provider_invocation" in event_types and "request_completed" in event_types
    assert CLEAR_TEXT not in json.dumps(events)
    completed = [
        event for event in events
        if event["event_type"] == "request_completed" and event["task_category"] == "INTENT_PARSING"
    ][-1]
    assert completed["validation_outcome"] == "validated" and completed["provider_id"] == "mock-local"
    assert completed["prompt_version"] == "copilot-prompt-v1" and completed["output_schema_version"] == "copilot-intent-extraction-v1"
    # Explanation requests with missing context return structured CONTEXT_NOT_FOUND, no provider call.
    for call in (
        lambda: core.explain_invoice(None, record_id="inv_missing", now=NOW + 117),
        lambda: core.explain_risk(None, assessment_id="fa_missing", now=NOW + 118),
        lambda: core.explain_policy(None, decision_id="pd_missing", now=NOW + 119),
        lambda: core.explain_payment(None, intent_id="intent-missing", now=NOW + 120),
    ):
        response = call()
        assert response["status"] == "CONTEXT_NOT_FOUND" and response["error"]["code"] == "context_not_found"
        assert response["provider"] is None and response["ai_interpretation"] is None
        assert response["executable"] is False


def test_explanations_do_not_mutate_financial_records_or_kms_audit(tmp_path):
    state, core = _state_core(tmp_path)
    env = state["env"]
    before = {
        "payments": [(r.intent_id, r.status, r.txid, r.confirmations, r.updated_at) for r in PaymentStore(env.payments_db).list_all()],
        "decisions": [(d.decision_id, d.decision_hash) for d in PolicyStore(env.policy_db).list_decisions(limit=1000)],
        "invoice": InvoiceStore(env.invoice_db).get_record(state["invoice_record_id"]),
        "fraud": FraudStore(env.fraud_db).get_assessment(state["fraud_assessment_id"]),
        "key_audit": env.team["store"].audit_checkpoint(),
    }
    assert core.explain_invoice(None, record_id=state["invoice_record_id"], now=NOW + 130)["status"] == "OK"
    assert core.explain_risk(None, assessment_id=state["fraud_assessment_id"], now=NOW + 131)["status"] == "OK"
    assert core.explain_policy(None, decision_id=env.decision_id, now=NOW + 132)["status"] == "OK"
    assert core.explain_payment(None, intent_id=env.intent["intent_id"], now=NOW + 133)["status"] == "OK"
    assert core.treasury_summary(None, now=NOW + 134)["status"] == "OK"
    after = {
        "payments": [(r.intent_id, r.status, r.txid, r.confirmations, r.updated_at) for r in PaymentStore(env.payments_db).list_all()],
        "decisions": [(d.decision_id, d.decision_hash) for d in PolicyStore(env.policy_db).list_decisions(limit=1000)],
        "invoice": InvoiceStore(env.invoice_db).get_record(state["invoice_record_id"]),
        "fraud": FraudStore(env.fraud_db).get_assessment(state["fraud_assessment_id"]),
        "key_audit": env.team["store"].audit_checkpoint(),
    }
    assert before == after
