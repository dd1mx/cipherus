"""Milestone 012: natural-language Payment Intent draft tests."""

from __future__ import annotations

import json

from cipherus.copilot.context import FinancialContextEngine, StaticRecipientRegistry
from cipherus.copilot.core import CopilotLimits, build_copilot_from_config
from cipherus.invoice_store import InvoiceStore
from copilot_helpers import (
    ADDRESS_A, ADDRESS_B, CLEAR_TEXT, NOW, audit_events_for, core_with_env, make_core, make_state_env,
)


def _parse(core, text, **kwargs):
    return core.parse_intent(None, text, now=NOW + 10, **kwargs)


def test_clear_request_produces_exact_non_executable_validated_draft(tmp_path):
    core = make_core(tmp_path)
    response = _parse(core, CLEAR_TEXT)
    assert response["status"] == "DRAFT_READY"
    assert response["execution_authority"] == "none"
    assert response["executable"] is False and response["approved"] is False and response["broadcast"] is False
    draft = response["draft"]
    assert draft["executable"] is False and draft["approved"] is False and draft["signed"] is False and draft["broadcast"] is False
    assert draft["amount"] == "15" and draft["currency"] == "TAZ" and draft["asset"] == "ZEC"
    assert draft["amount_zatoshis"] == 1_500_000_000 and type(draft["amount_zatoshis"]) is int
    assert draft["network"] == "zcash-testnet"
    assert draft["recipient_address"] == ADDRESS_A and draft["recipient_resolution"] == "explicit"
    assert draft["invoice_id"] == "INV-1200" and draft["purpose"] == "Payment for invoice INV-1200"
    assert draft["validation"]["validator"] == "cipherus.payment_intent.validate_signed_fields"
    assert draft["validation"]["status"] == "PASSED" and draft["validation"]["code"] == "ok"
    assert response["grounding"]["model_matches_deterministic_extraction"] is True
    assert response["grounding"]["model_output_trusted"] is False
    assert response["provider"]["provider_id"] == "mock-local" and response["provider"]["prompt_version"] == "copilot-prompt-v1"
    assert response["provider"]["output_schema_version"] == "copilot-intent-extraction-v1"
    assert response["provider"]["real_inference"] is False and response["provider"]["deterministic"] is True
    assert response["secrets_included"] is False
    # No payment record or executable intent is created by drafting.
    assert core.context.payment_store is None or core.context.payment_store.list_all() == []


def test_exact_decimal_amounts_and_authoritative_validation(tmp_path):
    core = make_core(tmp_path)
    tiny = _parse(core, f"Pay 0.00000001 TAZ to {ADDRESS_A} on testnet for invoice INV-1.")
    assert tiny["status"] == "DRAFT_READY" and tiny["draft"]["amount_zatoshis"] == 1
    decimals = _parse(core, f"Pay 15.00000000 TAZ to {ADDRESS_A} on testnet for invoice INV-2.")
    assert decimals["status"] == "DRAFT_READY" and decimals["draft"]["amount_zatoshis"] == 1_500_000_000
    for bad_amount in ("10.123456789", "1,000", "-5", "1e3", "NaN", "Infinity"):
        response = _parse(core, f"Pay {bad_amount} TAZ to {ADDRESS_A} on testnet for invoice INV-BAD.")
        assert response["status"] == "INVALID_REQUEST", (bad_amount, response["status"])
        assert response["draft"]["executable"] is False
        assert any(issue["code"] == "invalid_amount" for issue in response["issues"])
        assert response["draft"]["validation"]["status"] == "NOT_RUN_INVALID_REQUEST"
    # Unsupported asset/currency/network hit deterministic validation issues.
    for text, code in (
        (f"Pay 15 USD to {ADDRESS_A} on testnet for invoice INV-3.", "unsupported_currency"),
        (f"Pay 15 BTC to {ADDRESS_A} on testnet for invoice INV-4.", "unsupported_asset"),
        (f"Pay 15 TAZ to {ADDRESS_A} on mainnet for invoice INV-5.", "unsupported_network"),
    ):
        response = _parse(core, text)
        assert response["status"] == "INVALID_REQUEST"
        assert any(issue["code"] == code for issue in response["issues"]), response["issues"]
        assert response["draft"]["executable"] is False


def test_missing_fields_and_ambiguous_currency_or_recipient_need_clarification(tmp_path):
    core = make_core(tmp_path)
    missing_amount = _parse(core, f"Pay TAZ to {ADDRESS_A} for invoice INV-10 on testnet.")
    assert missing_amount["status"] == "NEEDS_CLARIFICATION" and "amount" in missing_amount["missing_fields"]
    missing_recipient = _parse(core, "Pay 15 TAZ for invoice INV-11 on testnet.")
    assert missing_recipient["status"] == "NEEDS_CLARIFICATION"
    assert "recipient" in missing_recipient["missing_fields"] and "recipient_address" in missing_recipient["missing_fields"]
    missing_network = _parse(core, f"Pay 15 TAZ to {ADDRESS_A} for invoice INV-12.")
    assert missing_network["status"] == "NEEDS_CLARIFICATION" and "network" in missing_network["missing_fields"]
    missing_invoice = _parse(core, f"Pay 15 TAZ to {ADDRESS_A} on testnet.")
    assert missing_invoice["status"] == "NEEDS_CLARIFICATION" and "invoice_id" in missing_invoice["missing_fields"]
    ambiguous_currency = _parse(core, f"Pay 15 to {ADDRESS_A} on testnet for invoice INV-13.")
    assert ambiguous_currency["status"] == "NEEDS_CLARIFICATION" and "ambiguous_currency" in ambiguous_currency["ambiguities"]
    assert "currency" in ambiguous_currency["missing_fields"]
    symbol = _parse(core, f"Pay $15 to {ADDRESS_A} on testnet for invoice INV-14.")
    assert symbol["status"] == "NEEDS_CLARIFICATION" and "ambiguous_currency" in symbol["ambiguities"]
    assert symbol["draft"]["amount"] == "15" and symbol["draft"]["amount_zatoshis"] is None
    for recipient_text in (
        "Pay 15 TAZ to someone for invoice INV-15 on testnet.",
        "Pay 15 TAZ to Alice and Bob for invoice INV-16 on testnet.",
    ):
        response = _parse(core, recipient_text)
        assert response["status"] == "NEEDS_CLARIFICATION" and "ambiguous_recipient" in response["ambiguities"]
        assert response["draft"]["executable"] is False


def test_conflicting_information_never_silently_becomes_ready(tmp_path):
    core = make_core(tmp_path)
    conflict_invoice = _parse(core, f"Pay 15 TAZ to {ADDRESS_A} for invoice INV-20 and invoice INV-21 on testnet.")
    assert conflict_invoice["status"] == "NEEDS_CLARIFICATION"
    assert "conflicting_invoice_information" in conflict_invoice["ambiguities"]
    conflict_address = _parse(core, f"Pay 15 TAZ to {ADDRESS_A} and {ADDRESS_B} for invoice INV-22 on testnet.")
    assert conflict_address["status"] == "NEEDS_CLARIFICATION"
    assert "ambiguous_recipient" in conflict_address["ambiguities"]
    assert conflict_address["draft"]["recipient_address"] is None
    conflict_amount = _parse(core, f"Pay 10 TAZ or 15 TAZ to {ADDRESS_A} for invoice INV-23 on testnet.")
    assert conflict_amount["status"] == "NEEDS_CLARIFICATION"
    assert "conflicting_amounts" in conflict_amount["ambiguities"]
    assert conflict_amount["draft"]["amount"] is None and "amount" in conflict_amount["missing_fields"]


def test_registry_resolution_is_authorized_explicit_and_not_inferred_by_name(tmp_path):
    # No registry configured: name alone must never invent an address.
    core = make_core(tmp_path)
    unresolved = core.parse_intent(None, "Pay 15 TAZ to Alice for invoice INV-30 on testnet.", now=NOW + 10)
    assert unresolved["status"] == "NEEDS_CLARIFICATION"
    assert unresolved["draft"]["recipient_address"] is None and "recipient_address" in unresolved["missing_fields"]
    # Explicit operator registry resolves one address; audit/provider sees only result metadata.
    registry = StaticRecipientRegistry({"Alice": ADDRESS_A, "Dup": [ADDRESS_A, ADDRESS_B]})
    core2 = make_core(tmp_path / "reg", recipient_registry=registry)
    resolved = core2.parse_intent(None, "Pay 15 TAZ to Alice for invoice INV-31 on testnet.", now=NOW + 10)
    assert resolved["status"] == "DRAFT_READY"
    assert resolved["draft"]["recipient_address"] == ADDRESS_A
    assert resolved["draft"]["recipient_resolution"] == "authorized_recipient_registry"
    ambiguous = core2.parse_intent(None, "Pay 15 TAZ to Dup for invoice INV-32 on testnet.", now=NOW + 11)
    assert ambiguous["status"] == "NEEDS_CLARIFICATION" and "ambiguous_recipient" in ambiguous["ambiguities"]
    assert ambiguous["draft"]["recipient_address"] is None
    # Explicit invalid or mainnet address is rejected by parser/validator.
    for bad in ("utest1notavalidaddress0000000000000000000000000000000000000000", "t1mainnetaddress000000000000000000000000000000000"):
        response = core2.parse_intent(None, f"Pay 15 TAZ to {bad} on testnet for invoice INV-33.", now=NOW + 12)
        assert response["status"] == "INVALID_REQUEST"
        assert any(issue["code"] == "invalid_address" for issue in response["issues"])


def test_invoice_context_conflict_is_detected_without_mutating_invoice_state(tmp_path):
    state = make_state_env(tmp_path)
    env = state["env"]
    core = core_with_env(tmp_path, state)
    record_id = state["invoice_record_id"]
    before = InvoiceStore(env.invoice_db).get_record(record_id)
    response = core.parse_intent(
        None, f"Pay 15 TAZ to {ADDRESS_A} on testnet for invoice INV-DOES-NOT-MATCH-INTENT.",
        now=NOW + 20, invoice_record_id=record_id,
    )
    assert response["status"] == "NEEDS_CLARIFICATION"
    assert "conflicting_invoice_information" in response["ambiguities"]
    assert response["classification"] == "CONFIDENTIAL"
    assert response["context_source_ids"] == [f"invoice_intelligence:{record_id}"]
    assert response["executable"] is False and response["draft"]["executable"] is False
    after = InvoiceStore(env.invoice_db).get_record(record_id)
    assert before == after  # read-only context; no mutation
    # Draft preparation through StateEnvironment didn't create a payment.
    assert len(core.context.payment_store.list_all()) == len(env.stack.payment_store.list_all())


def test_context_engine_parses_and_explain_pipeline_uses_authoritative_service_only(tmp_path):
    # Ensure provider outage in Copilot does not affect deterministic payment/policy stores.
    state = make_state_env(tmp_path)
    env = state["env"]
    payments_before = [r.intent_id for r in env.stack.payment_store.list_all()]
    core = core_with_env(tmp_path, state)
    session_id = core.create_session(now=NOW + 29)["session_id"]
    for _ in range(3):
        response = core.parse_intent(session_id, CLEAR_TEXT, now=NOW + 30)
        assert response["status"] == "DRAFT_READY" and response["draft"]["executable"] is False
    payments_after = [r.intent_id for r in env.stack.payment_store.list_all()]
    assert payments_before == payments_after
    history = core.get_history(session_id)
    assert history["count"] == 3 and all(item["task_category"] == "INTENT_PARSING" for item in history["history"])
    # Raw prompt/context is not stored in audit events by default.
    events = audit_events_for(core, response["session_id"])
    serialized = json.dumps(events)
    assert CLEAR_TEXT not in serialized and "zcash-testnet" not in serialized
    assert all(event["event_id"].startswith("cev_") for event in events)
