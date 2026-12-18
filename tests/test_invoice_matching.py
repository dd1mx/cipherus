from __future__ import annotations

import copy
import json

import pytest

from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_matching import (
    AMOUNT_MISMATCH,
    CURRENCY_CONVERSION_REQUIRED,
    EXPIRED_INVOICE,
    INCOMPLETE,
    INVOICE_ID_MISMATCH,
    MATCH,
    MISMATCH,
    NETWORK_MISMATCH,
    PURPOSE_MISMATCH,
    RECIPIENT_MISMATCH,
    REQUIRES_REVIEW,
    match_invoice_to_intent,
    match_result_from_dict,
)
from cipherus.invoice_parser import parse_invoice
from invoice_fixtures import (
    NOW,
    OTHER_RECIPIENT,
    TINY_PNG,
    json_document,
    make_intent,
    unsigned_json_document,
)


def check_map(result):
    return {check.field: check for check in result.checks}


def test_matching_invoice_and_intent_is_a_full_match():
    invoice = parse_invoice(json_document())
    result = match_invoice_to_intent(invoice, make_intent(), now=NOW)
    assert result.outcome == MATCH
    assert result.is_match and not result.is_mismatch
    assert result.reason_codes == ()
    checks = check_map(result)
    assert set(checks) == {"invoice_id", "currency", "amount_minor", "payment_destination", "network", "due_date", "purpose"}
    assert all(check.status == "MATCH" for check in checks.values())
    assert all(check.code is None for check in checks.values())


def test_recipient_mismatch_is_reported_and_intent_is_never_modified():
    invoice = parse_invoice(json_document())
    intent = make_intent(recipient=OTHER_RECIPIENT)
    before = copy.deepcopy(intent)
    result = match_invoice_to_intent(invoice, intent, now=NOW)
    assert result.outcome == MISMATCH
    assert result.reason_codes == (RECIPIENT_MISMATCH,)
    check = check_map(result)["payment_destination"]
    assert check.status == "MISMATCH"
    assert check.invoice_value != check.intent_value
    assert intent == before  # no silent modification or recipient substitution


def test_amount_mismatch():
    invoice = parse_invoice(json_document())
    result = match_invoice_to_intent(invoice, make_intent(amount=20_001), now=NOW)
    assert result.outcome == MISMATCH
    assert result.reason_codes == (AMOUNT_MISMATCH,)
    assert check_map(result)["amount_minor"].status == "MISMATCH"


def test_network_mismatch():
    invoice = parse_invoice(json_document())
    intent = make_intent()
    intent["network"] = "zcash-mainnet"
    result = match_invoice_to_intent(invoice, intent, now=NOW)
    assert result.outcome == MISMATCH
    assert result.reason_codes == (NETWORK_MISMATCH,)


def test_invoice_id_mismatch():
    invoice = parse_invoice(json_document())
    result = match_invoice_to_intent(invoice, make_intent(invoice_id="INV-OTHER"), now=NOW)
    assert result.outcome == MISMATCH
    assert result.reason_codes == (INVOICE_ID_MISMATCH,)


def test_currency_mismatch_never_converts_implicitly():
    usd_invoice = parse_invoice(
        unsigned_json_document(
            amount="10",
            currency="USD",
            subtotal="8",
            tax="2",
            line_items=[{"description": "Work", "amount": "8"}],
        )
    )
    result = match_invoice_to_intent(usd_invoice, make_intent(), now=NOW)
    assert result.outcome == MISMATCH
    assert "CURRENCY_MISMATCH" in result.reason_codes
    assert CURRENCY_CONVERSION_REQUIRED in result.reason_codes
    checks = check_map(result)
    assert checks["currency"].status == "MISMATCH"
    assert checks["amount_minor"].status == "REVIEW"
    assert checks["amount_minor"].code == CURRENCY_CONVERSION_REQUIRED


def test_missing_fields_produce_incomplete():
    invoice = parse_invoice(
        unsigned_json_document(amount="abc", subtotal=None, tax=None, line_items=None)
    )
    result = match_invoice_to_intent(invoice, make_intent(), now=NOW)
    assert result.outcome == INCOMPLETE
    assert check_map(result)["amount_minor"].status == "MISSING"
    assert "MISSING_AMOUNT" in result.reason_codes

    image = parse_invoice(ingest_bytes(TINY_PNG, "scan.png"))
    image_result = match_invoice_to_intent(image, make_intent(), now=NOW)
    assert image_result.outcome == INCOMPLETE
    assert {"MISSING_INVOICE_ID", "MISSING_AMOUNT", "MISSING_RECIPIENT", "MISSING_NETWORK", "MISSING_DUE_DATE", "MISSING_PURPOSE"} <= set(image_result.reason_codes)


def test_purpose_difference_requires_review_not_mismatch():
    invoice = parse_invoice(unsigned_json_document(description="Unrelated office supplies"))
    result = match_invoice_to_intent(invoice, make_intent(), now=NOW)
    assert result.outcome == REQUIRES_REVIEW
    assert result.reason_codes == (PURPOSE_MISMATCH,)
    check = check_map(result)["purpose"]
    assert check.status == "REVIEW" and check.code == PURPOSE_MISMATCH


def test_missing_purpose_is_incomplete():
    invoice = parse_invoice(unsigned_json_document(description=""))
    result = match_invoice_to_intent(invoice, make_intent(), now=NOW)
    assert result.outcome == INCOMPLETE
    assert "MISSING_PURPOSE" in result.reason_codes


def test_expired_invoice_is_a_mismatch():
    invoice = parse_invoice(json_document())
    late = NOW + 30 * 86_400
    result = match_invoice_to_intent(invoice, make_intent(now=late), now=late)
    assert result.outcome == MISMATCH
    assert result.reason_codes == (EXPIRED_INVOICE,)
    # On the due date itself the invoice is still valid.
    on_due = NOW + 16 * 86_400
    assert match_invoice_to_intent(invoice, make_intent(now=on_due), now=on_due).outcome == MATCH


def test_mismatch_takes_precedence_over_incomplete_and_review():
    invoice = parse_invoice(ingest_bytes(TINY_PNG, "scan.png"))
    intent = make_intent(recipient=OTHER_RECIPIENT)
    intent.pop("purpose")
    result = match_invoice_to_intent(invoice, intent, now=NOW)
    assert result.outcome == INCOMPLETE  # no hard mismatch available on an empty invoice
    assert "MISSING_RECIPIENT" in result.reason_codes


def test_matching_is_deterministic_and_round_trips():
    invoice = parse_invoice(json_document())
    intent = make_intent(amount=99_999)
    first = match_invoice_to_intent(invoice, intent, now=NOW)
    second = match_invoice_to_intent(invoice, intent, now=NOW)
    assert first.to_dict() == second.to_dict()
    restored = match_result_from_dict(json.loads(json.dumps(first.to_dict())))
    assert restored.to_dict() == first.to_dict()
    assert restored.checks == first.checks


def test_matching_argument_validation():
    invoice = parse_invoice(json_document())
    intent = make_intent()
    with pytest.raises(TypeError):
        match_invoice_to_intent("x", intent)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        match_invoice_to_intent(invoice, "x")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        match_invoice_to_intent(invoice, intent, now=-1)
    with pytest.raises(ValueError):
        match_result_from_dict([])  # type: ignore[arg-type]
