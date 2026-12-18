from __future__ import annotations

import json

import pytest

from cipherus.address import make_transparent_testnet_address
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import REQUIRED_FIELDS, parse_invoice, sign_json_invoice
from cipherus.invoice_verification import (
    CONFLICTING_PAYMENT_INSTRUCTIONS,
    CURRENCY_INCONSISTENCY,
    CURRENCY_MISMATCH,
    DOCUMENT_HASH_MISMATCH,
    DUE_BEFORE_ISSUE,
    EXPIRED_INVOICE,
    FINANCIAL_INCONSISTENCY,
    INVALID_PAYMENT_ADDRESS,
    INVALID_SIGNATURE,
    ISSUER_KEY_NOT_TRUSTED,
    LINE_ITEM_TOTAL_MISMATCH,
    MISSING_NETWORK,
    MISSING_REQUIRED_FIELD,
    NETWORK_MISMATCH,
    SIGNATURE_VALID,
    TRANSPARENT_PAYMENT_ADDRESS,
    UNSIGNED_DOCUMENT,
    UNSUPPORTED_CURRENCY,
    UNSUPPORTED_NETWORK,
    verify_invoice,
    verification_result_from_dict,
)
from invoice_fixtures import (
    ISSUER,
    NOW,
    OTHER_RECIPIENT,
    RECIPIENT,
    TINY_PNG,
    json_document,
    make_payload,
    signed_json_bytes,
    text_document,
    unsigned_json_document,
)

DAY = 86_400


def codes(result):
    return set(result.codes())


def test_valid_signed_invoice_passes_all_checks():
    invoice = parse_invoice(json_document())
    result = verify_invoice(invoice, expected_network="zcash-testnet", expected_asset="ZEC", now=NOW)
    assert result.valid is True and result.status == "PASSED"
    assert result.signature_status == "VALID"
    assert result.destination_status == "VALID"
    assert result.financial_checks_passed is True
    assert result.effective_network == "zcash-testnet"
    assert result.checked_at == NOW
    assert codes(result) == {SIGNATURE_VALID}
    assert result.findings[0].severity == "INFO"
    assert not result.has_errors()


def test_valid_text_and_pdf_invoices_are_not_claimed_as_signed():
    for document in (text_document(),):
        result = verify_invoice(parse_invoice(document), now=NOW)
        assert result.valid is True
        assert result.signature_status == "NOT_SUPPORTED"
        assert "SIGNATURE_NOT_VERIFIABLE" in codes(result)
        assert "INVALID_SIGNATURE" not in codes(result)
    # PDF without signature container behaves the same.
    from invoice_fixtures import pdf_document

    result = verify_invoice(parse_invoice(pdf_document()), now=NOW)
    assert result.valid is True
    assert result.signature_status == "NOT_SUPPORTED"


def test_unsigned_json_is_a_warning_not_a_forgery_finding():
    result = verify_invoice(parse_invoice(unsigned_json_document()), now=NOW)
    assert result.valid is True
    assert result.signature_status == "UNSIGNED"
    assert UNSIGNED_DOCUMENT in codes(result)
    assert all(f.severity == "WARNING" for f in result.findings if f.code == UNSIGNED_DOCUMENT)


def test_missing_required_fields_are_reported_per_field():
    result = verify_invoice(parse_invoice(ingest_bytes(TINY_PNG, "scan.png")), now=NOW)
    assert result.valid is False and result.status == "FAILED"
    missing = {f.field for f in result.findings if f.code == MISSING_REQUIRED_FIELD}
    assert missing == set(REQUIRED_FIELDS)
    assert "OCR_NOT_SUPPORTED" in codes(result)
    assert result.destination_status == "MISSING"


def test_expired_invoice_boundary_and_due_before_issue():
    invoice = parse_invoice(json_document())
    # 2027-01-31T08:00:00Z is the due date: not yet expired.
    on_due = NOW + 16 * DAY
    result = verify_invoice(invoice, now=on_due)
    assert EXPIRED_INVOICE not in codes(result) and result.valid is True
    # One second later is already past the due date (UTC date comparison).
    result = verify_invoice(invoice, now=on_due + DAY)
    assert EXPIRED_INVOICE in codes(result) and result.valid is False
    assert any(f.field == "due_date" and f.severity == "ERROR" for f in result.findings)

    invoice_bad = parse_invoice(unsigned_json_document(issue_date="2027-02-01", due_date="2027-01-31"))
    result = verify_invoice(invoice_bad, now=NOW)
    assert DUE_BEFORE_ISSUE in codes(result) and result.valid is False


def test_financial_inconsistencies_are_detected():
    # subtotal + tax != total
    invoice = parse_invoice(unsigned_json_document(subtotal="0.0002", tax="0.00001"))
    result = verify_invoice(invoice, now=NOW)
    assert FINANCIAL_INCONSISTENCY in codes(result)
    assert LINE_ITEM_TOTAL_MISMATCH in codes(result)  # line items 19000 != subtotal 20000
    assert result.valid is False
    assert result.financial_checks_passed is False

    # line items + tax == total with no subtotal is consistent
    ok = parse_invoice(
        unsigned_json_document(subtotal=None, tax="0.00001", line_items=[{"description": "Work", "amount": "0.00019"}])
    )
    result_ok = verify_invoice(ok, now=NOW)
    assert result_ok.valid is True and result_ok.financial_checks_passed is True

    # line items + tax != total
    bad = parse_invoice(
        unsigned_json_document(subtotal=None, tax="0.00001", line_items=[{"description": "Work", "amount": "0.00010"}])
    )
    assert FINANCIAL_INCONSISTENCY in codes(verify_invoice(bad, now=NOW))

    # invalid line item
    bad_item = parse_invoice(unsigned_json_document(line_items=[{"description": "Work", "amount": "abc"}]))
    result_bad_item = verify_invoice(bad_item, now=NOW)
    assert "INVALID_LINE_ITEM" in codes(result_bad_item) and result_bad_item.valid is False


def test_network_mismatch_missing_and_unsupported():
    invoice = parse_invoice(json_document())
    assert NETWORK_MISMATCH in codes(verify_invoice(invoice, expected_network="zcash-mainnet", now=NOW))

    invoice_mainnet = parse_invoice(unsigned_json_document(network="zcash-mainnet"))
    result = verify_invoice(invoice_mainnet, now=NOW)
    assert UNSUPPORTED_NETWORK in codes(result) and result.valid is False

    invoice_no_net = parse_invoice(unsigned_json_document(network=None))
    result = verify_invoice(invoice_no_net, now=NOW)
    assert MISSING_NETWORK in codes(result) and result.valid is False
    assert result.destination_status == "UNCHECKED"
    # expected_network supplies the context for destination validation
    result_ctx = verify_invoice(invoice_no_net, expected_network="zcash-testnet", now=NOW)
    assert MISSING_NETWORK not in codes(result_ctx)
    assert result_ctx.valid is True and result_ctx.destination_status == "VALID"


def test_invalid_and_transparent_payment_destinations():
    invoice = parse_invoice(unsigned_json_document(payment_destination="not-a-zcash-address"))
    result = verify_invoice(invoice, now=NOW)
    assert INVALID_PAYMENT_ADDRESS in codes(result)
    assert result.valid is False and result.destination_status == "INVALID"

    transparent = make_transparent_testnet_address(bytes(range(20)))
    invoice_t = parse_invoice(unsigned_json_document(payment_destination=transparent))
    result_t = verify_invoice(invoice_t, now=NOW)
    assert TRANSPARENT_PAYMENT_ADDRESS in codes(result_t)
    assert result_t.destination_status == "TRANSPARENT"
    assert result_t.valid is True  # warning only; treasury policy owns the transparent-recipient block
    assert all(f.severity == "WARNING" for f in result_t.findings if f.code == TRANSPARENT_PAYMENT_ADDRESS)


def test_currency_asset_and_destination_inconsistencies():
    usd_invoice = parse_invoice(
        unsigned_json_document(
            amount="10",
            currency="USD",
            subtotal="8",
            tax="2",
            line_items=[{"description": "Work", "amount": "8"}],
            payment_destination=RECIPIENT,
        )
    )
    result = verify_invoice(usd_invoice, now=NOW)
    assert CURRENCY_INCONSISTENCY in codes(result) and result.valid is False
    result_asset = verify_invoice(usd_invoice, expected_asset="EUR", now=NOW)
    assert CURRENCY_MISMATCH in codes(result_asset)

    unsupported = parse_invoice(
        unsigned_json_document(amount="10", currency="XYZ", subtotal=None, tax=None, line_items=None)
    )
    result_unsupported = verify_invoice(unsupported, now=NOW)
    assert UNSUPPORTED_CURRENCY in codes(result_unsupported)
    assert result_unsupported.valid is False


def test_amount_out_of_zec_range():
    huge = parse_invoice(
        unsigned_json_document(amount="21000001", subtotal=None, tax=None, line_items=None)
    )
    result = verify_invoice(huge, now=NOW)
    assert "AMOUNT_OUT_OF_RANGE" in codes(result) and result.valid is False


def test_invalid_json_signature_is_critical():
    signed = sign_json_invoice(make_payload(), ISSUER)
    signed["payment_destination"] = OTHER_RECIPIENT
    invoice = parse_invoice(ingest_bytes(json.dumps(signed).encode(), "tampered.json"))
    result = verify_invoice(invoice, now=NOW)
    assert INVALID_SIGNATURE in codes(result)
    assert result.valid is False and result.signature_status == "INVALID"
    assert any(f.code == INVALID_SIGNATURE and f.severity == "CRITICAL" for f in result.findings)


def test_trusted_issuer_keys_and_pinned_public_key():
    invoice = parse_invoice(json_document())
    trusted = verify_invoice(invoice, now=NOW, trusted_issuer_keys=[ISSUER.public_key_b64])
    assert trusted.valid is True
    assert ISSUER_KEY_NOT_TRUSTED not in codes(trusted)
    assert SIGNATURE_VALID in codes(trusted)

    untrusted = verify_invoice(invoice, now=NOW, trusted_issuer_keys=[OTHER_RECIPIENT])
    assert untrusted.valid is True  # warning only
    assert ISSUER_KEY_NOT_TRUSTED in codes(untrusted)
    assert all(f.severity == "WARNING" for f in untrusted.findings if f.code == ISSUER_KEY_NOT_TRUSTED)

    pinned_wrong = verify_invoice(invoice, now=NOW, issuer_public_key=OTHER_RECIPIENT)
    assert INVALID_SIGNATURE in codes(pinned_wrong) and pinned_wrong.valid is False

    pinned_right = verify_invoice(invoice, now=NOW, issuer_public_key=ISSUER.public_key_b64)
    assert pinned_right.valid is True


def test_expected_document_hash_evidence():
    document = json_document()
    invoice = parse_invoice(document)
    ok = verify_invoice(invoice, now=NOW, expected_document_hash=document.document_sha256)
    assert ok.valid is True and DOCUMENT_HASH_MISMATCH not in codes(ok)
    bad = verify_invoice(invoice, now=NOW, expected_document_hash="0" * 64)
    assert DOCUMENT_HASH_MISMATCH in codes(bad) and bad.valid is False
    with pytest.raises(ValueError):
        verify_invoice(invoice, now=NOW, expected_document_hash="not-a-hash")


def test_conflicting_payment_instructions_fail_verification():
    invoice = parse_invoice(
        unsigned_json_document(payment_destination=RECIPIENT, payment_address=OTHER_RECIPIENT)
    )
    result = verify_invoice(invoice, now=NOW)
    assert CONFLICTING_PAYMENT_INSTRUCTIONS in codes(result)
    assert result.valid is False


def test_parser_issues_are_carried_into_verification():
    invoice = parse_invoice(unsigned_json_document(issue_date="01/02/2027", invoice_id="bad id"))
    result = verify_invoice(invoice, now=NOW)
    assert {"AMBIGUOUS_DATE", "INVALID_INVOICE_ID"} <= codes(result)
    assert result.valid is False


def test_verification_is_deterministic_and_round_trips():
    invoice = parse_invoice(json_document())
    first = verify_invoice(invoice, expected_network="zcash-testnet", expected_asset="ZEC", now=NOW)
    second = verify_invoice(invoice, expected_network="zcash-testnet", expected_asset="ZEC", now=NOW)
    assert first.to_dict() == second.to_dict()
    restored = verification_result_from_dict(json.loads(json.dumps(first.to_dict())))
    assert restored.to_dict() == first.to_dict()
    assert restored.findings == first.findings


def test_verification_argument_validation():
    invoice = parse_invoice(json_document())
    with pytest.raises(TypeError):
        verify_invoice("not-an-invoice")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        verify_invoice(invoice, now=-1)
    with pytest.raises(ValueError):
        verify_invoice(invoice, now=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        verification_result_from_dict("nope")  # type: ignore[arg-type]


def test_signed_bytes_round_trip_matches_document_hash():
    data = signed_json_bytes()
    document = ingest_bytes(data, "invoice.json")
    invoice = parse_invoice(document)
    assert invoice.document_sha256 == document.document_sha256
    assert verify_invoice(invoice, now=NOW).document_sha256 == document.document_sha256
