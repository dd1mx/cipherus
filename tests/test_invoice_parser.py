from __future__ import annotations

import copy
import json
from decimal import Decimal

import pytest

from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import (
    CONFIDENCE_HIGH,
    INVOICE_SIGNATURE_DOMAIN,
    STATUS_AMBIGUOUS,
    STATUS_INVALID,
    STATUS_MISSING,
    STATUS_VALID,
    InvoiceParseError,
    canonical_invoice_json,
    normalized_invoice_from_dict,
    parse_invoice,
    sign_json_invoice,
    verify_json_invoice_signature,
)
from invoice_fixtures import (
    ISSUER,
    RECIPIENT,
    TINY_JPEG,
    TINY_PNG,
    json_document,
    make_payload,
    pdf_document,
    text_document,
    unsigned_json_document,
)


def parse_json_raw(text: str):
    # No filename extension: classification relies on JSON-looking content only.
    return parse_invoice(ingest_bytes(text.encode("utf-8"), None))


def issue_codes(invoice):
    return [issue.code for issue in invoice.parse_issues]


# ---------------------------------------------------------------------------
# JSON parser
# ---------------------------------------------------------------------------


def test_json_parse_exact_amounts_and_provenance():
    invoice = parse_invoice(json_document())
    assert invoice.source_format == "json"
    assert invoice.amount_minor.value == 20_000
    assert invoice.amount_minor.raw_value == "0.0002"
    assert invoice.amount_minor.source_location == "json:$.amount"
    assert invoice.amount_minor.extraction_method == "json_field"
    assert invoice.amount_minor.confidence == CONFIDENCE_HIGH
    assert invoice.amount_minor.validation_status == STATUS_VALID
    assert invoice.currency.value == "ZEC"
    assert invoice.subtotal_minor.value == 19_000
    assert invoice.tax_amount_minor.value == 1_000
    assert invoice.invoice_id.value == "INV-2027-001"
    assert invoice.issuer_name.value == "Acme Ltd"
    assert invoice.issue_date.value == "2027-01-01"
    assert invoice.due_date.value == "2027-01-31"
    assert invoice.payment_destination.value == RECIPIENT
    assert invoice.network.value == "zcash-testnet"
    assert invoice.description.value == "Milestone 004 demo"
    assert [(item.description, item.amount_minor) for item in invoice.line_items] == [("Consulting", 19_000)]
    assert invoice.line_items[0].source_location == "json:$.line_items[0]"
    assert invoice.valid_value("purchase_order_id") is None
    assert invoice.field("purchase_order_id").validation_status == STATUS_MISSING
    assert issue_codes(invoice) == []


@pytest.mark.parametrize(
    ("amount", "currency", "expected_minor"),
    [
        ("0.00000001", "ZEC", 1),
        ("1", "ZEC", 100_000_000),
        ("21000000", "ZEC", 2_100_000_000_000_000),
        ("10", "USD", 1_000),
        ("1.15", "USD", 115),
        ("0.1", "USD", 10),
        ("19.99", "EUR", 1_999),
        ("100", "JPY", 100),
        (0.1, "USD", 10),
        (1.15, "USD", 115),
    ],
)
def test_json_amounts_use_exact_decimal_arithmetic(amount, currency, expected_minor):
    invoice = parse_invoice(unsigned_json_document(amount=amount, currency=currency, subtotal=None, tax=None, line_items=None))
    assert invoice.amount_minor.value == expected_minor
    assert invoice.amount_minor.validation_status == STATUS_VALID
    assert type(invoice.amount_minor.value) is int


def test_json_amount_suffix_and_string_amounts():
    invoice = parse_invoice(unsigned_json_document(amount="0.0002 ZEC", currency=None, subtotal=None, tax=None, line_items=None))
    assert invoice.amount_minor.value == 20_000
    assert invoice.currency.value == "ZEC"
    assert invoice.currency.extraction_method == "json_amount_suffix"


def test_json_too_many_decimal_places_is_invalid_not_rounded():
    invoice = parse_invoice(unsigned_json_document(amount="0.001", currency="USD", subtotal=None, tax=None, line_items=None))
    assert invoice.amount_minor.validation_status == STATUS_INVALID
    assert invoice.amount_minor.value is None
    assert "INVALID_AMOUNT" in issue_codes(invoice)
    invoice2 = parse_invoice(unsigned_json_document(amount="0.000000001", currency="ZEC", subtotal=None, tax=None, line_items=None))
    assert invoice2.amount_minor.validation_status == STATUS_INVALID


def test_json_zero_negative_and_malformed_amounts_are_invalid():
    for bad in ("0", "0.00", "-1", "1,000", "1.2.3", "  ", True, [1]):
        invoice = parse_invoice(unsigned_json_document(amount=bad, subtotal=None, tax=None, line_items=None))
        assert invoice.amount_minor.validation_status in (STATUS_INVALID, STATUS_AMBIGUOUS), bad
        assert invoice.amount_minor.value is None


def test_json_ambiguous_amount_string_is_flagged():
    invoice = parse_invoice(unsigned_json_document(amount="100 or 200", subtotal=None, tax=None, line_items=None))
    assert invoice.amount_minor.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_AMOUNT" in issue_codes(invoice)


def test_json_amount_and_total_must_agree():
    payload = make_payload(total="0.0003")
    invoice = parse_invoice(ingest_bytes(json.dumps(payload).encode(), "invoice.json"))
    assert invoice.amount_minor.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_AMOUNT" in issue_codes(invoice)


def test_json_missing_or_conflicting_currency():
    invoice = parse_invoice(unsigned_json_document(amount="0.0002", currency=None, subtotal=None, tax=None, line_items=None))
    assert invoice.currency.validation_status == STATUS_MISSING
    assert invoice.amount_minor.validation_status == STATUS_INVALID
    assert "MISSING_CURRENCY" in issue_codes(invoice)

    invoice = parse_invoice(unsigned_json_document(amount="0.0002 ZEC", currency="USD", subtotal=None, tax=None, line_items=None))
    assert "CURRENCY_CONFLICT" in issue_codes(invoice)
    assert invoice.amount_minor.value is None

    invoice = parse_invoice(unsigned_json_document(amount="0.0002", currency="ZEC", total="0.0003 ZEC"))
    # amount and total disagree first -> ambiguous amount
    assert invoice.amount_minor.validation_status == STATUS_AMBIGUOUS


def test_json_unsupported_currency_has_no_scale():
    invoice = parse_invoice(unsigned_json_document(amount="10", currency="XYZ", subtotal=None, tax=None, line_items=None))
    assert invoice.currency.value == "XYZ"
    assert invoice.amount_minor.validation_status == STATUS_INVALID
    assert "UNSUPPORTED_CURRENCY" in issue_codes(invoice)


def test_json_rejects_duplicate_keys_non_finite_and_non_object():
    with pytest.raises(InvoiceParseError) as exc:
        parse_json_raw('{"invoice_id": "A", "invoice_id": "B"}')
    assert exc.value.code == "invalid_json"
    for bad in ('{"amount": NaN}', '{"amount": Infinity}', '{"amount": -Infinity}', "[1, 2]", "{broken"):
        with pytest.raises(InvoiceParseError) as exc:
            parse_json_raw(bad)
        assert exc.value.code == "invalid_json", bad


@pytest.mark.parametrize(
    ("raw", "expected_value", "expected_field", "code"),
    [
        ("2027-01-01", "2027-01-01", "issue_date", None),
        ("2027-02-30", None, "issue_date", "INVALID_DATE"),
        ("01/02/2027", None, "issue_date", "AMBIGUOUS_DATE"),
        ("13/02/2027", None, "issue_date", "AMBIGUOUS_DATE"),
        ("Jan 2, 2027", None, "issue_date", "AMBIGUOUS_DATE"),
        ("2027-1-1", None, "issue_date", "INVALID_DATE"),
        ("not-a-date", None, "issue_date", "INVALID_DATE"),
        (20270101, None, "issue_date", "INVALID_DATE"),
    ],
)
def test_json_dates_iso_only(raw, expected_value, expected_field, code):
    invoice = parse_invoice(unsigned_json_document(issue_date=raw))
    field = invoice.issue_date
    assert field.value == expected_value
    if code is None:
        assert field.validation_status == STATUS_VALID
        assert issue_codes(invoice) == []
    else:
        assert code in issue_codes(invoice)
        expected_status = STATUS_AMBIGUOUS if code == "AMBIGUOUS_DATE" else STATUS_INVALID
        assert field.validation_status == expected_status


def test_json_conflicting_alias_values_are_ambiguous():
    invoice = parse_invoice(unsigned_json_document(invoice_id="INV-A", invoice_number="INV-B"))
    assert invoice.invoice_id.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_INVOICE_ID" in issue_codes(invoice)

    invoice = parse_invoice(unsigned_json_document(issuer_name="Acme", merchant_name="Other"))
    assert invoice.issuer_name.validation_status == STATUS_AMBIGUOUS

    invoice = parse_invoice(
        unsigned_json_document(payment_destination=RECIPIENT, payment_address="utest1different")
    )
    assert invoice.payment_destination.validation_status == STATUS_AMBIGUOUS
    assert "CONFLICTING_PAYMENT_INSTRUCTIONS" in issue_codes(invoice)


def test_json_invalid_invoice_id_and_wrong_types():
    for bad in ("-bad", "has space", "x" * 129, "bad$id"):
        invoice = parse_invoice(unsigned_json_document(invoice_id=bad))
        assert invoice.invoice_id.validation_status == STATUS_INVALID, bad
        assert "INVALID_INVOICE_ID" in issue_codes(invoice)
    invoice = parse_invoice(unsigned_json_document(issuer_name=123))
    assert invoice.issuer_name.validation_status == STATUS_INVALID
    invoice = parse_invoice(unsigned_json_document(network=["zcash-testnet"]))
    assert invoice.network.validation_status == STATUS_INVALID
    invoice = parse_invoice(unsigned_json_document(issuer_email="not-an-email"))
    assert invoice.issuer_email.validation_status == STATUS_INVALID
    assert "INVALID_EMAIL" in issue_codes(invoice)


def test_json_nested_issuer_and_optional_fields():
    payload = make_payload()
    payload.pop("issuer_name")
    payload["issuer"] = {"name": "Acme Ltd", "website": "https://acme.example"}
    payload["payer_name"] = "Buyer Inc"
    payload["reference"] = "PO-REF-1"
    payload["purchase_order_id"] = "PO-77"
    payload["bank_details"] = {"iban": "DE00", "bic": "TEST"}
    payload["wallet_details"] = "view-key-placeholder"
    payload["metadata"] = {"department": "ops", "tags": ["a", "b"]}
    invoice = parse_invoice(ingest_bytes(json.dumps(payload).encode(), "invoice.json"))
    assert invoice.issuer_name.value == "Acme Ltd"
    assert invoice.payer_name.value == "Buyer Inc"
    assert invoice.reference.value == "PO-REF-1"
    assert invoice.purchase_order_id.value == "PO-77"
    assert '"iban":"DE00"' in invoice.bank_details.value
    assert invoice.wallet_details.value == "view-key-placeholder"
    assert invoice.metadata.value == {"department": "ops", "tags": ["a", "b"]}

    payload["metadata"] = ["not", "object"]
    invoice2 = parse_invoice(ingest_bytes(json.dumps(payload).encode(), "invoice.json"))
    assert invoice2.metadata.validation_status == STATUS_INVALID
    assert "INVALID_METADATA" in issue_codes(invoice2)


def test_json_line_items_formats_and_errors():
    payload = make_payload()
    payload["line_items"] = ["Consulting | 0.00010 ZEC", {"description": "Travel", "amount": "0.00009"}, {"name": "Bad"}]
    invoice = parse_invoice(ingest_bytes(json.dumps(payload).encode(), "invoice.json"))
    assert invoice.line_items[0].description == "Consulting"
    assert invoice.line_items[0].amount_minor == 10_000
    assert invoice.line_items[1].description == "Travel"
    assert invoice.line_items[1].amount_minor == 9_000
    assert invoice.line_items[2].amount_minor is None
    assert "INVALID_LINE_ITEM" in issue_codes(invoice)
    assert invoice.line_items_source.value == 3

    payload["line_items"] = {"not": "a list"}
    invoice2 = parse_invoice(ingest_bytes(json.dumps(payload).encode(), "invoice.json"))
    assert "INVALID_LINE_ITEMS" in issue_codes(invoice2)
    assert invoice2.line_items == ()


def test_json_optional_subtotal_and_tax_validation():
    invoice = parse_invoice(unsigned_json_document(subtotal="-1", tax="abc"))
    assert invoice.subtotal_minor.validation_status == STATUS_INVALID
    assert invoice.tax_amount_minor.validation_status == STATUS_INVALID
    assert "INVALID_SUBTOTAL_MINOR" in issue_codes(invoice)
    assert "INVALID_TAX_AMOUNT_MINOR" in issue_codes(invoice)


# ---------------------------------------------------------------------------
# JSON signatures
# ---------------------------------------------------------------------------


def test_json_signature_is_valid_and_canonical():
    payload = make_payload()
    original = copy.deepcopy(payload)
    signed = sign_json_invoice(payload, ISSUER)
    assert payload == original  # signing never mutates input
    assert set(signed["signature"]) == {"algorithm", "public_key", "value"}
    assert signed["signature"]["algorithm"] == "Ed25519"
    evidence = verify_json_invoice_signature(signed)
    assert evidence.status == "VALID"
    assert evidence.public_key == ISSUER.public_key_b64
    assert evidence.signed_payload_sha256 is not None


def test_signed_json_invoice_parse_reports_valid_signature():
    invoice = parse_invoice(json_document())
    assert invoice.signature.status == "VALID"
    assert invoice.signature.public_key == ISSUER.public_key_b64
    assert issue_codes(invoice) == []


def test_tampered_json_invoice_signature_is_invalid():
    signed = sign_json_invoice(make_payload(), ISSUER)
    signed["amount"] = "0.0003"
    invoice = parse_invoice(ingest_bytes(json.dumps(signed).encode(), "invoice.json"))
    assert invoice.signature.status == "INVALID"
    assert "INVALID_SIGNATURE" in issue_codes(invoice)
    assert any(issue.severity == "CRITICAL" for issue in invoice.parse_issues)


def test_unsigned_json_invoice_and_malformed_signature_blocks():
    invoice = parse_invoice(unsigned_json_document())
    assert invoice.signature.status == "UNSIGNED"
    assert "INVALID_SIGNATURE" not in issue_codes(invoice)

    signed = sign_json_invoice(make_payload(), ISSUER)
    signed["signature"] = "not-an-object"
    assert verify_json_invoice_signature(signed).status == "INVALID"
    signed["signature"] = {"algorithm": "RSA", "public_key": "x", "value": "y"}
    assert verify_json_invoice_signature(signed).status == "INVALID"
    signed["signature"] = {"algorithm": "Ed25519", "public_key": "!!!", "value": "!!!"}
    assert verify_json_invoice_signature(signed).status == "INVALID"
    signed["signature"] = {
        "algorithm": "Ed25519",
        "public_key": ISSUER.public_key_b64,
        "value": signed_value(0),
    }
    assert verify_json_invoice_signature(signed).status == "INVALID"


def signed_value(byte: int) -> str:
    import base64

    return base64.urlsafe_b64encode(bytes([byte]) * 64).rstrip(b"=").decode("ascii")


def test_signature_domain_separation_and_canonical_json():
    assert INVOICE_SIGNATURE_DOMAIN == b"CIPHERUS-INVOICE-JSON-V1\n"
    assert canonical_invoice_json({"b": 1, "a": Decimal("1.20")}) == b'{"a":1.2,"b":1}'
    assert canonical_invoice_json({"b": 1, "a": Decimal("1.20")}) != canonical_invoice_json({"a": "1.20", "b": 1})
    assert canonical_invoice_json({"x": None, "t": True, "f": False, "s": "é"}) == (
        '{"f":false,"s":"é","t":true,"x":null}'.encode("utf-8")
    )
    with pytest.raises(ValueError):
        canonical_invoice_json({"x": object()})


# ---------------------------------------------------------------------------
# Text / PDF parser
# ---------------------------------------------------------------------------


def test_text_parse_full_invoice_and_provenance():
    invoice = parse_invoice(text_document())
    assert invoice.source_format == "text"
    assert invoice.invoice_id.value == "INV-2027-001"
    assert invoice.issuer_name.value == "Acme Ltd"
    assert invoice.amount_minor.value == 20_000
    assert invoice.amount_minor.extraction_method == "text_label"
    assert invoice.amount_minor.source_location == "line 3"
    assert invoice.amount_minor.source_text == "Amount: 0.0002 ZEC"
    assert invoice.currency.value == "ZEC"
    assert invoice.currency.extraction_method == "text_amount_suffix"
    assert invoice.issue_date.value == "2027-01-01"
    assert invoice.due_date.value == "2027-01-31"
    assert invoice.network.value == "zcash-testnet"
    assert invoice.payment_destination.value == RECIPIENT
    assert invoice.description.value == "Milestone 004 demo"
    assert invoice.subtotal_minor.value == 19_000
    assert invoice.tax_amount_minor.value == 1_000
    assert [(item.description, item.amount_minor) for item in invoice.line_items] == [("Consulting", 19_000)]
    assert invoice.line_items[0].source_location == "line 11"
    assert invoice.signature.status == "NOT_SUPPORTED"
    assert issue_codes(invoice) == []


def test_text_parser_aliases_case_and_comments():
    text = (
        "# comment line\n"
        "INVOICE NO: INV-ALIAS-1\n"
        "Vendor: Globex\n"
        "TOTAL AMOUNT: 12.50 USD\n"
        "Currency: USD\n"
        "Invoice Date: 2027-01-02\n"
        "Payment Due Date: 2027-02-02\n"
        "Wallet Address: utest1alias\n"
        "Network: zcash-testnet\n"
        "Payment Purpose: Alias test\n"
        "Payer: Buyer LLC\n"
    )
    invoice = parse_invoice(ingest_bytes(text.encode(), "alias.txt"))
    assert invoice.invoice_id.value == "INV-ALIAS-1"
    assert invoice.issuer_name.value == "Globex"
    assert invoice.amount_minor.value == 1_250
    assert invoice.currency.value == "USD"
    assert invoice.payer_name.value == "Buyer LLC"
    assert invoice.issue_date.value == "2027-01-02"
    assert invoice.due_date.value == "2027-02-02"
    assert invoice.payment_destination.value == "utest1alias"
    assert invoice.description.value == "Alias test"


def test_text_empty_labelled_values_are_missing_not_guessed():
    text = "Invoice ID: INV-EMPTY-1\nIssuer:\nAmount: 1 ZEC\nDescription: \n"
    invoice = parse_invoice(ingest_bytes(text.encode(), "empty.txt"))
    assert invoice.invoice_id.value == "INV-EMPTY-1"
    assert invoice.issuer_name.validation_status == STATUS_MISSING
    assert invoice.description.validation_status == STATUS_MISSING
    assert invoice.issuer_name.value is None


def test_text_conflicting_values_are_ambiguous():
    text = "Invoice ID: INV-1\nInvoice Number: INV-2\nAmount: 1 ZEC\nAmount Due: 2 ZEC\n"
    invoice = parse_invoice(ingest_bytes(text.encode(), "conflict.txt"))
    assert invoice.invoice_id.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_INVOICE_ID" in issue_codes(invoice)
    assert invoice.amount_minor.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_AMOUNT" in issue_codes(invoice)


@pytest.mark.parametrize("amount_text", ["1,000 ZEC", "$5", "1.00 or 2.00", "five ZEC", "5 XYZ"])
def test_text_bad_amounts_are_invalid_or_ambiguous(amount_text):
    invoice = parse_invoice(text_document(amount=amount_text, subtotal=None, tax=None, item=None))
    assert invoice.amount_minor.value is None
    assert invoice.amount_minor.validation_status in (STATUS_INVALID, STATUS_AMBIGUOUS)


def test_text_missing_and_conflicting_currency():
    invoice = parse_invoice(text_document(amount="0.0002", subtotal=None, tax=None, item=None))
    assert invoice.currency.validation_status == STATUS_MISSING
    assert "MISSING_CURRENCY" in issue_codes(invoice)

    text = "Invoice ID: INV-1\nCurrency: USD\nAmount: 0.0002 ZEC\n"
    invoice2 = parse_invoice(ingest_bytes(text.encode(), "c.txt"))
    assert "CURRENCY_CONFLICT" in issue_codes(invoice2)
    assert invoice2.amount_minor.value is None and invoice2.currency.validation_status == STATUS_AMBIGUOUS


def test_text_bad_dates_and_conflicting_dates():
    invoice = parse_invoice(text_document(issue_date="01/02/2027"))
    assert invoice.issue_date.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_DATE" in issue_codes(invoice)
    invoice = parse_invoice(text_document(due_date="2027-13-40"))
    assert invoice.due_date.validation_status == STATUS_INVALID
    assert "INVALID_DATE" in issue_codes(invoice)
    text = "Invoice ID: INV-1\nIssue Date: 2027-01-01\nInvoice Date: 2027-01-02\n"
    invoice = parse_invoice(ingest_bytes(text.encode(), "dates.txt"))
    assert invoice.issue_date.validation_status == STATUS_AMBIGUOUS
    assert "AMBIGUOUS_DATE" in issue_codes(invoice)


def test_text_conflicting_payment_destinations():
    text = f"Invoice ID: INV-1\nPayment Address: {RECIPIENT}\nWallet Address: utest1other\n"
    invoice = parse_invoice(ingest_bytes(text.encode(), "dest.txt"))
    assert invoice.payment_destination.validation_status == STATUS_AMBIGUOUS
    assert "CONFLICTING_PAYMENT_INSTRUCTIONS" in issue_codes(invoice)


def test_text_invalid_line_items_and_optional_fields():
    text = (
        "Invoice ID: INV-1\nAmount: 10 USD\nItem: Broken without separator\nItem: Bad amount | abc\n"
        "Reference: REF-9\nEmail: bad\nWebsite: https://acme.example\nBank: IBAN DE00\nWallet: viewkey\n"
        "Purchase Order: PO-1\n"
    )
    invoice = parse_invoice(ingest_bytes(text.encode(), "items.txt"))
    assert len(invoice.line_items) == 2
    assert all(item.amount_minor is None for item in invoice.line_items)
    assert issue_codes(invoice).count("INVALID_LINE_ITEM") >= 2
    assert invoice.reference.value == "REF-9"
    assert invoice.issuer_email.validation_status == STATUS_INVALID
    assert invoice.issuer_website.value == "https://acme.example"
    assert invoice.bank_details.value == "IBAN DE00"
    assert invoice.wallet_details.value == "viewkey"
    assert invoice.purchase_order_id.value == "PO-1"


def test_pdf_parse_uses_same_text_parser():
    invoice = parse_invoice(pdf_document())
    assert invoice.source_format == "pdf"
    assert invoice.invoice_id.value == "INV-2027-001"
    assert invoice.amount_minor.value == 20_000
    assert invoice.payment_destination.value == RECIPIENT
    assert invoice.signature.status == "NOT_SUPPORTED"
    assert issue_codes(invoice) == []


def test_image_parse_returns_empty_invoice_with_ocr_finding():
    for data, name, fmt in ((TINY_PNG, "scan.png", "png"), (TINY_JPEG, "scan.jpg", "jpeg")):
        invoice = parse_invoice(ingest_bytes(data, name))
        assert invoice.source_format == fmt
        assert invoice.invoice_id.validation_status == STATUS_MISSING
        assert invoice.amount_minor.value is None
        assert invoice.line_items == ()
        assert [issue.code for issue in invoice.parse_issues] == ["OCR_NOT_SUPPORTED"]
        assert invoice.signature.status == "NOT_SUPPORTED"


# ---------------------------------------------------------------------------
# Serialization round trip
# ---------------------------------------------------------------------------


def test_normalized_invoice_round_trip():
    original = parse_invoice(json_document())
    restored = normalized_invoice_from_dict(json.loads(json.dumps(original.to_dict())))
    assert restored.to_dict() == original.to_dict()
    assert restored.amount_minor_value == 20_000
    assert restored.signature.status == "VALID"


def test_normalized_invoice_from_dict_rejects_invalid_data():
    with pytest.raises(InvoiceParseError):
        normalized_invoice_from_dict({"document_sha256": "x"})
    with pytest.raises(InvoiceParseError):
        normalized_invoice_from_dict("not a dict")  # type: ignore[arg-type]
