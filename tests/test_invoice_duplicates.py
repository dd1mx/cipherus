from __future__ import annotations

import json

import pytest

from cipherus.invoice_duplicates import (
    EXACT_DUPLICATE,
    LIKELY_DUPLICATE,
    METHOD_DOCUMENT_HASH,
    METHOD_NORMALIZED_INVOICE_KEY,
    METHOD_SEMANTIC_SIMILARITY,
    NO_DUPLICATE,
    POSSIBLE_DUPLICATE,
    candidate_from_invoice,
    detect_duplicates,
    duplicate_result_from_dict,
)
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import parse_invoice
from invoice_fixtures import (
    TINY_PNG,
    json_document,
    signed_json_bytes,
    text_document,
    unsigned_json_document,
)


def inv(**overrides):
    return parse_invoice(unsigned_json_document(**overrides))


def test_no_candidates_means_no_duplicate():
    result = detect_duplicates(inv(), [])
    assert result.outcome == NO_DUPLICATE
    assert result.matches == ()
    assert result.checked_candidates == 0
    assert "NO_DUPLICATE" in result.summary


def test_exact_document_hash_duplicate():
    document = json_document()
    invoice = parse_invoice(document)
    candidate = candidate_from_invoice(invoice, "rec_first")
    # Even a record stored from a different parsing path with the same hash is exact.
    result = detect_duplicates(invoice, [candidate])
    assert result.outcome == EXACT_DUPLICATE
    assert len(result.matches) == 1
    match = result.matches[0]
    assert match.outcome == EXACT_DUPLICATE
    assert match.detection_method == METHOD_DOCUMENT_HASH
    assert match.similarity_score == 100
    assert match.matched_fields == ("document_sha256",)
    assert match.reference_record_id == "rec_first"
    assert match.reference_invoice_id == "INV-2027-001"


def test_exact_normalized_key_duplicate_across_formats():
    source = parse_invoice(json_document())
    # Different bytes, format and dates/description, same issuer + invoice_id + currency + amount.
    other = parse_invoice(
        text_document(issue_date="2027-01-03", due_date="2027-02-03", description="Re-issued copy")
    )
    assert other.document_sha256 != source.document_sha256
    result = detect_duplicates(other, [candidate_from_invoice(source, "rec_json")])
    assert result.outcome == EXACT_DUPLICATE
    match = result.matches[0]
    assert match.detection_method == METHOD_NORMALIZED_INVOICE_KEY
    assert match.similarity_score == 100
    assert set(match.matched_fields) == {"issuer", "invoice_id", "currency", "amount_minor"}
    assert match.reference_document_sha256 == source.document_sha256


def test_normalized_key_requires_issuer_invoice_id_currency_and_amount():
    source = candidate_from_invoice(inv(), "rec_base")
    assert detect_duplicates(inv(issuer_name="Beta Corp"), [source]).outcome == NO_DUPLICATE
    assert detect_duplicates(
        inv(invoice_id="OTHER-999", description="Annual audit fee"), [source]
    ).outcome == NO_DUPLICATE
    # Same invoice ID/issuer with a different amount is not an exact duplicate.
    assert detect_duplicates(inv(amount="0.0003", tax="0.00011", line_items=[{"description": "x", "amount": "0.0003"}]), [source]).outcome == NO_DUPLICATE
    # Same amount/issuer but different currency: no match.
    usd = inv(amount="10", currency="USD", subtotal="8", tax="2", line_items=[{"description": "x", "amount": "8"}])
    assert detect_duplicates(usd, [source]).outcome == NO_DUPLICATE


def test_likely_duplicate_via_semantic_similarity():
    source = inv(invoice_id="INV-2027-001", description="Website redesign for client")
    candidate = candidate_from_invoice(
        inv(invoice_id="INV-2027-001-1", description="Website redesign for client"), "rec_prev"
    )
    result = detect_duplicates(source, [candidate])
    assert result.outcome == LIKELY_DUPLICATE
    match = result.matches[0]
    assert match.outcome == LIKELY_DUPLICATE
    assert match.detection_method == METHOD_SEMANTIC_SIMILARITY
    assert match.similarity_score >= 85
    assert "issuer" in match.matched_fields and "invoice_id" in match.matched_fields
    assert "similarity score" in match.explanation


def test_possible_duplicate_when_date_delta_is_too_large_for_likely():
    source = inv(invoice_id="INV-2027-001", description="Website redesign for client")
    # 19 days after: beyond the 14-day window, but the normalized ID is still very close.
    candidate = candidate_from_invoice(
        inv(invoice_id="INV-2027-001-1", issue_date="2027-01-20", due_date="2027-02-20", description="Website redesign for client"),
        "rec_prev",
    )
    result = detect_duplicates(source, [candidate])
    assert result.outcome == POSSIBLE_DUPLICATE
    assert result.matches[0].outcome == POSSIBLE_DUPLICATE
    # Widening the window makes it a likely duplicate.
    widened = detect_duplicates(source, [candidate], max_issue_date_delta_days=30)
    assert widened.outcome == LIKELY_DUPLICATE


def test_possible_duplicate_with_moderate_identifier_and_text_similarity():
    source = inv(invoice_id="INV-2027-100", description="Website redesign for client")
    candidate = candidate_from_invoice(
        inv(invoice_id="INV-2027-650", description="Legal consultation for client"), "rec_prev"
    )
    result = detect_duplicates(source, [candidate])
    assert result.outcome == POSSIBLE_DUPLICATE
    match = result.matches[0]
    assert match.detection_method == METHOD_SEMANTIC_SIMILARITY
    assert "invoice_id" in match.matched_fields
    assert 80 <= match.similarity_score < 100


def test_unrelated_invoices_are_not_duplicates():
    source = inv(invoice_id="INV-2027-100", description="Website redesign for client")
    different_issuer = candidate_from_invoice(
        inv(issuer_name="Globex Corporation", invoice_id="INV-2027-100", description="Website redesign for client"),
        "rec_a",
    )
    assert detect_duplicates(source, [different_issuer]).outcome == NO_DUPLICATE
    different_amount = candidate_from_invoice(
        inv(amount="0.0009", subtotal="0.00089", tax="0.00001", line_items=[{"description": "x", "amount": "0.00089"}]),
        "rec_b",
    )
    assert detect_duplicates(source, [different_amount]).outcome == NO_DUPLICATE
    different_currency = candidate_from_invoice(
        inv(amount="10", currency="USD", subtotal="8", tax="2", line_items=[{"description": "x", "amount": "8"}]),
        "rec_c",
    )
    assert detect_duplicates(source, [different_currency]).outcome == NO_DUPLICATE


def test_semantic_layer_requires_core_fields():
    # An invoice without an amount/invoice ID can still be an exact document-hash duplicate,
    # but cannot trigger the semantic layer.
    image_doc = ingest_bytes(TINY_PNG, "scan.png")
    image = parse_invoice(image_doc)
    assert detect_duplicates(image, []).outcome == NO_DUPLICATE
    candidate = candidate_from_invoice(image, "rec_img")
    assert detect_duplicates(image, [candidate]).outcome == EXACT_DUPLICATE

    empty = inv(invoice_id="bad id", amount="abc")
    assert detect_duplicates(empty, [candidate_from_invoice(inv(), "rec_ok")]).outcome == NO_DUPLICATE


def test_exclude_self_and_multiple_matches_ordering():
    invoice = parse_invoice(json_document())
    candidates = [
        candidate_from_invoice(inv(invoice_id="UNRELATED-9", issuer_name="Other Co", amount="0.0009", subtotal="0.00089", tax="0.00001", line_items=[{"description": "z", "amount": "0.00089"}], description="other"), "rec_none"),
        candidate_from_invoice(inv(invoice_id="INV-2027-001-1"), "rec_likely"),
        candidate_from_invoice(invoice, "rec_exact"),
    ]
    only_self = detect_duplicates(invoice, candidates, exclude_record_id="rec_exact")
    assert only_self.outcome == LIKELY_DUPLICATE
    assert [m.reference_record_id for m in only_self.matches] == ["rec_likely"]
    assert only_self.checked_candidates == 2

    result = detect_duplicates(invoice, candidates)
    assert result.outcome == EXACT_DUPLICATE
    assert result.checked_candidates == 3
    assert [m.outcome for m in result.matches] == [EXACT_DUPLICATE, LIKELY_DUPLICATE]
    assert result.matches[0].reference_record_id == "rec_exact"


def test_candidates_may_be_plain_dicts_from_storage():
    invoice = parse_invoice(json_document())
    candidate = candidate_from_invoice(invoice, "rec_first")
    as_dict = {
        "record_id": candidate.record_id,
        "document_sha256": candidate.document_sha256,
        "invoice_id": candidate.invoice_id,
        "invoice_id_key": candidate.invoice_id_key,
        "issuer_name": candidate.issuer_name,
        "issuer_key": candidate.issuer_key,
        "currency": candidate.currency,
        "amount_minor": candidate.amount_minor,
        "issue_date": candidate.issue_date,
        "fingerprint": candidate.fingerprint,
    }
    result = detect_duplicates(invoice, [as_dict])
    assert result.outcome == EXACT_DUPLICATE and result.matches[0].reference_record_id == "rec_first"
    # Minimal dict without derived keys still works.
    minimal = {"record_id": "rec_min", "document_sha256": "f" * 64, "invoice_id": "InV-2027-001", "issuer_name": "ACME, LTD.", "currency": "ZEC", "amount_minor": 20000, "issue_date": "2027-01-01"}
    assert detect_duplicates(invoice, [minimal]).outcome == EXACT_DUPLICATE


def test_duplicate_detection_is_deterministic_and_round_trips():
    invoice = inv(invoice_id="INV-2027-001")
    candidates = [
        candidate_from_invoice(inv(invoice_id="INV-2027-001-1"), "rec_likely"),
        candidate_from_invoice(inv(), "rec_exact"),
    ]
    first = detect_duplicates(invoice, candidates)
    second = detect_duplicates(invoice, candidates)
    assert first.to_dict() == second.to_dict()
    restored = duplicate_result_from_dict(json.loads(json.dumps(first.to_dict())))
    assert restored.to_dict() == first.to_dict()
    assert restored.matches == first.matches


def test_duplicate_argument_validation():
    invoice = inv()
    with pytest.raises(TypeError):
        detect_duplicates("not-an-invoice", [])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        detect_duplicates(invoice, [], max_issue_date_delta_days=-1)
    with pytest.raises(ValueError):
        detect_duplicates(invoice, [], max_issue_date_delta_days=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        duplicate_result_from_dict([])  # type: ignore[arg-type]


def test_signed_json_and_unsigned_equivalents_are_exact_by_normalized_key():
    signed = parse_invoice(ingest_bytes(signed_json_bytes(), "a.json"))
    unsigned = parse_invoice(unsigned_json_document())
    assert signed.document_sha256 != unsigned.document_sha256
    result = detect_duplicates(unsigned, [candidate_from_invoice(signed, "rec_signed")])
    assert result.outcome == EXACT_DUPLICATE
    assert result.matches[0].detection_method == METHOD_NORMALIZED_INVOICE_KEY
