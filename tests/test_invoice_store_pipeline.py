from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from cipherus.invoice_duplicates import EXACT_DUPLICATE, NO_DUPLICATE
from cipherus.invoice_ingestion import DocumentIngestionError, ingest_bytes
from cipherus.invoice_pipeline import InvoiceIntelligence, analyze_document
from cipherus.invoice_store import (
    PROCESSING_VERSION,
    InvoiceStore,
    InvoiceStoreError,
    candidate_from_stored,
    strip_source_text,
)
from invoice_fixtures import (
    NOW,
    OTHER_RECIPIENT,
    TINY_PNG,
    json_document,
    make_intent,
    signed_json_bytes,
    text_invoice,
    unsigned_json_document,
)

DAY = 86_400


def intelligence(tmp_path, name="invoices.sqlite3"):
    return InvoiceIntelligence(tmp_path / name, clock=lambda: NOW)


def test_process_document_persists_all_artifacts(tmp_path):
    service = intelligence(tmp_path)
    intent = make_intent()
    result = service.process_document(json_document(), now=NOW, match_intent=intent, retention_days=30)

    assert result.record_id.startswith("inv_")
    assert result.created_at == NOW
    assert result.retain_until == NOW + 30 * DAY
    assert result.parser_version == "1.0"
    assert result.processing_version == PROCESSING_VERSION
    assert result.duplicates.outcome == NO_DUPLICATE
    assert result.match is not None and result.match.outcome == "MATCH"
    assert result.verification.valid is True
    assert result.risk.risk_level == "LOW"
    assert result.source_text_stored is False

    record = service.store.require_record(result.record_id)
    assert record["document_sha256"] == hashlib.sha256(signed_json_bytes()).hexdigest()
    assert record["source_format"] == "json"
    assert record["filename"] == "invoice.json"
    assert record["metadata"]["format"] == "json"
    assert record["normalized"]["amount_minor"]["value"] == 20_000
    assert record["verification"]["status"] == "PASSED"
    assert record["duplicates"]["outcome"] == NO_DUPLICATE
    assert record["risk"]["risk_level"] == "LOW"
    assert record["match"]["outcome"] == "MATCH"
    assert record["intent_id"] == intent["intent_id"]
    assert record["intent_hash"] == hashlib.sha256(
        __import__("cipherus.payment_intent", fromlist=["canonical_payload_bytes"]).canonical_payload_bytes(intent)
    ).hexdigest()
    assert record["parser_version"] == "1.0"
    assert record["processing_version"] == PROCESSING_VERSION
    assert record["created_at"] == NOW and record["updated_at"] == NOW
    assert record["retain_until"] == NOW + 30 * DAY
    assert record["source_text_stored"] is False
    assert service.store.count() == 1
    assert [r["record_id"] for r in service.store.list_records()] == [result.record_id]
    assert [r["record_id"] for r in service.store.find_by_invoice_id("inv-2027-001")] == [result.record_id]
    assert [r["record_id"] for r in service.store.find_by_document_hash(record["document_sha256"])] == [result.record_id]


def test_persisted_data_strips_raw_source_text_and_never_stores_document_bytes(tmp_path):
    service = intelligence(tmp_path)
    marker = "SECRET-RAW-MARKER-XYZ-123"
    text = text_invoice() + f"\n{marker}\n"
    document = ingest_bytes(text.encode("utf-8"), "invoice.txt")
    result = service.process_document(document, now=NOW)

    record = service.store.require_record(result.record_id)
    normalized = record["normalized"]
    assert normalized["invoice_id"]["source_text"] is None
    assert normalized["amount_minor"]["source_text"] is None
    assert normalized["line_items"][0]["source_text"] is None
    assert all("message" not in issue for issue in normalized["parse_issues"])
    assert normalized["invoice_id"]["source_location"] == "line 1"
    assert record["source_text_stored"] is False
    assert marker.encode() not in (tmp_path / "invoices.sqlite3").read_bytes()
    # The extracted raw text is not persisted either.
    assert "Invoice ID: INV-2027-001" not in (tmp_path / "invoices.sqlite3").read_text(encoding="utf-8", errors="ignore")


def test_store_source_text_is_explicit_opt_in(tmp_path):
    service = intelligence(tmp_path)
    result = service.process_document(json_document(), now=NOW, store_source_text=True)
    record = service.store.require_record(result.record_id)
    assert record["source_text_stored"] is True
    assert record["normalized"]["amount_minor"]["source_text"] == "0.0002"
    assert record["normalized"]["line_items"][0]["source_text"] is not None


def test_strip_source_text_does_not_mutate_input():
    original = {"invoice_id": {"value": "X", "source_text": "Invoice ID: X"}, "line_items": [{"source_text": "raw"}], "parse_issues": [{"code": "A", "message": "secret"}]}
    snapshot = copy.deepcopy(original)
    stripped = strip_source_text(original)
    assert original == snapshot
    assert stripped["invoice_id"]["source_text"] is None
    assert stripped["line_items"][0]["source_text"] is None
    assert "message" not in stripped["parse_issues"][0]


def test_second_ingestion_is_persisted_as_exact_duplicate_with_links(tmp_path):
    service = intelligence(tmp_path)
    first = service.process_bytes(signed_json_bytes(), "invoice.json", now=NOW)
    second = service.process_bytes(signed_json_bytes(), "invoice-copy.json", now=NOW + 5)
    assert first.duplicates.outcome == NO_DUPLICATE
    assert second.duplicates.outcome == EXACT_DUPLICATE
    assert second.duplicates.matches[0].reference_record_id == first.record_id
    assert second.risk.risk_level == "CRITICAL"

    record = service.store.require_record(second.record_id)
    assert record["duplicates"]["outcome"] == EXACT_DUPLICATE
    assert len(record["duplicate_links"]) == 1
    link = record["duplicate_links"][0]
    assert link["reference_record_id"] == first.record_id
    assert link["outcome"] == EXACT_DUPLICATE
    assert link["detection_method"] == "document_sha256"
    assert link["similarity_score"] == 100
    assert link["matched_fields"] == ["document_sha256"]
    # The first record remains unchanged and both records are retained.
    assert len(service.store.find_by_document_hash(first.verification.document_sha256)) == 2
    assert service.store.count() == 2


def test_duplicate_links_removed_when_record_purged(tmp_path):
    service = intelligence(tmp_path)
    first = service.process_bytes(signed_json_bytes(), "a.json", now=NOW, retention_days=1)
    second = service.process_bytes(signed_json_bytes(), "b.json", now=NOW + 10, retention_days=5)
    third = service.process_bytes(signed_json_bytes(), "c.json", now=NOW + 20, retention_days=1)
    # The second record links to the first; the third links to both earlier records.
    assert [l["reference_record_id"] for l in service.store.require_record(second.record_id)["duplicate_links"]] == [first.record_id]
    assert sorted(l["reference_record_id"] for l in service.store.require_record(third.record_id)["duplicate_links"]) == sorted(
        [first.record_id, second.record_id]
    )

    removed = service.store.purge_expired(now=NOW + 2 * DAY)
    assert removed == [first.record_id, third.record_id]
    assert service.store.get_record(first.record_id) is None
    assert service.store.get_record(third.record_id) is None
    remaining = service.store.require_record(second.record_id)
    assert remaining["duplicates"]["outcome"] == EXACT_DUPLICATE  # historical assessment retained
    assert remaining["duplicate_links"] == []  # link rows to purged records are removed
    assert service.store.count() == 1


def test_retention_purge_dry_run_and_indefinite(tmp_path):
    service = intelligence(tmp_path)
    kept = service.process_bytes(signed_json_bytes(), "keep.json", now=NOW)
    expires = service.process_bytes(
        signed_json_bytes(invoice_id="INV-2027-KEEP-2", description="Second invoice"), "expire.json", now=NOW, retention_days=2
    )
    assert kept.retain_until is None
    assert expires.retain_until == NOW + 2 * DAY

    assert service.store.purge_expired(now=NOW + 2 * DAY - 1, dry_run=True) == []
    assert service.store.purge_expired(now=NOW + 2 * DAY - 1) == []
    assert service.store.purge_expired(now=NOW + 2 * DAY, dry_run=True) == [expires.record_id]
    assert service.store.count() == 2  # dry run changed nothing
    assert service.store.purge_expired(now=NOW + 2 * DAY) == [expires.record_id]
    assert service.store.get_record(expires.record_id) is None
    assert service.store.require_record(kept.record_id)["retain_until"] is None
    assert service.store.purge_expired(now=NOW + 100 * 365 * DAY) == []  # indefinite record stays


def test_process_path_and_base_dir(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "invoice.json").write_bytes(signed_json_bytes())
    (tmp_path / "outside.json").write_bytes(signed_json_bytes(invoice_id="INV-OUTSIDE"))
    service = intelligence(tmp_path)

    result = service.process_path("invoice.json", base_dir=docs, now=NOW)
    assert result.invoice.invoice_id.value == "INV-2027-001"
    assert service.store.count() == 1
    with pytest.raises(DocumentIngestionError) as exc:
        service.process_path("../outside.json", base_dir=docs, now=NOW)
    assert exc.value.code == "path_traversal"
    assert service.store.count() == 1


def test_concurrent_ingestion_of_identical_document_serializes(tmp_path):
    db_path = tmp_path / "concurrent.sqlite3"
    data = signed_json_bytes()
    workers = 4

    def worker(index: int):
        service = InvoiceIntelligence(db_path)
        return service.process_bytes(data, f"invoice-{index}.json", now=NOW + index)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(worker, range(workers)))

    outcomes = [r.duplicates.outcome for r in results]
    assert outcomes.count(NO_DUPLICATE) == 1
    assert outcomes.count(EXACT_DUPLICATE) == workers - 1
    first = next(r for r in results if r.duplicates.outcome == NO_DUPLICATE)
    all_ids = sorted(r.record_id for r in results)
    assert all_ids == sorted(r.record_id for r in results if r.record_id)
    for result in results:
        if result is first:
            assert result.duplicates.matches == ()
            continue
        referenced = sorted(match.reference_record_id for match in result.duplicates.matches)
        # A duplicate observes every record committed before it (at least the first one).
        assert first.record_id in referenced
        assert result.record_id not in referenced
        assert set(referenced) <= set(all_ids)
        assert all(match.outcome == EXACT_DUPLICATE for match in result.duplicates.matches)
    # The last transaction to commit observed all three earlier records.
    assert max(len(r.duplicates.matches) for r in results) == workers - 1
    store = InvoiceStore(db_path)
    assert store.count() == workers
    # Every later-committed record links to all records it observed in earlier transactions.
    for record in store.list_records():
        links = sorted(link["reference_record_id"] for link in record["duplicate_links"])
        if record["record_id"] == first.record_id:
            assert links == []
        else:
            assert first.record_id in links
            assert len(links) >= 1
            assert all(link["outcome"] == EXACT_DUPLICATE for link in record["duplicate_links"])


def test_match_record_to_intent_updates_association_without_modifying_intent(tmp_path):
    service = intelligence(tmp_path)
    stored = service.process_document(json_document(), now=NOW)
    assert stored.match is None and stored.policy_context.match_outcome == "NOT_CHECKED"

    good_intent = make_intent()
    before = copy.deepcopy(good_intent)
    matched = service.match_record_to_intent(stored.record_id, good_intent, now=NOW + 1)
    assert good_intent == before
    assert matched.match is not None and matched.match.outcome == "MATCH"
    assert matched.risk.risk_level == "LOW" and matched.risk.recommended_action == "PROCEED_UNDER_TREASURY_POLICY"
    record = service.store.require_record(stored.record_id)
    assert record["intent_id"] == good_intent["intent_id"]
    assert record["match"]["outcome"] == "MATCH"
    assert record["updated_at"] == NOW + 1
    assert record["created_at"] == NOW
    assert record["risk"]["risk_score"] == matched.risk.risk_score

    bad_intent = make_intent(amount=999_999, recipient=OTHER_RECIPIENT)
    before_bad = copy.deepcopy(bad_intent)
    mismatched = service.match_record_to_intent(stored.record_id, bad_intent, now=NOW + 2)
    assert bad_intent == before_bad
    assert mismatched.match.outcome == "MISMATCH"
    assert {"AMOUNT_MISMATCH", "RECIPIENT_MISMATCH"} <= set(mismatched.risk.reason_codes)
    assert mismatched.risk.recommended_action == "BLOCK"
    record2 = service.store.require_record(stored.record_id)
    assert record2["intent_id"] == bad_intent["intent_id"]
    assert record2["match"]["outcome"] == "MISMATCH"
    assert record2["intent_hash"] != record["intent_hash"]


def test_link_intent_helper_and_missing_records(tmp_path):
    service = intelligence(tmp_path)
    stored = service.process_document(json_document(), now=NOW)
    linked = service.store.link_intent(stored.record_id, intent_id="pi_manual", intent_hash="ab" * 32, now=NOW + 3)
    assert linked["intent_id"] == "pi_manual" and linked["updated_at"] == NOW + 3
    with pytest.raises(InvoiceStoreError) as exc:
        service.store.link_intent("inv_missing", intent_id="x", intent_hash=None)
    assert exc.value.code == "record_not_found"
    with pytest.raises(InvoiceStoreError) as exc:
        service.store.require_record("inv_missing")
    assert exc.value.code == "record_not_found"
    with pytest.raises(InvoiceStoreError) as exc:
        service.match_record_to_intent("inv_missing", make_intent(), now=NOW)
    assert exc.value.code == "record_not_found"


def test_store_argument_and_integrity_errors(tmp_path):
    service = intelligence(tmp_path)
    stored = service.process_document(json_document(), now=NOW)
    store = service.store
    with pytest.raises(InvoiceStoreError):
        store.get_record("")
    with pytest.raises(InvoiceStoreError):
        store.list_records(limit=0)
    with pytest.raises(InvoiceStoreError):
        store.find_by_document_hash("")
    with pytest.raises(InvoiceStoreError):
        store.purge_expired(now=-1)
    with pytest.raises(InvoiceStoreError):
        store.purge_expired(now=NOW, dry_run="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        InvoiceIntelligence(tmp_path / "x.sqlite3", processing_version="")

    # Corrupt stored normalized JSON: loading the record must fail closed with a structured error.
    conn = sqlite3.connect(str(tmp_path / "invoices.sqlite3"))
    conn.execute("UPDATE invoice_records SET normalized_json = ? WHERE record_id = ?", ("not json", stored.record_id))
    conn.commit()
    conn.close()
    with pytest.raises(InvoiceStoreError) as exc:
        service.match_record_to_intent(stored.record_id, make_intent(), now=NOW)
    assert exc.value.code == "invoice_integrity_error"
    # A missing record simply returns None from the read helper.
    assert store.get_record("inv_missing") is None


def test_minimal_normalized_json_is_not_trusted_for_matching(tmp_path):
    service = intelligence(tmp_path)
    stored = service.process_document(json_document(), now=NOW)
    conn = sqlite3.connect(str(tmp_path / "invoices.sqlite3"))
    conn.execute(
        "UPDATE invoice_records SET normalized_json = ? WHERE record_id = ?",
        (json.dumps({"document_sha256": "x", "source_format": "json"}), stored.record_id),
    )
    conn.commit()
    conn.close()
    # Reconstruction accepts a minimal object only if it round-trips; here the fields are missing,
    # so the record is loaded with empty fields and the intent match is INCOMPLETE instead of trusting data.
    result = service.match_record_to_intent(stored.record_id, make_intent(), now=NOW)
    assert result.match.outcome == "INCOMPLETE"


def test_pipeline_input_validation(tmp_path):
    service = intelligence(tmp_path)
    with pytest.raises(TypeError):
        service.process_document("not a document", now=NOW)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        service.process_document(json_document(), now=-1)
    with pytest.raises(ValueError):
        service.process_document(json_document(), now=NOW, retention_days=0)
    with pytest.raises(ValueError):
        service.process_document(json_document(), now=NOW, retention_days=True)  # type: ignore[arg-type]
    with pytest.raises(InvoiceStoreError) as exc:
        service.process_document(json_document(), now=NOW, match_intent="not a dict")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_intent"
    with pytest.raises(InvoiceStoreError) as exc:
        service.process_document(json_document(), now=NOW, match_intent={"intent_id": 5})
    assert exc.value.code == "invalid_intent"
    with pytest.raises(ValueError):
        service.process_document(json_document(), now=NOW, store_source_text="yes")  # type: ignore[arg-type]
    assert service.store.count() == 0


def test_analyze_document_is_pure_and_matches_pipeline_result(tmp_path):
    service = intelligence(tmp_path)
    candidates = []
    analysis = analyze_document(
        json_document(), candidates=candidates, match_intent=make_intent(), now=NOW
    )
    assert analysis.verification.valid is True
    assert analysis.match.outcome == "MATCH"
    assert analysis.risk.risk_level == "LOW"
    assert analysis.invoice.invoice_id.value == "INV-2027-001"
    assert analysis.policy_context == analysis.risk.to_policy_context()
    output = analysis.to_dict()
    assert output["verification"]["status"] == "PASSED"
    assert output["invoice"]["invoice_id"]["value"] == "INV-2027-001"
    assert service.store.count() == 0  # analyze_document never persists

    persisted = service.process_document(json_document(), match_intent=make_intent(), now=NOW)
    assert persisted.verification.to_dict() == analysis.verification.to_dict()
    assert persisted.duplicates.to_dict() == analysis.duplicates.to_dict()
    assert persisted.risk.to_dict() == analysis.risk.to_dict()
    assert persisted.match.to_dict() == analysis.match.to_dict()

    with pytest.raises(TypeError):
        analyze_document("not a document", now=NOW)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        analyze_document(json_document(), now=-1)
    with pytest.raises(InvoiceStoreError):
        analyze_document(json_document(), match_intent=[], now=NOW)  # type: ignore[arg-type]


def test_candidate_from_stored_validates_shape():
    with pytest.raises(InvoiceStoreError):
        candidate_from_stored({"record_id": "r", "document_sha256": "x", "normalized": "nope"})
    record = {
        "record_id": "r",
        "document_sha256": "a" * 64,
        "normalized": {
            "invoice_id": {"value": "INV-1", "validation_status": "VALID"},
            "issuer_name": {"value": "Acme Ltd", "validation_status": "VALID"},
            "currency": {"value": "ZEC", "validation_status": "VALID"},
            "amount_minor": {"value": 20000, "validation_status": "VALID"},
            "issue_date": {"value": "2027-01-01", "validation_status": "VALID"},
            "description": {"value": "Test", "validation_status": "VALID"},
        },
    }
    candidate = candidate_from_stored(record)
    assert candidate.invoice_id_key == "INV-1"
    assert candidate.issuer_key == "acme ltd"
    assert candidate.fingerprint == "acme ltd inv 1 zec 20000 2027 01 01 test"


def test_unsigned_and_image_documents_are_persisted_with_findings(tmp_path):
    service = intelligence(tmp_path)
    unsigned = service.process_document(unsigned_json_document(), now=NOW)
    image = service.process_document(ingest_bytes(TINY_PNG, "scan.png"), now=NOW)
    assert unsigned.verification.valid is True and unsigned.risk.risk_score == 15  # unsigned + unknown issuer
    assert image.verification.valid is False
    assert image.document["format"] == "png" and image.document["text_extracted"] is False
    stored_image = service.store.require_record(image.record_id)
    assert stored_image["normalized"]["invoice_id"]["validation_status"] == "MISSING"
    assert [issue["code"] for issue in stored_image["normalized"]["parse_issues"]] == ["OCR_NOT_SUPPORTED"]
    assert service.store.count() == 2
