from __future__ import annotations

import json

from cipherus import cli
from cipherus.invoice_pipeline import InvoiceIntelligence
from invoice_fixtures import (
    ISSUER,
    NOW,
    OTHER_RECIPIENT,
    TINY_PNG,
    make_intent,
    signed_json_bytes,
    text_invoice,
)


def run(capsys, argv):
    code = cli.main(argv)
    return code, json.loads(capsys.readouterr().out)


def write(path, data):
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    return str(path)


def test_invoice_demo_command(capsys):
    code, payload = run(capsys, ["invoice-demo"])
    assert code == 0 and payload["ok"] is True
    cases = {item["case"]: item for item in payload["cases"]}
    assert cases["valid_signed_invoice_match"]["decision"] == "ALLOW"
    assert cases["valid_signed_invoice_match"]["risk_level"] == "LOW"
    assert cases["exact_duplicate_reingest"]["decision"] == "BLOCK"
    assert cases["exact_duplicate_reingest"]["duplicate_outcome"] == "EXACT_DUPLICATE"
    assert cases["recipient_mismatch"]["decision"] == "BLOCK"
    assert cases["recipient_mismatch"]["match_outcome"] == "MISMATCH"
    assert cases["likely_duplicate_extra_approvals"]["decision"] == "REQUIRE_APPROVAL"
    assert cases["likely_duplicate_extra_approvals"]["required_approvals"] == 2
    assert cases["expired_invoice"]["decision"] == "BLOCK"
    assert cases["image_no_ocr"]["decision"] == "BLOCK"
    assert "OCR_NOT_SUPPORTED" in cases["image_no_ocr"]["findings"]
    assert cases["financial_inconsistency"]["decision"] == "BLOCK"
    assert all(item["ok"] for item in payload["cases"])
    assert payload["storage"]["raw_document_bytes_stored"] is False
    assert payload["storage"]["source_text_stored"] is False
    assert payload["storage"]["records_persisted"] == len(payload["cases"])
    assert payload["policy_id"] == "cipherus-treasury" and payload["policy_version"] == 1
    assert len(payload["policy_hash"]) == 64


def test_invoice_inspect_text_json_and_image(tmp_path, capsys):
    text_file = write(tmp_path / "invoice.txt", text_invoice())
    code, payload = run(capsys, ["invoice", "inspect", text_file])
    assert code == 0 and payload["ok"] is True
    assert payload["document"]["format"] == "text"
    assert payload["document"]["filename"] == "invoice.txt"
    assert "extracted_text" not in payload["document"]
    assert payload["invoice"]["amount_minor"]["value"] == 20_000
    assert payload["invoice"]["amount_minor"]["source_location"] == "line 3"
    assert payload["invoice"]["invoice_id"]["value"] == "INV-2027-001"
    assert len(payload["invoice"]["document_sha256"]) == 64

    json_file = write(tmp_path / "invoice.json", signed_json_bytes())
    code, payload = run(capsys, ["invoice", "inspect", json_file])
    assert code == 0 and payload["ok"] is True
    assert payload["invoice"]["signature"]["status"] == "VALID"
    assert payload["invoice"]["amount_minor"]["value"] == 20_000

    image_file = write(tmp_path / "scan.png", TINY_PNG)
    code, payload = run(capsys, ["invoice", "inspect", image_file])
    assert code == 0 and payload["ok"] is True
    assert payload["document"]["format"] == "png"
    assert payload["document"]["text_extracted"] is False
    assert payload["invoice"]["amount_minor"]["value"] is None
    assert [issue["code"] for issue in payload["invoice"]["parse_issues"]] == ["OCR_NOT_SUPPORTED"]


def test_invoice_inspect_errors(tmp_path, capsys):
    bad = write(tmp_path / "malware.exe", b"hello")
    code, payload = run(capsys, ["invoice", "inspect", bad])
    assert code == 2 and payload["ok"] is False
    assert payload["error"]["code"] == "unsupported_format"

    code, payload = run(capsys, ["invoice", "inspect", str(tmp_path / "missing.txt")])
    assert code == 2 and payload["error"]["code"] == "file_not_found"

    broken_pdf = write(tmp_path / "broken.pdf", b"%PDF-1.4\nbroken")
    code, payload = run(capsys, ["invoice", "inspect", broken_pdf])
    assert code == 2 and payload["error"]["code"] == "malformed_pdf"


def test_invoice_verify_valid_expired_tampered_and_trusted(tmp_path, capsys):
    invoice_file = write(tmp_path / "invoice.json", signed_json_bytes())
    args = ["invoice", "verify", invoice_file, "--now", str(NOW)]
    code, payload = run(capsys, args)
    assert code == 0 and payload["ok"] is True
    assert payload["verification"]["status"] == "PASSED"
    assert payload["risk"]["risk_level"] == "LOW"
    assert payload["risk"]["risk_score"] == 10  # UNKNOWN_ISSUER without explicit trust context
    assert "UNKNOWN_ISSUER" in payload["risk"]["reason_codes"]
    assert payload["invoice"]["amount_minor"]["value"] == 20_000
    assert payload["policy_context"]["match_outcome"] == "NOT_CHECKED"

    code, payload = run(
        capsys,
        args
        + [
            "--trusted-issuer",
            "Acme Ltd",
            "--trusted-key",
            ISSUER.public_key_b64,
            "--expected-network",
            "zcash-testnet",
            "--expected-asset",
            "ZEC",
        ],
    )
    assert code == 0 and payload["risk"]["risk_score"] == 0 and payload["risk"]["reason_codes"] == []

    # Expired relative to --now: verification fails and the exit code is 1.
    code, payload = run(capsys, ["invoice", "verify", invoice_file, "--now", str(NOW + 40 * 86_400), "--trusted-issuer", "Acme Ltd"])
    assert code == 1 and payload["ok"] is False
    assert payload["verification"]["status"] == "FAILED"
    assert "EXPIRED_INVOICE" in payload["verification"]["reason_codes"]
    assert payload["risk"]["recommended_action"] == "BLOCK"

    tampered = json.loads(signed_json_bytes())
    tampered["amount"] = "0.0003"
    tampered_file = write(tmp_path / "tampered.json", json.dumps(tampered))
    code, payload = run(capsys, ["invoice", "verify", tampered_file, "--now", str(NOW)])
    assert code == 1 and "INVALID_SIGNATURE" in payload["verification"]["reason_codes"]
    assert payload["risk"]["risk_level"] == "CRITICAL"

    image_file = write(tmp_path / "scan.png", TINY_PNG)
    code, payload = run(capsys, ["invoice", "verify", image_file, "--now", str(NOW)])
    assert code == 1 and "OCR_NOT_SUPPORTED" in payload["verification"]["reason_codes"]
    assert payload["risk"]["recommended_action"] == "BLOCK"


def test_invoice_verify_with_intent_match_and_mismatch(tmp_path, capsys):
    invoice_file = write(tmp_path / "invoice.json", signed_json_bytes())
    intent = make_intent()
    intent_before = json.loads(json.dumps(intent))
    intent_file = write(tmp_path / "intent.json", json.dumps(intent))
    code, payload = run(
        capsys, ["invoice", "verify", invoice_file, "--intent", intent_file, "--now", str(NOW), "--trusted-issuer", "Acme Ltd"]
    )
    assert code == 0
    assert payload["match"]["outcome"] == "MATCH"
    assert payload["policy_context"]["match_outcome"] == "MATCH"
    assert payload["risk"]["risk_level"] == "LOW"
    # The intent file is never modified by invoice verification/matching.
    assert json.loads(open(intent_file, encoding="utf-8").read()) == intent_before

    bad_intent_file = write(tmp_path / "bad-intent.json", json.dumps(make_intent(amount=1, recipient=OTHER_RECIPIENT)))
    code, payload = run(
        capsys, ["invoice", "verify", invoice_file, "--intent", bad_intent_file, "--now", str(NOW), "--trusted-issuer", "Acme Ltd"]
    )
    assert code == 0  # verification of the invoice itself still passes
    assert payload["match"]["outcome"] == "MISMATCH"
    assert {"AMOUNT_MISMATCH", "RECIPIENT_MISMATCH"} <= set(payload["match"]["reason_codes"])
    assert payload["risk"]["recommended_action"] == "BLOCK"


def test_invoice_verify_with_duplicate_candidates_db(tmp_path, capsys):
    db = tmp_path / "invoices.sqlite3"
    service = InvoiceIntelligence(db, clock=lambda: NOW)
    stored = service.process_bytes(signed_json_bytes(), "first.json", now=NOW)
    invoice_file = write(tmp_path / "invoice.json", signed_json_bytes())

    code, payload = run(
        capsys, ["invoice", "verify", invoice_file, "--now", str(NOW), "--db", str(db), "--trusted-issuer", "Acme Ltd"]
    )
    assert code == 0
    assert payload["duplicates"]["outcome"] == "EXACT_DUPLICATE"
    assert payload["duplicates"]["matches"][0]["reference_record_id"] == stored.record_id
    assert payload["risk"]["risk_level"] == "CRITICAL"
    assert payload["risk"]["recommended_action"] == "BLOCK"
    assert "EXACT_DUPLICATE" in payload["risk"]["reason_codes"]
    # Verification with --db must not persist anything.
    assert service.store.count() == 1

    code, payload = run(
        capsys, ["invoice", "verify", invoice_file, "--now", str(NOW), "--db", str(tmp_path / "missing.sqlite3")]
    )
    assert code == 2 and payload["error"]["code"] == "db_not_found"

    bad_intent = write(tmp_path / "intent.txt", "not json")
    code, payload = run(capsys, ["invoice", "verify", invoice_file, "--intent", bad_intent, "--now", str(NOW)])
    assert code == 2 and payload["error"]["code"] == "invalid_intent"


def test_invoice_duplicates_command(tmp_path, capsys):
    db = tmp_path / "invoices.sqlite3"
    service = InvoiceIntelligence(db, clock=lambda: NOW)
    intent = make_intent()
    first = service.process_bytes(signed_json_bytes(), "first.json", now=NOW, match_intent=intent)
    second = service.process_bytes(signed_json_bytes(), "second.json", now=NOW + 5)

    code, payload = run(capsys, ["invoice", "duplicates", "INV-2027-001", "--db", str(db)])
    assert code == 0 and payload["ok"] is True
    assert payload["count"] == 2
    by_id = {item["record_id"]: item for item in payload["invoices"]}
    assert by_id[first.record_id]["duplicates"]["outcome"] == "NO_DUPLICATE"
    assert by_id[first.record_id]["intent_id"] == intent["intent_id"]
    assert by_id[second.record_id]["duplicates"]["outcome"] == "EXACT_DUPLICATE"
    assert by_id[second.record_id]["duplicate_links"][0]["reference_record_id"] == first.record_id
    assert by_id[second.record_id]["risk_level"] == "CRITICAL"
    assert by_id[second.record_id]["recommended_action"] == "BLOCK"

    # Lookup by record ID works as well.
    code, payload = run(capsys, ["invoice", "duplicates", second.record_id, "--db", str(db)])
    assert code == 0 and payload["count"] == 1
    assert payload["invoices"][0]["record_id"] == second.record_id

    code, payload = run(capsys, ["invoice", "duplicates", "INV-NOT-THERE", "--db", str(db)])
    assert code == 2 and payload["error"]["code"] == "record_not_found"

    code, payload = run(capsys, ["invoice", "duplicates", "INV-2027-001", "--db", str(tmp_path / "missing.sqlite3")])
    assert code == 2 and payload["error"]["code"] == "db_not_found"
