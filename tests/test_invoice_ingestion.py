from __future__ import annotations

import hashlib
import io

import pytest
from pypdf import PdfWriter

from cipherus.invoice_ingestion import (
    DocumentIngestionError,
    ingest_bytes,
    ingest_path,
    sanitize_filename,
)
from invoice_fixtures import TINY_JPEG, TINY_PNG, make_text_pdf


def test_ingest_text_hashes_and_never_keeps_raw_bytes():
    data = "Invoice ID: INV-1\nIssuer: Acme\n".encode("utf-8")
    doc = ingest_bytes(data, "subdir/invoice.txt")
    assert doc.format == "text"
    assert doc.filename == "invoice.txt"
    assert doc.document_sha256 == hashlib.sha256(data).hexdigest()
    assert doc.size_bytes == len(data)
    assert doc.extracted_text == data.decode("utf-8")
    assert doc.page_count is None
    meta = doc.to_metadata()
    assert meta["text_extracted"] is True
    assert "extracted_text" not in meta
    # The dataclass has no field carrying raw document bytes.
    assert not any("bytes" in name and name != "size_bytes" for name in doc.__dataclass_fields__)


def test_ingest_json_detected_by_content_and_extension():
    doc = ingest_bytes(b'{"invoice_id": "INV-1"}', "invoice.json")
    assert doc.format == "json"
    assert doc.extracted_text == '{"invoice_id": "INV-1"}'
    # JSON-looking text without an extension is still classified as JSON.
    doc2 = ingest_bytes(b'{"invoice_id": "INV-1"}', None)
    assert doc2.format == "json"
    assert doc2.filename == "document"


def test_ingest_empty_and_whitespace_documents_are_rejected():
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"", "invoice.txt")
    assert exc.value.code == "empty_document"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"   \n\t ", "invoice.txt")
    assert exc.value.code == "empty_document"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(None, "invoice.txt")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_document"


def test_ingest_size_limit():
    data = b"a" * 100
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(data, "invoice.txt", max_bytes=99)
    assert exc.value.code == "document_too_large"
    assert ingest_bytes(data, "invoice.txt", max_bytes=100).size_bytes == 100
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(data, "invoice.txt", max_bytes=0)
    assert exc.value.code == "invalid_limits"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(data, "invoice.txt", max_pdf_pages=0)
    assert exc.value.code == "invalid_limits"


def test_ingest_rejects_unsupported_extension_and_format_mismatch():
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"hello", "malware.exe")
    assert exc.value.code == "unsupported_format"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"%PDF-1.4 looks like pdf", "invoice.txt")
    assert exc.value.code == "format_mismatch"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"plain text", "invoice.pdf")
    assert exc.value.code == "malformed_pdf"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(TINY_PNG, "invoice.jpg")
    assert exc.value.code == "malformed_image"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"plain text", "invoice.png")
    assert exc.value.code == "malformed_image"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(TINY_PNG, "invoice.txt")
    assert exc.value.code == "format_mismatch"


def test_ingest_rejects_binary_content_and_invalid_utf8():
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"hello\x00world", "invoice.txt")
    assert exc.value.code == "unsupported_format"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"\xff\xfe\xfa", "invoice.txt")
    assert exc.value.code == "invalid_encoding"


def test_sanitize_filename_and_path_traversal():
    with pytest.raises(DocumentIngestionError) as exc:
        sanitize_filename("../../etc/passwd")
    assert exc.value.code == "path_traversal"
    assert sanitize_filename("C:\\temp\\invoice.pdf") == "invoice.pdf"
    with pytest.raises(DocumentIngestionError) as exc:
        sanitize_filename("../invoice.pdf")
    assert exc.value.code == "path_traversal"
    with pytest.raises(DocumentIngestionError) as exc:
        sanitize_filename("..\\invoice.pdf")
    assert exc.value.code == "path_traversal"
    with pytest.raises(DocumentIngestionError) as exc:
        sanitize_filename("invoice\x00.txt")
    assert exc.value.code == "invalid_filename"
    with pytest.raises(DocumentIngestionError) as exc:
        sanitize_filename("")
    assert exc.value.code == "invalid_filename"
    with pytest.raises(DocumentIngestionError) as exc:
        sanitize_filename(123)  # type: ignore[arg-type]
    assert exc.value.code == "invalid_filename"
    # Unsafe characters are replaced; leading dots are stripped.
    assert sanitize_filename("..hidden<name>.txt") == "hidden_name_.txt"
    assert len(sanitize_filename("a" * 300 + ".txt")) <= 120


def test_ingest_path_and_base_dir_escape(tmp_path):
    root = tmp_path / "docs"
    root.mkdir()
    (root / "invoice.txt").write_text("Invoice ID: INV-1\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    doc = ingest_path("invoice.txt", base_dir=root)
    assert doc.format == "text" and doc.filename == "invoice.txt"
    doc2 = ingest_path(root / "invoice.txt", base_dir=root)
    assert doc2.document_sha256 == doc.document_sha256

    with pytest.raises(DocumentIngestionError) as exc:
        ingest_path("../outside.txt", base_dir=root)
    assert exc.value.code == "path_traversal"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_path(outside, base_dir=root)
    assert exc.value.code == "path_traversal"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_path("missing.txt", base_dir=root)
    assert exc.value.code == "file_not_found"
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_path(root, base_dir=root)
    assert exc.value.code == "not_a_file"
    (root / "empty.txt").write_bytes(b"")
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_path("empty.txt", base_dir=root)
    assert exc.value.code == "empty_document"
    (root / "big.txt").write_bytes(b"a" * 50)
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_path("big.txt", base_dir=root, max_bytes=10)
    assert exc.value.code == "document_too_large"


def test_png_validated_hashed_and_marked_no_ocr():
    doc = ingest_bytes(TINY_PNG, "scan.png")
    assert doc.format == "png"
    assert doc.extracted_text is None
    assert doc.document_sha256 == hashlib.sha256(TINY_PNG).hexdigest()
    assert "ocr_not_performed" in doc.notes
    assert "image_dimensions:1x1" in doc.notes
    assert doc.to_metadata()["text_extracted"] is False

    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(TINY_PNG[:-4], "scan.png")
    assert exc.value.code == "malformed_image"
    bad_dims = bytearray(TINY_PNG)
    bad_dims[16:20] = (0).to_bytes(4, "big")
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(bytes(bad_dims), "scan.png")
    assert exc.value.code == "malformed_image"


def test_jpeg_validated_hashed_and_marked_no_ocr():
    doc = ingest_bytes(TINY_JPEG, "scan.jpeg")
    assert doc.format == "jpeg"
    assert doc.extracted_text is None
    assert "ocr_not_performed" in doc.notes
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"\xff\xd8\xff\xe0broken", "scan.jpg")
    assert exc.value.code == "malformed_image"


def test_pdf_text_extraction_and_page_limit():
    pdf = make_text_pdf(["Invoice ID: INV-PDF-1", "Amount: 0.0002 ZEC"])
    doc = ingest_bytes(pdf, "invoice.pdf")
    assert doc.format == "pdf"
    assert doc.page_count == 1
    assert "INV-PDF-1" in (doc.extracted_text or "")
    assert "0.0002 ZEC" in (doc.extracted_text or "")
    assert doc.notes == ()

    two_pages = make_text_pdf(["Page one line"], pages=2)
    doc2 = ingest_bytes(two_pages, "two.pdf")
    assert doc2.page_count == 2
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(two_pages, "two.pdf", max_pdf_pages=1)
    assert exc.value.code == "pdf_too_many_pages"


def test_pdf_without_text_and_malformed_and_encrypted():
    blank = make_text_pdf([])
    doc = ingest_bytes(blank, "blank.pdf")
    assert doc.page_count == 1
    assert "no_extractable_text" in doc.notes
    assert doc.to_metadata()["text_extracted"] is False

    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(b"%PDF-1.4\nnot really a pdf", "broken.pdf")
    assert exc.value.code == "malformed_pdf"

    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("password")
    buffer = io.BytesIO()
    writer.write(buffer)
    with pytest.raises(DocumentIngestionError) as exc:
        ingest_bytes(buffer.getvalue(), "encrypted.pdf")
    assert exc.value.code == "encrypted_pdf"
