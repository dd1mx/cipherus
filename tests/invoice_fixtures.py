"""Shared fixtures for Milestone 004 invoice tests (not a test module)."""

from __future__ import annotations

import base64
import copy
import json

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import sign_json_invoice
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent

NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
TAZ = 100_000_000
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
OTHER_RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
ISSUER = IssuerKeyPair.from_private_bytes(bytes([1]) * 32)
TREASURY = IssuerKeyPair.from_private_bytes(bytes([11]) * 32)

# Minimal valid 1x1 PNG (signature, IHDR, IDAT, IEND).
TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082"
)
# Minimal byte sequence accepted by the JPEG ingestion validator (SOI ... EOI).
TINY_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_payload(**overrides):
    payload = {
        "invoice_id": "INV-2027-001",
        "issuer_name": "Acme Ltd",
        "amount": "0.0002",
        "currency": "ZEC",
        "issue_date": "2027-01-01",
        "due_date": "2027-01-31",
        "payment_destination": RECIPIENT,
        "network": "zcash-testnet",
        "description": "Milestone 004 demo",
        "subtotal": "0.00019",
        "tax": "0.00001",
        "line_items": [{"description": "Consulting", "amount": "0.00019"}],
    }
    payload.update(overrides)
    return payload


def signed_json_bytes(issuer=ISSUER, **overrides) -> bytes:
    return json.dumps(sign_json_invoice(make_payload(**overrides), issuer)).encode("utf-8")


def json_document(issuer=ISSUER, filename="invoice.json", **overrides):
    return ingest_bytes(signed_json_bytes(issuer, **overrides), filename)


def unsigned_json_document(**overrides):
    return ingest_bytes(json.dumps(make_payload(**overrides)).encode("utf-8"), "invoice.json")


def text_invoice(**overrides) -> str:
    values = {
        "invoice_id": "INV-2027-001",
        "issuer": "Acme Ltd",
        "amount": "0.0002 ZEC",
        "subtotal": "0.00019 ZEC",
        "tax": "0.00001 ZEC",
        "issue_date": "2027-01-01",
        "due_date": "2027-01-31",
        "network": "zcash-testnet",
        "address": RECIPIENT,
        "description": "Milestone 004 demo",
        "item": "Consulting | 0.00019 ZEC",
    }
    values.update(overrides)
    lines = [
        f"Invoice ID: {values['invoice_id']}",
        f"Issuer: {values['issuer']}",
        f"Amount: {values['amount']}",
    ]
    if values.get("subtotal") is not None:
        lines.append(f"Subtotal: {values['subtotal']}")
    if values.get("tax") is not None:
        lines.append(f"Tax: {values['tax']}")
    lines += [
        f"Issue Date: {values['issue_date']}",
        f"Due Date: {values['due_date']}",
        f"Network: {values['network']}",
        f"Payment Address: {values['address']}",
        f"Description: {values['description']}",
    ]
    if values.get("item") is not None:
        lines.append(f"Item: {values['item']}")
    return "\n".join(lines) + "\n"


def text_document(**overrides):
    return ingest_bytes(text_invoice(**overrides).encode("utf-8"), "invoice.txt")


def make_text_pdf(lines, pages: int = 1) -> bytes:
    """Build a small valid PDF (Helvetica text) with a correct xref table."""
    objects: list[bytes | None] = []

    def add(obj):
        objects.append(obj)
        return len(objects)

    catalog = add(None)
    pages_obj = add(None)
    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids = []
    chunks = [lines[i::pages] for i in range(pages)] if pages > 1 else [lines]
    for chunk in chunks:
        ops = ["BT", "/F1 11 Tf", "40 780 Td", "14 TL"]
        for line in chunk:
            esc = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            ops.append(f"({esc}) Tj T*")
        ops.append("ET")
        stream = "\n".join(ops).encode("latin-1")
        content = add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        page = add(
            f"<< /Type /Page /Parent {pages_obj} 0 R /MediaBox [0 0 595 842] /Contents {content} 0 R "
            f"/Resources << /Font << /F1 {font} 0 R >> >> >>".encode()
        )
        page_ids.append(page)
    objects[catalog - 1] = f"<< /Type /Catalog /Pages {pages_obj} 0 R >>".encode()
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_obj - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    ).encode()
    return bytes(out)


def pdf_document(**overrides):
    values = {
        "invoice_id": "INV-2027-001",
        "issuer": "Acme Ltd",
        "amount": "0.0002 ZEC",
        "subtotal": "0.00019 ZEC",
        "tax": "0.00001 ZEC",
        "issue_date": "2027-01-01",
        "due_date": "2027-01-31",
        "network": "zcash-testnet",
        "address": RECIPIENT,
        "description": "Milestone 004 demo",
        "item": "Consulting | 0.00019 ZEC",
    }
    values.update(overrides)
    lines = [
        f"Invoice ID: {values['invoice_id']}",
        f"Issuer: {values['issuer']}",
        f"Amount: {values['amount']}",
        f"Subtotal: {values['subtotal']}",
        f"Tax: {values['tax']}",
        f"Issue Date: {values['issue_date']}",
        f"Due Date: {values['due_date']}",
        f"Network: {values['network']}",
        f"Payment Address: {values['address']}",
        f"Description: {values['description']}",
        f"Item: {values['item']}",
    ]
    return ingest_bytes(make_text_pdf(lines), "invoice.pdf")


def make_intent(
    issuer=ISSUER,
    *,
    invoice_id="INV-2027-001",
    recipient=RECIPIENT,
    amount=20_000,
    purpose="Milestone 004 demo",
    now=NOW,
    ttl=86_400,
):
    return create_payment_intent(
        issuer,
        recipient_address=recipient,
        amount=amount,
        invoice_id=invoice_id,
        purpose=purpose,
        now=now,
        ttl_seconds=ttl,
    )


def snapshot(value):
    return copy.deepcopy(value)
