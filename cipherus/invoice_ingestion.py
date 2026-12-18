"""Safe ingestion of invoice / financial documents.

Supported inputs:

* PDF invoices — text is extracted with ``pypdf``; JavaScript, macros and
  embedded files are never executed. Encrypted PDFs are rejected.
* Plain-text invoices (UTF-8).
* Structured JSON invoices (UTF-8 JSON object).
* PNG / JPEG images — validated, hashed and recorded, but **no OCR** is
  performed. The parser reports that no fields could be extracted.

The original bytes are not stored in the returned document object; only the
SHA-256 hash, sanitized metadata and extracted text are kept. Persistence of
original files is intentionally separate (and disabled by default).
"""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pypdf import PdfReader

MAX_DOCUMENT_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_PDF_PAGES = 50

ALLOWED_EXTENSIONS: dict[str, str] = {
    ".pdf": "pdf",
    ".txt": "text",
    ".text": "text",
    ".json": "json",
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
}
SUPPORTED_FORMATS = ("pdf", "text", "json", "png", "jpeg")
_TEXT_FORMATS = ("text", "json")
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


class DocumentIngestionError(ValueError):
    """Structured ingestion failure with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class IngestedDocument:
    """Result of document ingestion; never contains the raw original bytes."""

    document_sha256: str
    filename: str
    format: str
    size_bytes: int
    declared_media_type: str | None
    extracted_text: str | None
    page_count: int | None = None
    notes: tuple[str, ...] = ()

    def to_metadata(self) -> dict[str, Any]:
        return {
            "document_sha256": self.document_sha256,
            "filename": self.filename,
            "format": self.format,
            "size_bytes": self.size_bytes,
            "declared_media_type": self.declared_media_type,
            "page_count": self.page_count,
            "text_extracted": bool(self.extracted_text and self.extracted_text.strip()),
            "notes": list(self.notes),
        }


def sanitize_filename(filename: str | None) -> str:
    """Return a safe basename; reject traversal components and control chars."""
    if filename is None:
        return "document"
    if not isinstance(filename, str):
        raise DocumentIngestionError("invalid_filename", "filename must be a string")
    if "\x00" in filename:
        raise DocumentIngestionError("invalid_filename", "filename contains a NUL byte")
    # Treat both separators as path separators regardless of host OS.
    parts = filename.replace("\\", "/").split("/")
    if any(part == ".." for part in parts):
        raise DocumentIngestionError("path_traversal", "path traversal in filename is not allowed")
    name = parts[-1].strip() if parts else ""
    if not name or name in (".", ".."):
        raise DocumentIngestionError("invalid_filename", "filename is empty")
    name = _UNSAFE_FILENAME_RE.sub("_", name)
    name = name.lstrip(".") or "document"
    if len(name) > 120:
        stem, dot, suffix = name.rpartition(".")
        name = (stem[: 120 - len(suffix) - 1] + dot + suffix) if dot else name[:120]
    return name


def _detect_format_from_content(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    return "text_or_json"


def _decode_text(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocumentIngestionError("invalid_encoding", "text documents must be valid UTF-8") from exc
    # Reject binary-looking text early; allow common whitespace controls only.
    bad_controls = sum(1 for ch in text if ord(ch) < 32 and ch not in "\n\r\t\f")
    if bad_controls:
        raise DocumentIngestionError("unsupported_format", "binary content is not a supported text document")
    return text


def _validate_png(data: bytes) -> tuple[int, int]:
    if len(data) < 8 + 25 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise DocumentIngestionError("malformed_image", "PNG signature or IHDR chunk is missing")
    length = int.from_bytes(data[8:12], "big")
    chunk_type = data[12:16]
    if chunk_type != b"IHDR" or length != 13:
        raise DocumentIngestionError("malformed_image", "PNG must start with a 13-byte IHDR chunk")
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    if width <= 0 or height <= 0 or width > 100_000 or height > 100_000:
        raise DocumentIngestionError("malformed_image", "PNG dimensions are invalid")
    # PNG must terminate with a zero-length IEND chunk and its fixed CRC.
    if not data.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"):
        raise DocumentIngestionError("malformed_image", "PNG IEND chunk is missing or truncated")
    return width, height


def _validate_jpeg(data: bytes) -> None:
    if len(data) < 4 or not data.startswith(b"\xff\xd8\xff"):
        raise DocumentIngestionError("malformed_image", "JPEG SOI marker is missing")
    if b"\xff\xd9" not in data[-64:]:
        raise DocumentIngestionError("malformed_image", "JPEG EOI marker is missing")


def _extract_pdf(data: bytes, *, max_pdf_pages: int) -> tuple[str, int, tuple[str, ...]]:
    try:
        reader = PdfReader(io.BytesIO(data))
    except Exception as exc:  # pypdf raises several exception types for malformed files
        raise DocumentIngestionError("malformed_pdf", f"could not parse PDF: {type(exc).__name__}") from exc
    try:
        if reader.is_encrypted:
            raise DocumentIngestionError("encrypted_pdf", "encrypted PDF invoices are not supported")
        pages = list(reader.pages)
        if len(pages) > max_pdf_pages:
            raise DocumentIngestionError(
                "pdf_too_many_pages", f"PDF has {len(pages)} pages; limit is {max_pdf_pages}"
            )
        parts: list[str] = []
        for page in pages:
            try:
                parts.append(page.extract_text() or "")
            except Exception as exc:
                raise DocumentIngestionError("malformed_pdf", "could not extract text from a PDF page") from exc
    except DocumentIngestionError:
        raise
    except Exception as exc:
        raise DocumentIngestionError("malformed_pdf", f"could not read PDF: {type(exc).__name__}") from exc
    text = "\n".join(parts)
    notes: tuple[str, ...] = () if text.strip() else ("no_extractable_text",)
    return text, len(pages), notes


def ingest_bytes(
    data: bytes,
    filename: str | None = None,
    *,
    declared_media_type: str | None = None,
    max_bytes: int = MAX_DOCUMENT_BYTES,
    max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
) -> IngestedDocument:
    """Validate, classify, hash and extract text from in-memory document bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise DocumentIngestionError("invalid_document", "document content must be bytes")
    if type(max_bytes) is not int or max_bytes < 1:
        raise DocumentIngestionError("invalid_limits", "max_bytes must be a positive integer")
    if type(max_pdf_pages) is not int or max_pdf_pages < 1:
        raise DocumentIngestionError("invalid_limits", "max_pdf_pages must be a positive integer")
    raw = bytes(data)
    if len(raw) == 0:
        raise DocumentIngestionError("empty_document", "document is empty")
    if len(raw) > max_bytes:
        raise DocumentIngestionError("document_too_large", f"document exceeds the {max_bytes}-byte limit")

    safe_name = sanitize_filename(filename)
    extension = Path(safe_name).suffix.lower()
    expected_format: str | None = None
    if extension:
        expected_format = ALLOWED_EXTENSIONS.get(extension)
        if expected_format is None:
            raise DocumentIngestionError("unsupported_format", f"unsupported file extension {extension!r}")

    detected = _detect_format_from_content(raw)
    if detected == "text_or_json":
        text = _decode_text(raw)
        if not text.strip():
            raise DocumentIngestionError("empty_document", "document contains no text")
        detected = "json" if text.lstrip().startswith(("{", "[")) else "text"
    else:
        text = None

    if expected_format is not None and expected_format != detected:
        if expected_format == "pdf":
            raise DocumentIngestionError("malformed_pdf", "file has a .pdf extension but no PDF header")
        if expected_format in ("png", "jpeg"):
            raise DocumentIngestionError("malformed_image", "file extension does not match image content")
        raise DocumentIngestionError(
            "format_mismatch", f"file extension indicates {expected_format}, content looks like {detected}"
        )
    if detected == "json" and text is None:
        raise DocumentIngestionError("format_mismatch", "JSON invoice must be UTF-8 text")

    page_count: int | None = None
    notes: tuple[str, ...] = ()
    extracted_text: str | None
    if detected == "pdf":
        extracted_text, page_count, notes = _extract_pdf(raw, max_pdf_pages=max_pdf_pages)
    elif detected == "png":
        width, height = _validate_png(raw)
        extracted_text = None
        notes = (f"image_dimensions:{width}x{height}", "ocr_not_performed")
    elif detected == "jpeg":
        _validate_jpeg(raw)
        extracted_text = None
        notes = ("ocr_not_performed",)
    elif detected in _TEXT_FORMATS:
        extracted_text = text
        if detected == "json":
            try:
                import json

                json.loads(extracted_text)
            except (json.JSONDecodeError, RecursionError):
                # Ingestion accepts JSON-looking text; the parser reports invalid_json with detail.
                # Excessively nested JSON raises RecursionError, which is a parser-level rejection.
                notes = ("json_parse_deferred_to_parser",)
    else:  # pragma: no cover - defensive
        raise DocumentIngestionError("unsupported_format", f"unsupported document format {detected!r}")

    return IngestedDocument(
        document_sha256=hashlib.sha256(raw).hexdigest(),
        filename=safe_name,
        format=detected,
        size_bytes=len(raw),
        declared_media_type=declared_media_type,
        extracted_text=extracted_text,
        page_count=page_count,
        notes=notes,
    )


def ingest_path(
    path: str | Path,
    *,
    base_dir: str | Path | None = None,
    max_bytes: int = MAX_DOCUMENT_BYTES,
    max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
    declared_media_type: str | None = None,
) -> IngestedDocument:
    """Safely read a document from disk.

    If ``base_dir`` is supplied, the resolved target must remain inside that
    directory (symlinks and ``..`` escapes are rejected). The original filename
    is never used as a filesystem destination.
    """
    if isinstance(path, str) and "\x00" in path:
        raise DocumentIngestionError("invalid_filename", "path contains a NUL byte")
    target = Path(path)
    try:
        if base_dir is not None:
            base = Path(base_dir).resolve()
            candidate = target if target.is_absolute() else base / target
            resolved = candidate.resolve()
            if resolved != base and base not in resolved.parents:
                raise DocumentIngestionError("path_traversal", "path escapes the configured document root")
        else:
            resolved = target.resolve()
    except DocumentIngestionError:
        raise
    except OSError as exc:
        raise DocumentIngestionError("file_not_found", f"cannot resolve path: {exc}") from exc
    if not resolved.exists():
        raise DocumentIngestionError("file_not_found", f"file not found: {resolved.name}")
    if not resolved.is_file():
        raise DocumentIngestionError("not_a_file", f"not a regular file: {resolved.name}")
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise DocumentIngestionError("file_read_error", f"cannot stat file: {exc}") from exc
    if size == 0:
        raise DocumentIngestionError("empty_document", "document is empty")
    if size > max_bytes:
        raise DocumentIngestionError("document_too_large", f"document exceeds the {max_bytes}-byte limit")
    try:
        data = resolved.read_bytes()
    except OSError as exc:
        raise DocumentIngestionError("file_read_error", f"cannot read file: {exc}") from exc
    return ingest_bytes(
        data,
        resolved.name,
        declared_media_type=declared_media_type,
        max_bytes=max_bytes,
        max_pdf_pages=max_pdf_pages,
    )
