"""Invoice Intelligence pipeline: ingest → parse → verify → duplicates → risk → persist.

The pipeline never broadcasts payments, never modifies Payment Intents and
never calls external services. All processing is deterministic given the
document bytes, stored candidate set, supplied context and clock value.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .invoice_duplicates import (
    DuplicateResult,
    InvoiceCandidate,
    detect_duplicates,
    duplicate_result_from_dict,
)
from .invoice_ingestion import (
    DEFAULT_MAX_PDF_PAGES,
    MAX_DOCUMENT_BYTES,
    IngestedDocument,
    ingest_bytes,
    ingest_path,
)
from .invoice_matching import (
    InvoiceMatchResult,
    match_invoice_to_intent,
)
from .invoice_parser import (
    InvoiceParseError,
    NormalizedInvoice,
    normalized_invoice_from_dict,
    parse_invoice,
)
from .invoice_risk import RiskAssessment, RiskContext, assess_invoice
from .invoice_store import (
    PROCESSING_VERSION,
    InvoiceStore,
    InvoiceStoreError,
    strip_source_text,
)
from .invoice_verification import (
    InvoiceVerificationResult,
    verify_invoice,
    verification_result_from_dict,
)
from .payment_intent import SUPPORTED_NETWORK, canonical_payload_bytes
from .policies import InvoicePolicyContext


@dataclass(frozen=True)
class InvoiceAnalysis:
    """Complete non-persisted analysis of one ingested document."""

    invoice: NormalizedInvoice
    verification: InvoiceVerificationResult
    duplicates: DuplicateResult
    match: InvoiceMatchResult | None
    risk: RiskAssessment
    policy_context: InvoicePolicyContext

    def to_dict(self, *, include_invoice: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "verification": self.verification.to_dict(),
            "duplicates": self.duplicates.to_dict(),
            "match": self.match.to_dict() if self.match is not None else None,
            "risk": self.risk.to_dict(),
            "policy_context": {
                "risk_level": self.risk.risk_level,
                "risk_score": self.risk.risk_score,
                "verification_passed": self.verification.valid,
                "reason_codes": list(self.risk.reason_codes),
                "duplicate_outcome": self.duplicates.outcome,
                "match_outcome": self.match.outcome if self.match is not None else "NOT_CHECKED",
            },
        }
        if include_invoice:
            result["invoice"] = self.invoice.to_dict()
        return result


@dataclass(frozen=True)
class InvoiceProcessingResult:
    """Result of a persisted invoice assessment."""

    record_id: str
    document: dict[str, Any]
    invoice: NormalizedInvoice
    verification: InvoiceVerificationResult
    duplicates: DuplicateResult
    match: InvoiceMatchResult | None
    risk: RiskAssessment
    policy_context: InvoicePolicyContext
    created_at: int
    retain_until: int | None
    parser_version: str
    processing_version: str = PROCESSING_VERSION
    source_text_stored: bool = False

    def to_dict(self, *, include_invoice: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "record_id": self.record_id,
            "document": self.document,
            "verification": self.verification.to_dict(),
            "duplicates": self.duplicates.to_dict(),
            "match": self.match.to_dict() if self.match is not None else None,
            "risk": self.risk.to_dict(),
            "policy_context": {
                "risk_level": self.risk.risk_level,
                "risk_score": self.risk.risk_score,
                "verification_passed": self.verification.valid,
                "reason_codes": list(self.risk.reason_codes),
                "duplicate_outcome": self.duplicates.outcome,
                "match_outcome": self.match.outcome if self.match is not None else "NOT_CHECKED",
            },
            "created_at": self.created_at,
            "retain_until": self.retain_until,
            "parser_version": self.parser_version,
            "processing_version": self.processing_version,
            "source_text_stored": self.source_text_stored,
        }
        if include_invoice:
            result["invoice"] = self.invoice.to_dict()
        return result


def _intent_hash(intent: dict[str, Any] | None) -> str | None:
    if intent is None:
        return None
    try:
        canonical = canonical_payload_bytes(intent)
    except Exception:
        import json

        try:
            canonical = json.dumps(
                intent, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise InvoiceStoreError("invalid_intent", f"intent cannot be canonicalized: {exc}") from exc
    return hashlib.sha256(canonical).hexdigest()


def _validate_optional_intent(intent: Any) -> dict[str, Any] | None:
    if intent is None:
        return None
    if not isinstance(intent, dict):
        raise InvoiceStoreError("invalid_intent", "intent must be a dict or None")
    intent_id = intent.get("intent_id")
    if intent_id is not None and not isinstance(intent_id, str):
        raise InvoiceStoreError("invalid_intent", "intent_id must be a string")
    return intent


def analyze_document(
    document: IngestedDocument,
    *,
    candidates: tuple[InvoiceCandidate, ...] | list[InvoiceCandidate] = (),
    match_intent: dict[str, Any] | None = None,
    now: int | None = None,
    expected_network: str | None = None,
    expected_asset: str | None = None,
    expected_document_hash: str | None = None,
    trusted_issuer_keys: tuple[str, ...] | list[str] | None = None,
    issuer_public_key: str | None = None,
    risk_context: RiskContext | None = None,
) -> InvoiceAnalysis:
    """Run the pure analysis chain without any persistence."""
    if not isinstance(document, IngestedDocument):
        raise TypeError("document must be an IngestedDocument")
    current = int(time.time()) if now is None else now
    if type(current) is not int or current < 0:
        raise ValueError("now must be a non-negative integer Unix timestamp")
    intent = _validate_optional_intent(match_intent)

    invoice = parse_invoice(document)
    duplicates = detect_duplicates(invoice, candidates)
    verification = verify_invoice(
        invoice,
        expected_network=expected_network,
        expected_asset=expected_asset,
        now=current,
        expected_document_hash=expected_document_hash,
        trusted_issuer_keys=trusted_issuer_keys,
        issuer_public_key=issuer_public_key,
    )
    match = match_invoice_to_intent(invoice, intent, now=current) if intent is not None else None
    risk = assess_invoice(invoice, verification, duplicates, match, context=risk_context, now=current)
    return InvoiceAnalysis(
        invoice=invoice,
        verification=verification,
        duplicates=duplicates,
        match=match,
        risk=risk,
        policy_context=risk.to_policy_context(),
    )


class InvoiceIntelligence:
    """Stateful Invoice Intelligence service backed by :class:`InvoiceStore`."""

    def __init__(
        self,
        store: InvoiceStore | str | Path,
        *,
        clock: Callable[[], int] | None = None,
        processing_version: str = PROCESSING_VERSION,
    ):
        self.store = store if isinstance(store, InvoiceStore) else InvoiceStore(store)
        self._clock = clock or (lambda: int(time.time()))
        if not isinstance(processing_version, str) or not processing_version:
            raise ValueError("processing_version must be a non-empty string")
        self.processing_version = processing_version

    def _now(self, now: int | None) -> int:
        current = self._clock() if now is None else now
        if type(current) is not int or current < 0:
            raise ValueError("now must be a non-negative integer Unix timestamp")
        return current

    @staticmethod
    def _retain_until(retention_days: int | None, current: int) -> int | None:
        if retention_days is None:
            return None
        if type(retention_days) is not int or retention_days < 1:
            raise ValueError("retention_days must be None or a positive integer")
        return current + retention_days * 86400

    def process_document(
        self,
        document: IngestedDocument,
        *,
        now: int | None = None,
        expected_network: str | None = SUPPORTED_NETWORK,
        expected_asset: str | None = "ZEC",
        expected_document_hash: str | None = None,
        trusted_issuer_keys: tuple[str, ...] | list[str] | None = None,
        issuer_public_key: str | None = None,
        match_intent: dict[str, Any] | None = None,
        risk_context: RiskContext | None = None,
        retention_days: int | None = None,
        store_source_text: bool = False,
    ) -> InvoiceProcessingResult:
        """Analyze and atomically persist one ingested document.

        Duplicate detection, verification, risk scoring and the database insert
        all happen inside one ``BEGIN IMMEDIATE`` transaction, so concurrent
        ingestion of identical documents is serialized: the first is stored,
        every later one sees it and is classified as ``EXACT_DUPLICATE``.
        """
        if not isinstance(document, IngestedDocument):
            raise TypeError("document must be an IngestedDocument")
        if not isinstance(store_source_text, bool):
            raise ValueError("store_source_text must be boolean")
        intent = _validate_optional_intent(match_intent)
        intent_hash = _intent_hash(intent)
        current = self._now(now)
        retain_until = self._retain_until(retention_days, current)
        # Parse once before opening the write transaction (pure CPU work).
        invoice = parse_invoice(document)

        with self.store.atomic() as conn:
            candidates = self.store.list_candidates_conn(conn)
            duplicates = detect_duplicates(invoice, candidates)
            verification = verify_invoice(
                invoice,
                expected_network=expected_network,
                expected_asset=expected_asset,
                now=current,
                expected_document_hash=expected_document_hash,
                trusted_issuer_keys=trusted_issuer_keys,
                issuer_public_key=issuer_public_key,
            )
            match = match_invoice_to_intent(invoice, intent, now=current) if intent is not None else None
            risk = assess_invoice(invoice, verification, duplicates, match, context=risk_context, now=current)
            policy_context = risk.to_policy_context()

            normalized_dict = invoice.to_dict()
            if not store_source_text:
                normalized_dict = strip_source_text(normalized_dict)
            record_id = self.store.new_record_id()
            self.store.insert_assessment_conn(
                conn,
                record_id=record_id,
                document_sha256=document.document_sha256,
                source_format=document.format,
                filename=document.filename,
                size_bytes=document.size_bytes,
                page_count=document.page_count,
                metadata=document.to_metadata(),
                normalized=normalized_dict,
                verification=verification.to_dict(),
                duplicates=duplicates.to_dict(),
                risk=risk.to_dict(),
                match=match.to_dict() if match is not None else None,
                intent_id=intent.get("intent_id") if intent is not None else None,
                intent_hash=intent_hash,
                parser_version=invoice.parser_version,
                processing_version=self.processing_version,
                created_at=current,
                retain_until=retain_until,
                source_text_stored=store_source_text,
            )

        return InvoiceProcessingResult(
            record_id=record_id,
            document=document.to_metadata(),
            invoice=invoice,
            verification=verification,
            duplicates=duplicates,
            match=match,
            risk=risk,
            policy_context=policy_context,
            created_at=current,
            retain_until=retain_until,
            parser_version=invoice.parser_version,
            processing_version=self.processing_version,
            source_text_stored=store_source_text,
        )

    def process_path(
        self,
        path: str | Path,
        *,
        base_dir: str | Path | None = None,
        max_bytes: int = MAX_DOCUMENT_BYTES,
        max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
        **kwargs: Any,
    ) -> InvoiceProcessingResult:
        """Ingest a file from disk and process it."""
        document = ingest_path(
            path,
            base_dir=base_dir,
            max_bytes=max_bytes,
            max_pdf_pages=max_pdf_pages,
        )
        return self.process_document(document, **kwargs)

    def process_bytes(
        self,
        data: bytes,
        filename: str | None = None,
        *,
        max_bytes: int = MAX_DOCUMENT_BYTES,
        max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
        **kwargs: Any,
    ) -> InvoiceProcessingResult:
        document = ingest_bytes(data, filename, max_bytes=max_bytes, max_pdf_pages=max_pdf_pages)
        return self.process_document(document, **kwargs)

    def match_record_to_intent(
        self,
        record_id: str,
        intent: dict[str, Any],
        *,
        now: int | None = None,
        risk_context: RiskContext | None = None,
    ) -> InvoiceProcessingResult:
        """Match an already stored invoice record against a Payment Intent.

        Recomputes risk with the match outcome and persists the association.
        The Payment Intent itself is never modified.
        """
        intent_obj = _validate_optional_intent(intent)
        assert intent_obj is not None
        intent_hash = _intent_hash(intent_obj)
        current = self._now(now)
        with self.store.atomic() as conn:
            record = self.store.get_record_conn(conn, record_id)
            if record is None:
                raise InvoiceStoreError("record_not_found", f"invoice record {record_id!r} not found")
            try:
                invoice = normalized_invoice_from_dict(record["normalized"])
                verification = verification_result_from_dict(record["verification"])
                duplicates = duplicate_result_from_dict(record["duplicates"])
            except (InvoiceParseError, ValueError, KeyError, TypeError) as exc:
                raise InvoiceStoreError("invoice_integrity_error", f"stored invoice record is invalid: {exc}") from exc
            match = match_invoice_to_intent(invoice, intent_obj, now=current)
            risk = assess_invoice(invoice, verification, duplicates, match, context=risk_context, now=current)
            policy_context = risk.to_policy_context()
            self.store.update_assessment_conn(
                conn,
                record_id,
                risk=risk.to_dict(),
                match=match.to_dict(),
                intent_id=intent_obj.get("intent_id"),
                intent_hash=intent_hash,
                updated_at=current,
            )
        return InvoiceProcessingResult(
            record_id=record_id,
            document={
                "document_sha256": record["document_sha256"],
                "filename": record["filename"],
                "format": record["source_format"],
                "size_bytes": record["size_bytes"],
                "page_count": record["page_count"],
                "declared_media_type": (record.get("metadata") or {}).get("declared_media_type"),
                "text_extracted": (record.get("metadata") or {}).get("text_extracted", False),
                "notes": (record.get("metadata") or {}).get("notes", []),
            },
            invoice=invoice,
            verification=verification,
            duplicates=duplicates,
            match=match,
            risk=risk,
            policy_context=policy_context,
            created_at=record["created_at"],
            retain_until=record["retain_until"],
            parser_version=record["parser_version"],
            processing_version=record["processing_version"],
            source_text_stored=bool(record["source_text_stored"]),
        )
