"""Deterministic multi-level invoice duplicate detection.

Level 1 — exact document duplicate: equal SHA-256 document hash.
Level 2 — exact invoice duplicate: equal normalized issuer, invoice ID,
          currency and amount (even if the file bytes/formatting differ).
Level 3 — semantic similarity: deterministic normalized-text and identifier
          comparison (``difflib.SequenceMatcher``); no external model/LLM.

All potentially duplicate documents are retained and reported; duplicates are
never silently discarded.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from difflib import SequenceMatcher
from typing import Any, Iterable

from .invoice_parser import (
    NormalizedInvoice,
    build_invoice_fingerprint,
    invoice_id_key,
    issuer_key,
    normalize_text_for_fingerprint,
)

EXACT_DUPLICATE = "EXACT_DUPLICATE"
LIKELY_DUPLICATE = "LIKELY_DUPLICATE"
POSSIBLE_DUPLICATE = "POSSIBLE_DUPLICATE"
NO_DUPLICATE = "NO_DUPLICATE"

METHOD_DOCUMENT_HASH = "document_sha256"
METHOD_NORMALIZED_INVOICE_KEY = "normalized_invoice_key"
METHOD_SEMANTIC_SIMILARITY = "semantic_similarity"

_OUTCOME_RANK = {EXACT_DUPLICATE: 0, LIKELY_DUPLICATE: 1, POSSIBLE_DUPLICATE: 2}


@dataclass(frozen=True)
class InvoiceCandidate:
    """Stored invoice facts needed for duplicate comparison."""

    record_id: str
    document_sha256: str
    invoice_id: str | None
    invoice_id_key: str | None
    issuer_name: str | None
    issuer_key: str | None
    currency: str | None
    amount_minor: int | None
    issue_date: str | None
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "document_sha256": self.document_sha256,
            "invoice_id": self.invoice_id,
            "issuer_name": self.issuer_name,
            "currency": self.currency,
            "amount_minor": self.amount_minor,
            "issue_date": self.issue_date,
        }


@dataclass(frozen=True)
class DuplicateMatch:
    outcome: str
    reference_record_id: str
    reference_document_sha256: str
    reference_invoice_id: str | None
    matched_fields: tuple[str, ...]
    similarity_score: int  # 0..100 deterministic similarity score (not probability)
    detection_method: str
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reference_record_id": self.reference_record_id,
            "reference_document_sha256": self.reference_document_sha256,
            "reference_invoice_id": self.reference_invoice_id,
            "matched_fields": list(self.matched_fields),
            "similarity_score": self.similarity_score,
            "detection_method": self.detection_method,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class DuplicateResult:
    outcome: str
    matches: tuple[DuplicateMatch, ...]
    checked_candidates: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "matches": [match.to_dict() for match in self.matches],
            "checked_candidates": self.checked_candidates,
            "summary": self.summary,
        }


def candidate_from_invoice(invoice: NormalizedInvoice, record_id: str) -> InvoiceCandidate:
    return InvoiceCandidate(
        record_id=record_id,
        document_sha256=invoice.document_sha256,
        invoice_id=invoice.invoice_id_value,
        invoice_id_key=invoice_id_key(invoice.invoice_id_value),
        issuer_name=invoice.issuer_name_value,
        issuer_key=issuer_key(invoice.issuer_name_value),
        currency=invoice.currency_value,
        amount_minor=invoice.amount_minor_value,
        issue_date=invoice.issue_date_value,
        fingerprint=build_invoice_fingerprint(invoice),
    )


def _candidate_value(candidate: Any, name: str, default: Any = None) -> Any:
    if isinstance(candidate, dict):
        return candidate.get(name, default)
    return getattr(candidate, name, default)


def _norm_fingerprint(value: Any) -> str:
    return normalize_text_for_fingerprint(value) if isinstance(value, str) else ""


def _candidate_issuer_key(candidate: Any) -> str | None:
    key = _candidate_value(candidate, "issuer_key")
    if isinstance(key, str) and key:
        return key
    normalized = issuer_key(_candidate_value(candidate, "issuer_name"))
    return normalized


def _candidate_invoice_id_key(candidate: Any) -> str | None:
    key = _candidate_value(candidate, "invoice_id_key")
    if isinstance(key, str) and key:
        return key
    normalized = invoice_id_key(_candidate_value(candidate, "invoice_id"))
    return normalized


def _candidate_fingerprint(candidate: Any) -> str:
    fingerprint = _candidate_value(candidate, "fingerprint")
    if isinstance(fingerprint, str) and fingerprint:
        return fingerprint
    parts = [
        _candidate_value(candidate, "issuer_name") or "",
        _candidate_value(candidate, "invoice_id") or "",
        _candidate_value(candidate, "currency") or "",
        str(_candidate_value(candidate, "amount_minor") or ""),
        _candidate_value(candidate, "issue_date") or "",
    ]
    return normalize_text_for_fingerprint(" ".join(parts))


def _close_dates(first: str | None, second: str | None, max_days: int) -> bool:
    if not isinstance(first, str) or not isinstance(second, str):
        return False
    try:
        delta = abs((date.fromisoformat(first) - date.fromisoformat(second)).days)
    except ValueError:
        return False
    return delta <= max_days


def _ratio(left: str, right: str) -> float:
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right).ratio()


def detect_duplicates(
    invoice: NormalizedInvoice,
    candidates: Iterable[Any],
    *,
    exclude_record_id: str | None = None,
    max_issue_date_delta_days: int = 14,
) -> DuplicateResult:
    """Compare ``invoice`` against previously stored candidates."""
    if not isinstance(invoice, NormalizedInvoice):
        raise TypeError("invoice must be a NormalizedInvoice")
    if type(max_issue_date_delta_days) is not int or max_issue_date_delta_days < 0:
        raise ValueError("max_issue_date_delta_days must be a non-negative integer")
    candidate_list = [
        candidate
        for candidate in candidates
        if _candidate_value(candidate, "record_id") != exclude_record_id
    ]

    inv_id_key = invoice_id_key(invoice.invoice_id_value)
    inv_issuer_key = issuer_key(invoice.issuer_name_value)
    inv_currency = invoice.currency_value
    inv_amount = invoice.amount_minor_value
    inv_fingerprint = build_invoice_fingerprint(invoice)
    inv_issue_date = invoice.issue_date_value
    matches: list[DuplicateMatch] = []

    for candidate in candidate_list:
        record_id = str(_candidate_value(candidate, "record_id"))
        candidate_doc_hash = _candidate_value(candidate, "document_sha256")
        candidate_invoice_id = _candidate_value(candidate, "invoice_id")
        exact_doc = candidate_doc_hash == invoice.document_sha256
        exact_key = (
            inv_id_key is not None
            and inv_issuer_key is not None
            and inv_currency is not None
            and inv_amount is not None
            and _candidate_invoice_id_key(candidate) == inv_id_key
            and _candidate_issuer_key(candidate) == inv_issuer_key
            and _candidate_value(candidate, "currency") == inv_currency
            and _candidate_value(candidate, "amount_minor") == inv_amount
        )
        if exact_doc:
            matches.append(
                DuplicateMatch(
                    outcome=EXACT_DUPLICATE,
                    reference_record_id=record_id,
                    reference_document_sha256=str(candidate_doc_hash),
                    reference_invoice_id=candidate_invoice_id if isinstance(candidate_invoice_id, str) else None,
                    matched_fields=("document_sha256",),
                    similarity_score=100,
                    detection_method=METHOD_DOCUMENT_HASH,
                    explanation="identical document SHA-256 hash",
                )
            )
            continue
        if exact_key:
            matches.append(
                DuplicateMatch(
                    outcome=EXACT_DUPLICATE,
                    reference_record_id=record_id,
                    reference_document_sha256=str(candidate_doc_hash),
                    reference_invoice_id=candidate_invoice_id if isinstance(candidate_invoice_id, str) else None,
                    matched_fields=("issuer", "invoice_id", "currency", "amount_minor"),
                    similarity_score=100,
                    detection_method=METHOD_NORMALIZED_INVOICE_KEY,
                    explanation="same normalized issuer, invoice_id, currency and amount despite different document bytes",
                )
            )
            continue

        # Level 3: semantic similarity — requires core fields to be present.
        if not all(value is not None for value in (inv_id_key, inv_issuer_key, inv_currency, inv_amount, inv_issue_date)):
            continue
        cand_id_key = _candidate_invoice_id_key(candidate)
        cand_issuer_key = _candidate_issuer_key(candidate)
        cand_currency = _candidate_value(candidate, "currency")
        cand_amount = _candidate_value(candidate, "amount_minor")
        cand_issue_date = _candidate_value(candidate, "issue_date")
        cand_fingerprint = _candidate_fingerprint(candidate)
        if not cand_id_key or not cand_issuer_key or cand_currency is None or cand_amount is None:
            continue
        issuer_similarity = 1.0 if cand_issuer_key == inv_issuer_key else _ratio(inv_issuer_key, cand_issuer_key)
        id_similarity = _ratio(inv_id_key, cand_id_key)
        text_similarity = _ratio(inv_fingerprint, cand_fingerprint)
        currency_match = cand_currency == inv_currency
        amount_match = cand_amount == inv_amount
        date_close = _close_dates(inv_issue_date, cand_issue_date, max_issue_date_delta_days)
        score = int(
            round(
                20 * issuer_similarity
                + (10 if currency_match else 0)
                + (30 if amount_match else 0)
                + 20 * id_similarity
                + 10 * text_similarity
                + (10 if date_close else 0)
            )
        )
        score = max(0, min(100, score))
        core_ok = issuer_similarity >= 0.85 and currency_match and amount_match
        if not core_ok:
            continue
        likely = date_close and (id_similarity >= 0.90 or text_similarity >= 0.92) and score >= 85
        possible = (
            (id_similarity >= 0.80 and date_close)
            or (text_similarity >= 0.85 and date_close)
            or id_similarity >= 0.88
        )
        if not (likely or possible):
            continue
        outcome = LIKELY_DUPLICATE if likely else POSSIBLE_DUPLICATE
        matched_fields: list[str] = ["issuer", "currency", "amount_minor"]
        if id_similarity >= 0.80:
            matched_fields.append("invoice_id")
        if text_similarity >= 0.85:
            matched_fields.append("normalized_text")
        if date_close:
            matched_fields.append("issue_date")
        explanation = (
            f"semantic similarity score {score}/100: issuer={issuer_similarity:.2f}, "
            f"invoice_id={id_similarity:.2f}, text={text_similarity:.2f}, "
            f"currency_match={currency_match}, amount_match={amount_match}, date_close={date_close}"
        )
        matches.append(
            DuplicateMatch(
                outcome=outcome,
                reference_record_id=record_id,
                reference_document_sha256=str(candidate_doc_hash),
                reference_invoice_id=candidate_invoice_id if isinstance(candidate_invoice_id, str) else None,
                matched_fields=tuple(matched_fields),
                similarity_score=score,
                detection_method=METHOD_SEMANTIC_SIMILARITY,
                explanation=explanation,
            )
        )

    matches.sort(key=lambda match: (_OUTCOME_RANK.get(match.outcome, 9), -match.similarity_score, match.reference_record_id))
    if any(match.outcome == EXACT_DUPLICATE for match in matches):
        outcome = EXACT_DUPLICATE
    elif any(match.outcome == LIKELY_DUPLICATE for match in matches):
        outcome = LIKELY_DUPLICATE
    elif any(match.outcome == POSSIBLE_DUPLICATE for match in matches):
        outcome = POSSIBLE_DUPLICATE
    else:
        outcome = NO_DUPLICATE
    if matches:
        summary = f"{outcome}: {len(matches)} matching invoice(s); strongest method={matches[0].detection_method} score={matches[0].similarity_score}"
    else:
        summary = f"{NO_DUPLICATE}: no matching invoices among {len(candidate_list)} candidate(s)"
    return DuplicateResult(outcome=outcome, matches=tuple(matches), checked_candidates=len(candidate_list), summary=summary)


def duplicate_result_from_dict(data: dict[str, Any]) -> DuplicateResult:
    """Reconstruct a :class:`DuplicateResult` from its ``to_dict()`` form."""
    if not isinstance(data, dict):
        raise ValueError("stored duplicate result must be an object")
    matches: list[DuplicateMatch] = []
    for item in data.get("matches") or []:
        if not isinstance(item, dict):
            continue
        matched_fields = item.get("matched_fields") or []
        matches.append(
            DuplicateMatch(
                outcome=str(item.get("outcome", POSSIBLE_DUPLICATE)),
                reference_record_id=str(item.get("reference_record_id", "")),
                reference_document_sha256=str(item.get("reference_document_sha256", "")),
                reference_invoice_id=item.get("reference_invoice_id")
                if isinstance(item.get("reference_invoice_id"), str)
                else None,
                matched_fields=tuple(str(field) for field in matched_fields)
                if isinstance(matched_fields, (list, tuple))
                else (),
                similarity_score=int(item.get("similarity_score", 0)),
                detection_method=str(item.get("detection_method", METHOD_SEMANTIC_SIMILARITY)),
                explanation=str(item.get("explanation", "")),
            )
        )
    outcome = data.get("outcome") if isinstance(data.get("outcome"), str) else NO_DUPLICATE
    return DuplicateResult(
        outcome=outcome,
        matches=tuple(matches),
        checked_candidates=int(data.get("checked_candidates", 0)),
        summary=str(data.get("summary", "")),
    )
