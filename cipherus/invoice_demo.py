"""Offline deterministic showcase for Milestone 004 — Invoice Intelligence Layer.

Runs the full pipeline (ingest → parse → verify → duplicates → risk → intent
match → treasury policy evaluation) on synthetic documents in a temporary
SQLite store. No network, no broadcast, no real secrets.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from .address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from .invoice_parser import sign_json_invoice
from .invoice_pipeline import InvoiceIntelligence
from .invoice_risk import RiskContext
from .payment_intent import IssuerKeyPair, create_payment_intent
from .policies import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    EvaluationContext,
    TreasuryPolicy,
)
from .policy import PolicyEngine
from .policy_store import PolicyStore

# Minimal 1x1 PNG (valid signature, IHDR, IDAT, IEND) for the no-OCR demo.
_TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082"
)


def run_invoice_demo() -> dict[str, Any]:
    issuer = IssuerKeyPair.generate()
    now = 1_800_000_000
    recipient = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
    other_recipient = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
    policy = TreasuryPolicy(trusted_recipients=(recipient,))
    risk_context = RiskContext(
        trusted_issuer_names=("Acme Ltd",),
        trusted_issuer_keys=(issuer.public_key_b64,),
        unusual_amount_threshold_minor=5 * 100_000_000,
    )

    def make_payload(**overrides: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "invoice_id": "INV-2027-001",
            "issuer_name": "Acme Ltd",
            "amount": "0.0002",
            "currency": "ZEC",
            "issue_date": "2027-01-01",
            "due_date": "2027-01-31",
            "payment_destination": recipient,
            "network": "zcash-testnet",
            "description": "Milestone 004 demo",
            "subtotal": "0.00019",
            "tax": "0.00001",
            "line_items": [{"description": "Consulting", "amount": "0.00019"}],
        }
        payload.update(overrides)
        return payload

    happy_bytes = json.dumps(sign_json_invoice(make_payload(), issuer)).encode("utf-8")

    def make_intent(invoice_id: str, recipient_address: str, amount: int = 20_000) -> dict[str, Any]:
        return create_payment_intent(
            issuer,
            recipient_address=recipient_address,
            amount=amount,
            invoice_id=invoice_id,
            purpose="Milestone 004 demo",
            now=now,
            ttl_seconds=86_400,
        )

    with tempfile.TemporaryDirectory(prefix="cipherus-invoice-demo-") as tmp:
        intelligence = InvoiceIntelligence(Path(tmp) / "invoices.sqlite3")
        policy_store = PolicyStore(Path(tmp) / "policy.sqlite3")
        policy_store.add_policy(policy, now=now)
        engine = PolicyEngine(policy_store, clock=lambda: now)

        results: list[dict[str, Any]] = []

        def record_case(
            name: str,
            result: Any,
            intent: dict[str, Any],
            expected_decision: str,
            extra: dict[str, Any] | None = None,
        ) -> None:
            decision = engine.evaluate(
                intent, context=EvaluationContext(invoice=result.policy_context), now=now + 1
            )
            entry: dict[str, Any] = {
                "case": name,
                "expected_decision": expected_decision,
                "ok": decision.decision == expected_decision,
                "decision": decision.decision,
                "required_approvals": decision.required_approvals,
                "policy_reason_codes": list(decision.reason_codes),
                "record_id": result.record_id,
                "verification": result.verification.status,
                "risk_level": result.risk.risk_level,
                "risk_score": result.risk.risk_score,
                "risk_reason_codes": list(result.risk.reason_codes),
                "duplicate_outcome": result.duplicates.outcome,
                "match_outcome": result.match.outcome if result.match is not None else None,
                "recommended_action": result.risk.recommended_action,
            }
            if extra:
                entry.update(extra)
            results.append(entry)

        # 1. Valid signed invoice matching a Payment Intent → LOW risk → ALLOW.
        happy = intelligence.process_bytes(
            happy_bytes, "invoice.json", now=now, match_intent=make_intent("INV-2027-001", recipient),
            risk_context=risk_context,
        )
        record_case("valid_signed_invoice_match", happy, make_intent("INV-2027-001", recipient), DECISION_ALLOW)

        # 2. Same document ingested again → EXACT_DUPLICATE → BLOCK.
        duplicate = intelligence.process_bytes(
            happy_bytes, "invoice-copy.json", now=now + 5,
            match_intent=make_intent("INV-2027-001", recipient), risk_context=risk_context,
        )
        record_case(
            "exact_duplicate_reingest", duplicate, make_intent("INV-2027-001", recipient), DECISION_BLOCK,
            {"duplicate_of": duplicate.duplicates.matches[0].reference_record_id if duplicate.duplicates.matches else None},
        )

        # 3. Invoice recipient differs from the Payment Intent recipient → MISMATCH → BLOCK.
        mismatch_payload = make_payload(
            invoice_id="INV-2027-MISMATCH",
            payment_destination=other_recipient,
            description="Milestone 004 demo — recipient mismatch",
        )
        mismatch = intelligence.process_bytes(
            json.dumps(sign_json_invoice(mismatch_payload, issuer)).encode("utf-8"),
            "invoice-mismatch.json", now=now, match_intent=make_intent("INV-2027-MISMATCH", recipient),
            risk_context=risk_context,
        )
        record_case(
            "recipient_mismatch", mismatch, make_intent("INV-2027-MISMATCH", recipient), DECISION_BLOCK
        )

        # 4. Near-identical invoice (next day, similar ID) → LIKELY_DUPLICATE / HIGH risk → extra approvals.
        likely_payload = make_payload(
            invoice_id="INV-2027-001-1", issue_date="2027-01-02", due_date="2027-01-31"
        )
        likely = intelligence.process_bytes(
            json.dumps(sign_json_invoice(likely_payload, issuer)).encode("utf-8"),
            "invoice-likely.json", now=now, match_intent=make_intent("INV-2027-001-1", recipient),
            risk_context=risk_context,
        )
        record_case(
            "likely_duplicate_extra_approvals",
            likely,
            make_intent("INV-2027-001-1", recipient),
            DECISION_REQUIRE_APPROVAL,
        )

        # 5. Expired invoice → EXPIRED_INVOICE → mismatch → BLOCK.
        expired_payload = make_payload(
            invoice_id="INV-2027-EXPIRED",
            issue_date="2026-12-01",
            due_date="2026-12-31",
            description="Milestone 004 demo — expired invoice",
        )
        expired = intelligence.process_bytes(
            json.dumps(sign_json_invoice(expired_payload, issuer)).encode("utf-8"),
            "invoice-expired.json", now=now, match_intent=make_intent("INV-2027-EXPIRED", recipient),
            risk_context=risk_context,
        )
        record_case(
            "expired_invoice", expired, make_intent("INV-2027-EXPIRED", recipient), DECISION_BLOCK
        )

        # 6. PNG image: ingested, hashed, never OCR'd → verification fails → BLOCK.
        image = intelligence.process_bytes(
            _TINY_PNG, "scan.png", now=now, match_intent=make_intent("INV-2027-IMAGE", recipient),
            risk_context=risk_context,
        )
        record_case(
            "image_no_ocr", image, make_intent("INV-2027-IMAGE", recipient), DECISION_BLOCK,
            {"findings": list(image.verification.codes())},
        )

        # 7. Plain-text invoice with financial inconsistency → BLOCK.
        text_lines = [
            "Invoice ID: INV-2027-FINANCE",
            "Issuer: Acme Ltd",
            "Amount: 0.0002 ZEC",
            "Subtotal: 0.00010 ZEC",
            "Tax: 0.00001 ZEC",
            f"Payment Address: {recipient}",
            "Network: zcash-testnet",
            "Issue Date: 2027-01-01",
            "Due Date: 2027-01-31",
            "Description: Milestone 004 demo — inconsistent totals",
        ]
        inconsistent = intelligence.process_bytes(
            "\n".join(text_lines).encode("utf-8"), "invoice.txt", now=now,
            match_intent=make_intent("INV-2027-FINANCE", recipient), risk_context=risk_context,
        )
        record_case(
            "financial_inconsistency", inconsistent, make_intent("INV-2027-FINANCE", recipient), DECISION_BLOCK,
            {"findings": list(inconsistent.verification.codes())},
        )

        stored = intelligence.store.require_record(happy.record_id)
        storage_summary = {
            "records_persisted": intelligence.store.count(),
            "raw_document_bytes_stored": False,
            "source_text_stored": stored["source_text_stored"],
            "processing_version": happy.processing_version,
            "parser_version": happy.parser_version,
        }

    ok = all(item["ok"] for item in results)
    return {
        "demo": "invoice-intelligence",
        "ok": ok,
        "policy_id": policy.policy_id,
        "policy_version": policy.version,
        "policy_hash": policy.policy_hash,
        "note": (
            "Offline deterministic demo only: no OCR, no AI/LLM, no network calls, no broadcast, "
            "no Payment Intent modification. Risk score is a rule sum, not a fraud probability."
        ),
        "storage": storage_summary,
        "cases": results,
    }
