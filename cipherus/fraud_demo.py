"""Offline showcase for Milestone 005 — AI Fraud Intelligence Layer.

Seven deterministic scenarios run against a temporary SQLite invoice/policy
store and the trained model artifact under ``models/fraud`` (or ``model_dir``):

1. normal invoice;
2. unusual amount;
3. unexpected recipient change;
4. suspicious duplicate-like invoice;
5. benign unusual invoice;
6. indeterminate model result (no authorized history → insufficient coverage);
7. AI assessment integrated with the Treasury Policy Engine (baseline vs AI).

No network, no broadcast, no approval signing, no raw document storage.
"""

from __future__ import annotations

import json
import tempfile
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from .address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from .fraud_features import HistoricalInvoice
from .fraud_intelligence import FraudIntelligence, persist_assessment
from .fraud_store import FraudStore
from .fraud_training import DEFAULT_MODEL_DIR
from .invoice_ingestion import ingest_bytes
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
from .policy import PolicyEngine, evaluate_policy
from .policy_store import PolicyStore

NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
BASE_DATE = date(2027, 1, 15)
_TAZ = 100_000_000


def _baseline_history(issuer_name: str, recipient: str) -> tuple[HistoricalInvoice, ...]:
    """Synthetic authorized history for one fictional issuer (all ZEC)."""
    amounts = [21_500, 24_000, 19_800, 26_500, 23_200, 25_000, 22_400, 24_900, 20_600, 23_800]
    entries: list[HistoricalInvoice] = []
    for index, amount in enumerate(amounts, start=1):
        # Latest authorized history entry is 6 days before the demo invoice date.
        issue = BASE_DATE - timedelta(days=9 * (len(amounts) - index) + 6)
        entries.append(
            HistoricalInvoice(
                invoice_id=f"INV-2027-{index:05d}",
                amount_minor=amount,
                currency="ZEC",
                issue_date=issue.isoformat(),
                recipient=recipient,
                verification_passed=True,
                duplicate_flagged=False,
                line_item_count=2,
                tax_ratio=0.1,
            )
        )
    return tuple(entries)


def _zec(minor: int) -> str:
    return format((Decimal(minor) / Decimal(100_000_000)).quantize(Decimal("0.00000001")), "f")


def _payload(
    *,
    invoice_id: str,
    amount: str,
    recipient: str,
    issuer_name: str = "Acme Ltd",
    description: str,
    issue_date: str = "2027-01-12",
    due_date: str = "2027-01-28",
    line_item_description: str = "Service",
    tax_ratio: Decimal = Decimal("0.10"),
) -> dict[str, Any]:
    """Build a financially consistent signed-invoice payload (exact integer minor units)."""
    minor = int(Decimal(amount) * Decimal(100_000_000))
    subtotal = int((Decimal(minor) / (Decimal(1) + tax_ratio)).to_integral_value())
    tax = minor - subtotal
    return {
        "invoice_id": invoice_id,
        "issuer_name": issuer_name,
        "amount": _zec(minor),
        "currency": "ZEC",
        "issue_date": issue_date,
        "due_date": due_date,
        "payment_destination": recipient,
        "network": "zcash-testnet",
        "description": description,
        "subtotal": _zec(subtotal),
        "tax": _zec(tax),
        "line_items": [{"description": line_item_description, "amount": _zec(subtotal)}],
    }


def run_fraud_demo(*, model_dir: str | Path | None = None) -> dict[str, Any]:
    issuer = IssuerKeyPair.from_private_bytes(bytes([7]) * 32)
    trusted_recipient = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
    other_recipient = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
    baseline = _baseline_history("Acme Ltd", trusted_recipient)
    policy = TreasuryPolicy(trusted_recipients=(trusted_recipient, other_recipient))
    model_path = Path(model_dir) if model_dir is not None else DEFAULT_MODEL_DIR

    cases_def: list[dict[str, Any]] = [
        {
            "case": "normal_invoice",
            "description": "Ordinary invoice from a known issuer to a known recipient, consistent with history.",
            "payload": _payload(invoice_id="INV-2027-10001", amount="0.00025", recipient=trusted_recipient, description="Fraud demo case 1"),
            "history": baseline,
            "trusted_issuer": True,
            "expected_policy": DECISION_ALLOW,
        },
        {
            "case": "unusual_amount",
            "description": "Known issuer/recipient but the amount is far above the historical range (2,000,000 zats vs ~20,000-26,500).",
            "payload": _payload(
                invoice_id="INV-2027-10002", amount="0.02", recipient=trusted_recipient, description="Fraud demo case 2",
                line_item_description="Equipment",
            ),
            "history": baseline,
            "trusted_issuer": True,
            "expected_policy": DECISION_REQUIRE_APPROVAL,
        },
        {
            "case": "unexpected_recipient_change",
            "description": "Valid invoice and matching intent, but the destination is new for this issuer and the amount is also moderately elevated.",
            "payload": _payload(invoice_id="INV-2027-10003", amount="0.00062", recipient=other_recipient, description="Fraud demo case 3"),
            "history": baseline,
            "trusted_issuer": True,
            "expected_policy": DECISION_REQUIRE_APPROVAL,
        },
        {
            "case": "duplicate_like_invoice",
            "description": "Near-copy of a prior invoice (same amount, close dates, identifier with an added suffix).",
            "payload": _payload(
                invoice_id="INV-2027-00010-R", amount="0.000238", recipient=trusted_recipient, description="Fraud demo case 4",
                issue_date="2027-01-13", due_date="2027-01-29",
            ),
            "history": baseline,
            "trusted_issuer": True,
            "expected_policy": DECISION_BLOCK,
        },
        {
            "case": "benign_unusual_invoice",
            "description": "Larger-than-usual but plausible invoice from the long-known issuer to the known recipient, with a consistent identifier and totals.",
            "payload": _payload(
                invoice_id="INV-2027-10005", amount="0.00042", recipient=trusted_recipient, description="Fraud demo case 5",
                line_item_description="Annual support",
            ),
            "history": baseline,
            "trusted_issuer": True,
            "expected_policy": DECISION_ALLOW,
        },
        {
            "case": "indeterminate_low_history",
            "description": "New fictional issuer with no authorized payment history: deterministic checks pass, but the AI model lacks a baseline and returns INDETERMINATE.",
            "payload": _payload(
                invoice_id="INV-2027-20001", amount="0.0003", recipient=trusted_recipient, description="Fraud demo case 6",
                issuer_name="Northwind Studio 07", line_item_description="Design",
            ),
            "history": (),
            "trusted_issuer": None,
            "expected_policy": DECISION_REQUIRE_APPROVAL,
        },
        {
            "case": "policy_integration_escalation",
            "description": "Fresh suspicious invoice: deterministic risk alone would allow, the AI assessment escalates the Treasury Policy Engine decision.",
            "payload": _payload(
                invoice_id="INV-2027-10007", amount="0.00058", recipient=other_recipient, description="Fraud demo case 7",
                line_item_description="Expedited service",
            ),
            "history": baseline,
            "trusted_issuer": True,
            "expected_policy": DECISION_REQUIRE_APPROVAL,
            "show_baseline": True,
        },
    ]

    with tempfile.TemporaryDirectory(prefix="cipherus-fraud-demo-") as tmp:
        tmp_path = Path(tmp)
        invoice_service = InvoiceIntelligence(tmp_path / "invoices.sqlite3")
        policy_store = PolicyStore(tmp_path / "policy.sqlite3")
        policy_store.add_policy(policy, now=NOW)
        engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
        fraud_store = FraudStore(tmp_path / "fraud.sqlite3")
        intelligence = FraudIntelligence(model_dir=model_path, clock=lambda: NOW)

        # Seed one prior authorized invoice so the duplicate-like demo case has a real
        # candidate in the invoice store (same amount/issuer/ID stem as history entry 10).
        seed_payload = _payload(
            invoice_id="INV-2027-00010", amount="0.000238", recipient=trusted_recipient,
            description="Fraud demo case 4", issue_date="2027-01-09", due_date="2027-01-25",
        )
        seed_document = ingest_bytes(
            json.dumps(sign_json_invoice(seed_payload, issuer)).encode("utf-8"), "INV-2027-00010.json"
        )
        invoice_service.process_document(
            seed_document, now=NOW - 4 * 86_400, risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",))
        )

        results: list[dict[str, Any]] = []
        for definition in cases_def:
            payload = definition["payload"]
            intent = create_payment_intent(
                issuer,
                recipient_address=payload["payment_destination"],
                amount=int(round(float(payload["amount"]) * _TAZ)),
                invoice_id=payload["invoice_id"],
                purpose=payload["description"],
                now=NOW,
                ttl_seconds=86_400,
            )
            signed = sign_json_invoice(payload, issuer)
            document = ingest_bytes(json.dumps(signed).encode("utf-8"), f"{payload['invoice_id']}.json")
            processed = invoice_service.process_document(
                document,
                now=NOW,
                match_intent=intent,
                risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",) if definition["trusted_issuer"] else ()),
            )
            combined = intelligence.assess_invoice(
                processed.invoice,
                verification=processed.verification,
                duplicates=processed.duplicates,
                match=processed.match,
                history=definition["history"],
                trusted_issuer=definition["trusted_issuer"],
                deterministic_risk=processed.risk,
                now=NOW,
            )
            persist_assessment(
                fraud_store, combined, invoice_record_id=processed.record_id, intent_id=intent["intent_id"], created_at=NOW
            )
            decision = engine.evaluate(
                intent,
                context=EvaluationContext(
                    invoice=combined.invoice_policy_context, fraud=combined.fraud_policy_context
                ),
                now=NOW + 1,
            )
            expected = definition["expected_policy"]
            entry: dict[str, Any] = {
                "case": definition["case"],
                "description": definition["description"],
                "expected_policy_decision": expected,
                "ok": decision.decision == expected,
                "policy_decision": decision.decision,
                "policy_required_approvals": decision.required_approvals,
                "policy_reason_codes": list(decision.reason_codes),
                "record_id": processed.record_id,
                "invoice_verification": processed.verification.status,
                "deterministic_risk": {
                    "risk_level": processed.risk.risk_level,
                    "risk_score": processed.risk.risk_score,
                    "recommended_action": processed.risk.recommended_action,
                    "reason_codes": list(processed.risk.reason_codes),
                },
                "ai_risk": {
                    "status": combined.ai.status,
                    "prediction": combined.ai.prediction,
                    "risk_level": combined.ai.risk_level,
                    "risk_score": combined.ai.risk_score,
                    "recommended_action": combined.ai.recommended_action,
                    "reasons": list(combined.ai.reasons),
                    "confidence": combined.ai.confidence,
                    "explanation": combined.ai.explanation,
                    "top_contributions": [item.to_dict() for item in combined.ai.contributions[:4]],
                },
                "combined_risk": {
                    "risk_level": combined.combined_risk_level,
                    "risk_score": combined.combined_risk_score,
                    "recommended_action": combined.recommended_action,
                    "corroboration_bonus": combined.corroboration_bonus,
                },
                "reason_codes": list(combined.reason_codes),
            }
            if definition.get("show_baseline"):
                baseline_decision = evaluate_policy(
                    intent, EvaluationContext(invoice=combined.invoice_policy_context), policy, NOW + 1
                )
                with_ai = evaluate_policy(
                    intent,
                    EvaluationContext(invoice=combined.invoice_policy_context, fraud=combined.fraud_policy_context),
                    policy,
                    NOW + 1,
                )
                entry["policy_baseline_without_ai"] = {
                    "decision": baseline_decision.decision,
                    "required_approvals": baseline_decision.required_approvals,
                    "reason_codes": list(baseline_decision.reason_codes),
                }
                entry["policy_with_ai_pure"] = {
                    "decision": with_ai.decision,
                    "required_approvals": with_ai.required_approvals,
                    "reason_codes": list(with_ai.reason_codes),
                }
                entry["ok"] = (
                    entry["ok"]
                    and baseline_decision.decision == DECISION_ALLOW
                    and with_ai.decision == DECISION_REQUIRE_APPROVAL
                    and "FRAUD_AI_HIGH_RISK" in with_ai.reason_codes
                )
            # Scenario-specific assertions so demo regressions are visible.
            if definition["case"] == "normal_invoice":
                entry["ok"] = entry["ok"] and combined.ai.status == "ASSESSED" and combined.ai.risk_level == "LOW"
            elif definition["case"] == "unusual_amount":
                entry["ok"] = entry["ok"] and combined.ai.risk_level in ("MEDIUM", "HIGH", "CRITICAL") and "AMOUNT_DEVIATION" in combined.ai.reasons
            elif definition["case"] == "unexpected_recipient_change":
                entry["ok"] = entry["ok"] and "UNEXPECTED_RECIPIENT_CHANGE" in combined.ai.reasons and combined.ai.risk_level in ("HIGH", "CRITICAL")
            elif definition["case"] == "duplicate_like_invoice":
                entry["ok"] = (
                    entry["ok"]
                    and combined.ai.risk_level in ("HIGH", "CRITICAL")
                    and "SIMILAR_INVOICE_WITH_DIFFERENCES" in combined.ai.reasons
                )
            elif definition["case"] == "benign_unusual_invoice":
                entry["ok"] = entry["ok"] and combined.ai.status == "ASSESSED" and combined.ai.risk_level == "LOW"
            elif definition["case"] == "indeterminate_low_history":
                entry["ok"] = entry["ok"] and combined.ai.status == "INDETERMINATE" and "INSUFFICIENT_FEATURE_COVERAGE" in combined.ai.reasons
            elif definition["case"] == "policy_integration_escalation":
                entry["ok"] = entry["ok"] and combined.ai.risk_level == "HIGH"
            results.append(entry)

        model_info = {
            "model_available": intelligence.model_available,
            "model_version": intelligence.model.model_version if intelligence.model else None,
            "backend": intelligence.model.backend if intelligence.model else None,
            "artifact_sha256": intelligence.model.artifact_hash if intelligence.model else None,
            "load_error": intelligence.load_error.code if intelligence.load_error else None,
        }
        storage = {
            "fraud_assessments_persisted": fraud_store.count(),
            "raw_invoice_content_stored": False,
            "external_ai_calls": 0,
        }

    ok = all(item["ok"] for item in results)
    return {
        "demo": "ai-fraud-intelligence",
        "ok": ok,
        "model": model_info,
        "storage": storage,
        "policy_id": policy.policy_id,
        "policy_version": policy.version,
        "policy_hash": policy.policy_hash,
        "note": (
            "Offline deterministic demo only: synthetic invoices and history, local JSON model inference, "
            "no network/AI API calls, no OCR, no broadcast, no approval signing. Scores are anomaly scores, "
            "not probabilities of fraud; synthetic-trained model performance does not prove real-world detection."
        ),
        "cases": results,
    }
