"""Local performance benchmarks for security-relevant CIPHERUS operations (Milestone 007).

All numbers are measured on the current machine using temporary local files and
deterministic fakes (no network, no real wallet, no real credentials). Results
are descriptive of this environment only and are not a scalability guarantee.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .fraud_features import FraudFeatureContext, HistoricalInvoice
from .fraud_intelligence import FraudIntelligence
from .fraud_training import DEFAULT_MODEL_DIR
from .invoice_pipeline import InvoiceIntelligence
from .key_management import KeyManagementService
from .local_key_provider import LocalKeyProvider
from .approvals import create_approval, verify_approval_statement
from .key_store import KeyStore
from .payment_intent import IssuerKeyPair, create_payment_intent
from .policy import PolicyEngine
from .policy_store import PolicyStore
from .policies import TreasuryPolicy
from .security_lab import (
    BLOCK_HASH,
    ISSUER,
    NOW,
    RECIPIENT,
    TXID,
    DemoStack,
    DemoWallet,
    _invoice_bytes,
    _kms_team,
    _tx_status,
)
from .address import UA_TYPECODE_ORCHARD, make_unified_testnet_address

BENCH_PASSPHRASE = "security-bench-local-passphrase-not-a-real-secret"
OTHER_RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
TREASURY = IssuerKeyPair.from_private_bytes(bytes([11]) * 32)
COMPLIANCE = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)


def _measure(func: Callable[[], Any], *, iterations: int, repeats: int = 3) -> dict[str, Any]:
    per_repeat: list[float] = []
    for _ in range(repeats):
        start = time.perf_counter()
        for _index in range(iterations):
            func()
        per_repeat.append(time.perf_counter() - start)
    median_seconds = statistics.median(per_repeat)
    mean_ms = (median_seconds / iterations) * 1000.0
    return {
        "iterations": iterations,
        "repeats": repeats,
        "median_total_seconds": round(median_seconds, 6),
        "mean_ms_per_operation": round(mean_ms, 4),
        "ops_per_second": round(iterations / median_seconds, 2) if median_seconds > 0 else None,
    }


def _bench_approval_crypto() -> dict[str, Any]:
    intent = create_payment_intent(
        ISSUER, recipient_address=RECIPIENT, amount=20_000, invoice_id="INV-BENCH-APPROVAL",
        purpose="benchmark", now=NOW, ttl_seconds=86_400,
    )
    statement = create_approval(intent, TREASURY, "treasury", now=NOW + 1)
    # Warm up and validate correctness of the timed operation once.
    verify_approval_statement(statement, intent, now=NOW + 2)
    create_result = _measure(
        lambda: create_approval(intent, TREASURY, "treasury", now=NOW + 1, nonce="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        iterations=400,
        repeats=3,
    )
    verify_result = _measure(
        lambda: verify_approval_statement(statement, intent, now=NOW + 2),
        iterations=400,
        repeats=3,
    )
    return {"create_legacy_approval": create_result, "verify_legacy_approval": verify_result}


def _bench_policy_engine() -> dict[str, Any]:
    policy = TreasuryPolicy(
        trusted_recipients=(RECIPIENT,), daily_limit_zatoshis=10_000_000_000, monthly_limit_zatoshis=50_000_000_000,
        recipient_limit_zatoshis=None,
    )
    count = 200
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-policy-") as temp:
        store = PolicyStore(Path(temp) / "policy.sqlite3")
        store.add_policy(policy, now=NOW)
        engine = PolicyEngine(store, clock=lambda: NOW + 1)
        intents = [
            create_payment_intent(
                ISSUER, recipient_address=RECIPIENT, amount=20_000, invoice_id=f"INV-BENCH-POL-{index:04d}",
                purpose="benchmark", now=NOW, ttl_seconds=86_400,
            )
            for index in range(count)
        ]
        index = {"value": 0}

        def evaluate_one() -> Any:
            current = intents[index["value"]]
            index["value"] += 1
            return engine.evaluate(current, now=NOW + 1)

        result = _measure(evaluate_one, iterations=count, repeats=1)
        return {"evaluate_new_intent_sqlite": result}


def _bench_payment_state_machine() -> dict[str, Any]:
    count = 100
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-pay-") as temp:
        stack = DemoStack(
            Path(temp),
            wallet=DemoWallet(send=lambda recipient, amount, memo: hashlib.sha256(memo.encode()).hexdigest()),
            name="bench",
        )
        intents = [stack.intent(invoice_id=f"INV-BENCH-PAY-{index:04d}", ttl=86_400) for index in range(count)]
        for intent in intents:
            stack.approve(intent, now=NOW + 1)
        # Each intent can only be broadcast once, so this benchmark is single-shot (repeats=1).
        index = {"value": 0}

        def execute_once() -> Any:
            intent = intents[index["value"]]
            index["value"] += 1
            return stack.orchestrator.execute(intent, now=NOW + 2)

        result = _measure(execute_once, iterations=count, repeats=1)
        result["send_calls"] = len(stack.wallet.send_calls)
        return {"execute_approved_payment_sqlite_fake_wallet": result}


def _bench_kms_sign() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-kms-") as temp:
        team = _kms_team(Path(temp) / "kms", passphrase=BENCH_PASSPHRASE)
        service: KeyManagementService = team["service"]
        key_id = team["treasury"]["key"]["key_id"]
        message = b"benchmark-message"
        service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 1)
        count = 150
        counter = {"value": 0}

        def sign_once() -> Any:
            counter["value"] += 1
            return service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 1 + counter["value"])

        result = _measure(sign_once, iterations=count, repeats=1)
        verification = service.verify_audit()
        result["audit_chain_valid"] = verification.valid
        result["audit_event_count"] = verification.event_count
        verify_result = _measure(lambda: service.verify_audit(), iterations=5, repeats=1)
        return {"kms_sign_with_key_sqlite_audit": result, "verify_audit_chain": verify_result}


def _bench_invoice_pipeline() -> dict[str, Any]:
    count = 40
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-invoice-") as temp:
        pipeline = InvoiceIntelligence(Path(temp) / "invoices.sqlite3", clock=lambda: NOW)
        documents = [_invoice_bytes(invoice_id=f"INV-BENCH-INV-{index:04d}") for index in range(count)]
        index = {"value": 0}

        def process_one() -> Any:
            data = documents[index["value"]]
            index["value"] += 1
            return pipeline.process_bytes(data, "invoice.json", now=NOW)

        result = _measure(process_one, iterations=count, repeats=1)
        result["records_stored"] = pipeline.store.count()
        return {"parse_verify_risk_persist_invoice_json": result}


def _bench_fraud_scoring() -> dict[str, Any]:
    amounts = [21_000, 23_000, 22_000, 24_000, 21_500, 22_500]
    dates = ["2026-11-20", "2026-11-28", "2026-12-06", "2026-12-14", "2026-12-22", "2026-12-30"]
    history = tuple(
        HistoricalInvoice(
            invoice_id=f"INV-2026-{index:05d}", amount_minor=amount, currency="ZEC", issue_date=date,
            recipient=RECIPIENT, verification_passed=True, duplicate_flagged=False,
            line_item_count=2, tax_ratio=0.1,
        )
        for index, (amount, date) in enumerate(zip(amounts, dates), start=1)
    )
    context = FraudFeatureContext(
        invoice_id="INV-BENCH-FRAUD", issuer_name="Acme Ltd", amount_minor=25_000, currency="ZEC",
        issue_date="2027-01-12", due_date="2027-01-28", description="benchmark", recipient=RECIPIENT,
        subtotal_minor=22_727, tax_minor=2_273, line_item_count=2, verification_passed=True,
        history=history, trusted_issuer=True, now=NOW,
    )
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    first = intelligence.assess_features(context, now=NOW)
    if not intelligence.model_available:  # pragma: no cover - environment failure
        raise RuntimeError("default fraud model is not available for benchmarking")
    result = _measure(lambda: intelligence.assess_features(context, now=NOW), iterations=500, repeats=3)
    result["model_status"] = first.status
    result["risk_score"] = first.risk_score
    return {"fraud_model_assess_features": result}


def run_benchmarks() -> dict[str, Any]:
    sections: dict[str, Any] = {}
    for name, func in (
        ("approval_crypto", _bench_approval_crypto),
        ("policy_engine", _bench_policy_engine),
        ("payment_state_machine", _bench_payment_state_machine),
        ("kms_signing", _bench_kms_sign),
        ("invoice_pipeline", _bench_invoice_pipeline),
        ("fraud_scoring", _bench_fraud_scoring),
    ):
        sections[name] = func()
    return {
        "ok": True,
        "benchmark": "security-local-performance-m007",
        "environment": {
            "python": sys.version.split()[0],
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "sqlite": sqlite3.sqlite_version,
        },
        "notes": [
            "Local synthetic benchmark; no network, no real wallet, no real credentials.",
            "SQLite writes include local filesystem durability behavior and vary by disk/OS.",
            "Fraud model is trained on synthetic data only; latency does not imply real-world accuracy.",
            "All results are measured at run time; timings are not a scalability guarantee.",
        ],
        "results": sections,
    }


def main() -> int:
    print(json.dumps(run_benchmarks(), indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
