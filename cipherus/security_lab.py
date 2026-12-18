"""Milestone 007 security demonstration lab.

Runs eleven deterministic, local-only security scenarios (no network, no real
wallet, no real credentials, no mainnet broadcast) using the same production
components that the test-suite exercises. Every scenario reports explicit
PASS/FAIL plus machine-checkable evidence. All state is created inside a
temporary directory and deleted afterwards; no repository ``.state`` directory
is read or modified.
"""

from __future__ import annotations

import base64
import json
import shutil
import sqlite3
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from .address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from .approvals import create_approval
from .fraud_features import FraudFeatureContext
from .fraud_intelligence import FraudIntelligence, fuse_assessment
from .fraud_training import DEFAULT_MODEL_DIR
from .invoice_ingestion import ingest_bytes
from .invoice_parser import InvoiceParseError, sign_json_invoice
from .invoice_pipeline import InvoiceIntelligence
from .invoice_risk import RiskAssessment
from .key_management import KeyManagementService
from .key_provider import STATUS_ACTIVE
from .key_revocation import revoke_key
from .key_store import KeyStore
from .local_key_provider import LocalKeyProvider
from .managed_approvals import create_managed_approval
from .payment_intent import IssuerKeyPair, create_payment_intent
from .payments import PaymentError, PaymentOrchestrator, PaymentStore
from .policies import DECISION_BLOCK, PolicyError, TreasuryPolicy
from .policy import PolicyEngine
from .policy_store import PolicyStore
from .zcash_zecd import ZecdAdapterError

NOW = 1_800_000_000
TAZ = 100_000_000
TXID = "ab" * 32
BLOCK_HASH = "00" * 32
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
OTHER_RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
ISSUER = IssuerKeyPair.from_private_bytes(bytes([1]) * 32)
TREASURY = IssuerKeyPair.from_private_bytes(bytes([11]) * 32)
COMPLIANCE = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)
ROLE_KEYS = {"treasury": TREASURY, "compliance": COMPLIANCE}
DEMO_PASSPHRASE = "security-demo-local-passphrase-not-a-real-secret"
CANARY_PASSPHRASE = "CANARY-SECURITY-DEMO-41d0-DO-NOT-LEAK"
CANARY_MESSAGE = "CANARY-SECURITY-DEMO-MESSAGE-93aa-DO-NOT-LEAK"
SCENARIO_NAMES = (
    "valid_fake_payment",
    "duplicate_payment",
    "invalid_approval",
    "ambiguous_broadcast",
    "safe_reconciliation",
    "policy_bypass_attempt",
    "revoked_key_attempt",
    "malformed_invoice",
    "corrupted_fraud_model",
    "audit_integrity",
    "no_secret_leakage",
)


# ---------------------------------------------------------------------------
# Local-only fakes and fixture helpers
# ---------------------------------------------------------------------------


def _tx_status(confirmations: int = 1, *, confirmed: bool | None = None) -> SimpleNamespace:
    if confirmed is None:
        confirmed = confirmations >= 1
    return SimpleNamespace(
        txid=TXID,
        status="confirmed" if confirmed else "pending",
        confirmations=confirmations,
        confirmed=confirmed,
        block_height=100 if confirmations > 0 else None,
        block_hash=BLOCK_HASH if confirmations > 0 else None,
        chain_tip=101,
    )


class DemoWallet:
    """Deterministic zecd stand-in. Never performs I/O or real transactions."""

    def __init__(self, *, send: Any = None, statuses: list[Any] | None = None, history: Any = None):
        self.send = send
        self.statuses = list(statuses or [])
        self.history = history
        self.send_calls: list[tuple[str, int, str]] = []

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_calls.append((recipient, amount_zatoshis, memo))
        if callable(self.send):
            return self.send(recipient, amount_zatoshis, memo)
        if isinstance(self.send, BaseException):
            raise self.send
        if self.send is not None:
            return self.send
        return TXID

    def transaction_status(self, txid: str) -> Any:
        if not self.statuses:
            raise AssertionError("unexpected status call")
        item = self.statuses[0] if len(self.statuses) == 1 else self.statuses.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(txid)
        return item

    def list_transactions(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        if isinstance(self.history, BaseException):
            raise self.history
        if callable(self.history):
            return self.history()
        return list(self.history or [])


class DemoStack:
    def __init__(self, root: Path, *, policy: TreasuryPolicy | None = None, wallet: DemoWallet | None = None,
                 key_management: KeyManagementService | None = None, name: str = "state", now: int = NOW):
        root.mkdir(parents=True, exist_ok=True)
        self.policy = policy or TreasuryPolicy()
        self.policy_store = PolicyStore(root / f"{name}.sqlite3")
        self.policy_store.add_policy(self.policy, now=now)
        self.engine = PolicyEngine(self.policy_store, clock=lambda: now)
        self.payment_store = PaymentStore(root / f"{name}-payments.sqlite3")
        self.wallet = wallet or DemoWallet()
        self.orchestrator = PaymentOrchestrator(
            self.wallet,
            self.payment_store,
            policy_engine=self.engine,
            key_management=key_management,
            min_confirmations=1,
            confirm_timeout_seconds=120,
            poll_interval_seconds=10,
            clock=lambda: now,
            sleep=lambda _seconds: None,
        )

    def intent(self, *, amount: int = 20_000, invoice_id: str = "INV-DEMO-1", ttl: int = 3_600) -> dict[str, Any]:
        return create_payment_intent(
            ISSUER,
            recipient_address=RECIPIENT,
            amount=amount,
            invoice_id=invoice_id,
            purpose="Milestone 007 security demo (local fake)",
            now=NOW,
            ttl_seconds=ttl,
        )

    def approvals(self, intent: dict[str, Any], decision: Any, *, now: int = NOW + 1) -> list[dict[str, Any]]:
        return [
            create_approval(intent, ROLE_KEYS[role], role, now=now, decision=decision)
            for role in ("treasury", "compliance")
        ]

    def approve(self, intent: dict[str, Any], *, now: int = NOW + 1) -> Any:
        decision = self.engine.evaluate(intent, now=now)
        return self.orchestrator.approve(
            intent, self.approvals(intent, decision, now=now), decision_id=decision.decision_id, now=now + 1
        )


def _kms_team(root: Path, passphrase: str = DEMO_PASSPHRASE, name: str = "kms") -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    provider = LocalKeyProvider(root / f"{name}-keys", passphrase, scrypt_n=4096)
    store = KeyStore(root / f"{name}.sqlite3")
    service = KeyManagementService(store, provider, clock=lambda: NOW)
    admin = service.bootstrap_administrator("admin-primary", "Demo Administrator", now=NOW)
    identities: dict[str, Any] = {}
    for identity_id, role in (("treasury-1", "treasury"), ("compliance-1", "compliance"), ("risk-1", "risk")):
        identity = service.create_identity("admin-primary", identity_id, identity_id.title(), now=NOW)
        key = service.generate_key("admin-primary", identity_id, now=NOW)
        assignment = service.assign_role("admin-primary", identity_id, role, reason="demo provisioning", now=NOW)
        identities[role] = {"identity": identity, "key": key, "assignment": assignment}
    return {"service": service, "store": store, "provider": provider, "admin": admin, **identities}


def _demo_fraud_context() -> FraudFeatureContext:
    return FraudFeatureContext(
        invoice_id="INV-2027-00101",
        issuer_name="Acme Ltd",
        amount_minor=25_000,
        currency="ZEC",
        issue_date="2027-01-12",
        due_date="2027-01-28",
        description="Synthetic consulting invoice",
        recipient=RECIPIENT,
        subtotal_minor=22_727,
        tax_minor=2_273,
        line_item_count=2,
        verification_passed=True,
        trusted_issuer=True,
        now=NOW,
    )


def _deterministic_block() -> RiskAssessment:
    return RiskAssessment(
        risk_score=100,
        risk_level="CRITICAL",
        reason_codes=("INVALID_SIGNATURE",),
        explanations=("INVALID_SIGNATURE: signature invalid",),
        indicators=(),
        verification_status="FAILED",
        duplicate_status="NO_DUPLICATE",
        match_status="NOT_CHECKED",
        recommended_action="BLOCK",
    )


def _invoice_bytes(**overrides: Any) -> bytes:
    payload = {
        "invoice_id": "INV-DEMO-001",
        "issuer_name": "Acme Ltd",
        "amount": "0.0002",
        "currency": "ZEC",
        "issue_date": "2027-01-01",
        "due_date": "2027-01-31",
        "payment_destination": RECIPIENT,
        "network": "zcash-testnet",
        "description": "Milestone 007 security demo",
        "subtotal": "0.00019",
        "tax": "0.00001",
        "line_items": [{"description": "Consulting", "amount": "0.00019"}],
    }
    payload.update(overrides)
    return json.dumps(sign_json_invoice(payload, ISSUER)).encode("utf-8")


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def _scenario_valid_payment(root: Path) -> dict[str, Any]:
    wallet = DemoWallet(statuses=[_tx_status(2)])
    stack = DemoStack(root, wallet=wallet)
    intent = stack.intent()
    stack.approve(intent)
    broadcast = stack.orchestrator.execute(intent, now=NOW + 2)
    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 3)
    reservation = stack.policy_store.get_reservation(broadcast.policy_decision_id)["status"]
    assert broadcast.status == "broadcast" and settled.status == "confirmed"
    assert settled.txid == TXID and reservation == "committed" and len(wallet.send_calls) == 1
    return {"status": settled.status, "txid": settled.txid, "reservation": reservation, "send_calls": len(wallet.send_calls)}


def _scenario_duplicate_payment(root: Path) -> dict[str, Any]:
    wallet = DemoWallet(statuses=[_tx_status(2)])
    stack = DemoStack(root, wallet=wallet)
    intent = stack.intent()
    stack.approve(intent)
    first = stack.orchestrator.execute(intent, now=NOW + 2)
    second = stack.orchestrator.execute(intent, now=NOW + 3)
    third = stack.orchestrator.execute(intent, now=NOW + 4)
    assert first.intent_id == second.intent_id == third.intent_id
    assert len(wallet.send_calls) == 1
    assert len(stack.payment_store.list_all()) == 1
    return {"send_calls": len(wallet.send_calls), "payment_records": len(stack.payment_store.list_all())}


def _scenario_invalid_approval(root: Path) -> dict[str, Any]:
    wallet = DemoWallet()
    stack = DemoStack(root, wallet=wallet)
    intent = stack.intent()
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    approvals = stack.approvals(intent, decision, now=NOW + 1)
    codes: list[str] = []
    # One approval is below threshold.
    try:
        stack.orchestrator.approve(intent, approvals[:1], decision_id=decision.decision_id, now=NOW + 2)
    except PaymentError as exc:
        codes.append(exc.code)
    # Tampered signed field breaks the signature.
    tampered = json.loads(json.dumps(approvals))
    tampered[0]["role"] = "risk"
    try:
        stack.orchestrator.approve(intent, tampered, decision_id=decision.decision_id, now=NOW + 2)
    except PaymentError as exc:
        codes.append(exc.code)
    # Cannot execute without a valid approval record.
    try:
        stack.orchestrator.execute(intent, now=NOW + 2)
    except PaymentError as exc:
        codes.append(exc.code)
    assert "insufficient_approvals" in codes and "not_approved" in codes
    assert stack.payment_store.get(intent["intent_id"]) is None and wallet.send_calls == []
    return {"rejection_codes": codes, "payment_records": 0, "send_calls": 0}


def _scenario_ambiguous_broadcast(root: Path) -> dict[str, Any]:
    wallet = DemoWallet(send=TimeoutError("response lost after wallet accepted transaction"), history=[])
    stack = DemoStack(root, wallet=wallet)
    intent = stack.intent()
    stack.approve(intent)
    code = None
    try:
        stack.orchestrator.execute(intent, now=NOW + 2)
    except PaymentError as exc:
        code = exc.code
    record = stack.payment_store.get(intent["intent_id"])
    assert code == "broadcast_outcome_unknown" and record.status == "broadcast_unknown" and record.txid is None
    # Second execute refuses to resend without reconciliation.
    second_code = None
    try:
        stack.orchestrator.execute(intent, now=NOW + 3)
    except PaymentError as exc:
        second_code = exc.code
    reservation = stack.policy_store.get_reservation(record.policy_decision_id)["status"]
    assert second_code == "reconciliation_required" and len(wallet.send_calls) == 1
    assert reservation == "reserved"
    return {
        "status": record.status,
        "error_code": code,
        "second_attempt_code": second_code,
        "send_calls": len(wallet.send_calls),
        "reservation": reservation,
    }


def _scenario_safe_reconciliation(root: Path) -> dict[str, Any]:
    entry = {
        "category": "send", "txid": TXID, "address": RECIPIENT, "amountZat": -20_000,
        "time": NOW + 2, "memoStr": "INV-DEMO-RECON",
    }
    wallet = DemoWallet(send=TimeoutError("response lost"), history=[entry], statuses=[_tx_status(2)])
    stack = DemoStack(root, wallet=wallet)
    intent = stack.intent(invoice_id="INV-DEMO-RECON")
    stack.approve(intent)
    try:
        stack.orchestrator.execute(intent, now=NOW + 2)
    except PaymentError as exc:
        assert exc.code == "broadcast_outcome_unknown"
    before = stack.payment_store.get(intent["intent_id"])
    assert before.status == "broadcast_unknown" and len(wallet.send_calls) == 1
    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 3)
    reservation = stack.policy_store.get_reservation(before.policy_decision_id)["status"]
    assert settled.status == "confirmed" and settled.txid == TXID
    assert reservation == "committed" and len(wallet.send_calls) == 1
    return {
        "before_status": before.status,
        "after_status": settled.status,
        "txid": settled.txid,
        "reservation": reservation,
        "send_calls": len(wallet.send_calls),
    }


def _scenario_policy_bypass(root: Path) -> dict[str, Any]:
    wallet = DemoWallet()
    stack = DemoStack(root, wallet=wallet)
    intent = stack.intent()
    codes: list[str] = []
    try:
        stack.orchestrator.execute(intent, now=NOW + 1)
    except PaymentError as exc:
        codes.append(exc.code)
    # Over-limit payment under a stricter policy is BLOCK and cannot be approved.
    block_root = root / "blocked"
    blocked_stack = DemoStack(block_root, policy=TreasuryPolicy(max_amount_zatoshis=10_000), wallet=wallet, name="blocked")
    blocked_intent = blocked_stack.intent(amount=20_000, invoice_id="INV-DEMO-BLOCK")
    decision = blocked_stack.engine.evaluate(blocked_intent, now=NOW + 1)
    assert decision.decision == DECISION_BLOCK
    try:
        blocked_stack.orchestrator.approve(blocked_intent, [], decision_id=decision.decision_id, now=NOW + 2)
    except PaymentError as exc:
        codes.append(exc.code)
    # FORGED decision id cannot be smuggled in.
    try:
        stack.approve(intent)
        forged_intent = stack.intent(invoice_id="INV-DEMO-FORGED")
        stack.orchestrator.approve(forged_intent, [], decision_id="pd_forged", now=NOW + 2)
    except PaymentError as exc:
        codes.append(exc.code)
    assert "not_approved" in codes and "policy_blocked" in codes and "decision_not_found" in codes
    assert wallet.send_calls == []
    return {"attempts": 3, "rejection_codes": codes, "send_calls": 0}


def _scenario_revoked_key(root: Path) -> dict[str, Any]:
    team = _kms_team(root / "kms")
    service = team["service"]
    wallet = DemoWallet()
    stack = DemoStack(root / "policy", wallet=wallet, key_management=service, name="managed")
    intent = stack.intent()
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    approvals = [
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    revoke_key(service, "admin-primary", team["treasury"]["key"]["key_id"], reason="compromise", now=NOW + 2)
    code = None
    try:
        stack.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 3)
    except PaymentError as exc:
        code = exc.code
    assert code == "key_revoked"
    assert stack.payment_store.get(intent["intent_id"]) is None and wallet.send_calls == []
    audit_ok = service.verify_audit().valid
    assert audit_ok is True
    return {"error_code": code, "payment_records": 0, "send_calls": 0, "audit_valid": audit_ok}


def _scenario_malformed_invoice(root: Path) -> dict[str, Any]:
    pipeline = InvoiceIntelligence(root / "invoices.sqlite3", clock=lambda: NOW)
    rejections: dict[str, str] = {}
    malformed_inputs = {
        "duplicate_json_key": b'{"invoice_id":"A","invoice_id":"B","amount":"0.0002"}',
        "deep_json_nesting": b'{"nested":' + b"[" * 2000 + b"]" * 2000 + b"}",
        "nan_amount": b'{"amount":NaN}',
    }
    for label, data in malformed_inputs.items():
        try:
            pipeline.process_bytes(data, "invoice.json", now=NOW)
        except InvoiceParseError as exc:
            rejections[label] = exc.code
        else:  # pragma: no cover - scenario failure
            raise AssertionError(f"malformed invoice {label} was accepted")
    # Tampered signature on otherwise valid invoice is BLOCK.
    signed = json.loads(_invoice_bytes())
    signed["amount"] = "99.0"
    result = pipeline.process_bytes(json.dumps(signed).encode(), "tampered.json", now=NOW)
    assert result.verification.valid is False and result.risk.recommended_action == "BLOCK"
    return {
        "rejections": rejections,
        "tampered_signature_action": result.risk.recommended_action,
        "tampered_verification": result.verification.status,
    }


def _scenario_corrupted_fraud_model(root: Path) -> dict[str, Any]:
    model_dir = root / "model"
    shutil.copytree(DEFAULT_MODEL_DIR, model_dir)
    artifact = model_dir / "fraud-gbt-v1.json"
    data = bytearray(artifact.read_bytes())
    data[len(data) // 2] ^= 0x01
    artifact.write_bytes(bytes(data))
    intelligence = FraudIntelligence(model_dir=model_dir, clock=lambda: NOW)
    assert intelligence.model_available is False
    load_code = intelligence.load_error.code if intelligence.load_error is not None else None
    assert load_code in ("model_artifact_hash_mismatch", "model_artifact_corrupted")
    prediction = intelligence.assess_features(_demo_fraud_context(), now=NOW)
    combined = fuse_assessment(_deterministic_block(), prediction)
    assert prediction.status == "MODEL_UNAVAILABLE" and prediction.recommended_action == "REQUIRE_REVIEW"
    assert prediction.risk_score is None and combined.recommended_action == "BLOCK"
    return {
        "load_error": load_code,
        "ai_status": prediction.status,
        "ai_action": prediction.recommended_action,
        "combined_action": combined.recommended_action,
        "deterministic_block_preserved": "DETERMINISTIC_BLOCK_PRESERVED" in combined.reason_codes,
    }


def _scenario_audit_integrity(root: Path) -> dict[str, Any]:
    team = _kms_team(root / "kms", passphrase=CANARY_PASSPHRASE)
    service, store = team["service"], team["store"]
    key_id = team["treasury"]["key"]["key_id"]
    service.sign_with_key(key_id, b"audit-demo", required_role="treasury", now=NOW + 1)
    checkpoint = service.audit_checkpoint()
    healthy = service.verify_audit(expected_head=checkpoint["head_hash"], expected_count=checkpoint["event_count"])
    assert healthy.valid is True
    # Simulate a privileged local DB attacker truncating the audit tail.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_delete")
        conn.execute("DELETE FROM key_audit_events WHERE seq = ?", (checkpoint["event_count"],))
    finally:
        conn.close()
    tampered = service.verify_audit(expected_head=checkpoint["head_hash"], expected_count=checkpoint["event_count"])
    assert tampered.valid is False
    codes = sorted({error["code"] for error in tampered.errors})
    assert "chain_truncated" in codes
    return {
        "event_count": checkpoint["event_count"],
        "healthy_valid": healthy.valid,
        "tampered_valid": tampered.valid,
        "tampered_codes": codes,
        "head_hash": checkpoint["head_hash"],
    }


def _scenario_no_secret_leakage(root: Path) -> dict[str, Any]:
    team = _kms_team(root / "kms", passphrase=CANARY_PASSPHRASE)
    service, store, provider = team["service"], team["store"], team["provider"]
    key_id = team["treasury"]["key"]["key_id"]
    raw_private = bytes(provider._decrypt_private(key_id)[0])
    result = service.sign_with_key(key_id, CANARY_MESSAGE.encode(), required_role="treasury", now=NOW + 1)
    outputs = [
        json.dumps(result.to_dict()),
        json.dumps(service.get_audit_events(), default=str),
        json.dumps(service.key_status(key_id, now=NOW + 2), default=str),
        json.dumps(service.describe_key(key_id, now=NOW + 2), default=str),
        json.dumps(store.verify_audit_chain().to_dict()),
    ]
    b64_private = base64.urlsafe_b64encode(raw_private).rstrip(b"=")
    joined = "\n".join(outputs)
    assert CANARY_PASSPHRASE not in joined
    assert raw_private.hex() not in joined
    assert b64_private.decode("ascii") not in joined
    leaked: list[str] = []
    needles = {
        "passphrase": CANARY_PASSPHRASE.encode(),
        "raw_key_material": raw_private,
        "raw_key_hex": raw_private.hex().encode(),
        "raw_key_b64": b64_private,
        "canary_message": CANARY_MESSAGE.encode(),
    }
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        for name, needle in needles.items():
            if needle in data:
                leaked.append(f"{path.name}:{name}")
    assert not leaked, f"leaked canaries: {leaked}"
    # Provider metadata must not claim hardware backing.
    capabilities = provider.get_capabilities().to_dict()
    assert capabilities["security_level"] == "software_encrypted_local" and capabilities["hardware_backed"] is False
    return {
        "canaries_checked": sorted(needles),
        "leaks_found": 0,
        "security_level": capabilities["security_level"],
        "hardware_backed": capabilities["hardware_backed"],
    }


_SCENARIOS: dict[str, Callable[[Path], dict[str, Any]]] = {
    "valid_fake_payment": _scenario_valid_payment,
    "duplicate_payment": _scenario_duplicate_payment,
    "invalid_approval": _scenario_invalid_approval,
    "ambiguous_broadcast": _scenario_ambiguous_broadcast,
    "safe_reconciliation": _scenario_safe_reconciliation,
    "policy_bypass_attempt": _scenario_policy_bypass,
    "revoked_key_attempt": _scenario_revoked_key,
    "malformed_invoice": _scenario_malformed_invoice,
    "corrupted_fraud_model": _scenario_corrupted_fraud_model,
    "audit_integrity": _scenario_audit_integrity,
    "no_secret_leakage": _scenario_no_secret_leakage,
}


def _redact(text: str) -> str:
    for canary in (CANARY_PASSPHRASE, CANARY_MESSAGE, DEMO_PASSPHRASE):
        text = text.replace(canary, "[REDACTED]")
    return text


def run_security_demo() -> dict[str, Any]:
    """Run all scenarios in an isolated temporary directory. Never raises on scenario failure."""
    scenarios: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="cipherus-security-demo-") as temp:
        base = Path(temp)
        for name in SCENARIO_NAMES:
            scenario_dir = base / name
            scenario_dir.mkdir(parents=True, exist_ok=True)
            try:
                evidence = _SCENARIOS[name](scenario_dir)
                passed = True
                detail = _redact(json.dumps(evidence, sort_keys=True, default=str))
            except Exception as exc:  # noqa: BLE001 - demo reports explicit FAIL and nonzero exit
                passed = False
                detail = _redact(f"{type(exc).__name__}: {exc}")
            scenarios.append(
                {
                    "scenario": name,
                    "status": "PASS" if passed else "FAIL",
                    "passed": passed,
                    "evidence": detail,
                }
            )
    passed_count = sum(1 for item in scenarios if item["passed"])
    return {
        "ok": passed_count == len(scenarios),
        "demo": "security-audit-fault-injection",
        "security_level": "software_encrypted_local",
        "hardware_backed": False,
        "network": "none (local fake wallet only)",
        "scenarios": scenarios,
        "passed": passed_count,
        "failed": len(scenarios) - passed_count,
        "total": len(scenarios),
        "all_passed": passed_count == len(scenarios),
    }
