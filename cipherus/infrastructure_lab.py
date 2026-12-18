"""Deterministic offline demonstration of Milestone 008 infrastructure and trust layer.

Uses isolated temporary storage, a fake Zcash backend and a local development
trust anchor provider. No network, real wallet, credentials or funds are used.
The local provider is explicitly reported as NOT an independent trust anchor.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sqlite3
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from .address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from .approvals import create_approval
from .fraud_features import FraudFeatureContext, HistoricalInvoice
from .fraud_intelligence import FraudIntelligence, fuse_assessment, persist_assessment
from .fraud_store import FraudStore
from .fraud_training import DEFAULT_MODEL_DIR
from .invoice_parser import sign_json_invoice
from .invoice_pipeline import InvoiceIntelligence
from .invoice_risk import RiskAssessment
from .key_management import KeyManagementService
from .key_store import KeyStore
from .local_anchor_provider import LocalAnchorProvider
from .local_key_provider import LocalKeyProvider
from .payment_intent import IssuerKeyPair, create_payment_intent
from .payments import PaymentOrchestrator, PaymentStore
from .policies import TreasuryPolicy
from .policy import PolicyEngine
from .policy_store import PolicyStore
from .trust_anchor import (
    OUTCOME_ROLLBACK_DETECTED,
    OUTCOME_TRUSTED,
    collect_local_state,
    create_checkpoint_from_local_state,
    evaluate_trust,
    verify_local_records,
)
from .trust_checkpoint import verify_checkpoint_chain
from .trust_recovery import STATE_NORMAL, STATE_QUARANTINED, STATE_RECOVERED, TrustGate, TrustStateManager
from .zcash_backend import (
    BACKEND_API_VERSION,
    NETWORK_TESTNET,
    BackendBalance,
    BackendCapabilities,
    BackendTxStatus,
    NetworkInfo,
    ZcashBackend,
)

NOW = 1_800_000_000
DEMO_PASSPHRASE = "infrastructure-demo-local-passphrase-not-a-real-secret"
CANARY = "CANARY-INFRA-DEMO-DO-NOT-LEAK"
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
ISSUER = IssuerKeyPair.from_private_bytes(bytes([1]) * 32)
TREASURY = IssuerKeyPair.from_private_bytes(bytes([11]) * 32)
COMPLIANCE = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)
ANCHOR_KEY = bytes([7]) * 32
ANCHOR_APP = "cipherus"
STEP_NAMES = (
    "initialize_test_environment",
    "register_zcash_backend",
    "backend_capabilities",
    "create_financial_records",
    "record_integrity_evidence",
    "create_trust_checkpoint",
    "verify_checkpoint_and_chain",
    "modify_financial_record",
    "detect_record_tampering",
    "restore_earlier_snapshot",
    "detect_rollback_with_trusted_checkpoint",
    "enter_quarantine",
    "safe_recovery_with_explicit_authorization",
    "verify_final_integrity_state",
)


class LabWallet:
    def __init__(self):
        self.sends: list[tuple[str, int, str]] = []
        self.txid_by_memo: dict[str, str] = {}

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.sends.append((recipient, amount_zatoshis, memo))
        txid = hashlib.sha256((memo + ":" + str(len(self.sends))).encode()).hexdigest()
        self.txid_by_memo[memo] = txid
        return txid

    def transaction_status(self, txid: str) -> Any:
        return SimpleNamespace(txid=txid, status="confirmed", confirmations=2, confirmed=True, block_height=100, block_hash="00" * 32, chain_tip=101, pool="ironwood")

    def list_transactions(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        return []


class LabBackend(ZcashBackend):
    """Deterministic fake backend used only for this demo (never a real network call)."""

    def __init__(self):
        self.wallet = LabWallet()
        self._caps = BackendCapabilities(
            api_version=BACKEND_API_VERSION, backend_id="fake-lab-zcash", provider_type="fake_demo_only",
            network=NETWORK_TESTNET, supports_send=True, supports_shielded=True, supports_transparent=False,
            supports_orchard=True, supports_sapling=True, supports_ironwood=None, supports_memo=True,
            supports_history=True, supports_transaction_details=True, supports_address_validation=True,
            supports_balance=True, supports_network_info=True, fee_reporting=False, pool_selection_control=False,
            rpc_timeout_seconds=None, send_timeout_seconds=None,
            notes=("deterministic fake backend for infrastructure-demo; no real Zcash RPC or funds",),
        )

    def get_capabilities(self) -> BackendCapabilities:
        return self._caps

    def get_network_info(self) -> NetworkInfo:
        return NetworkInfo(
            network=NETWORK_TESTNET, chain="test", block_height=1000, backend_id="fake-lab-zcash",
            backend_version="/fake-lab:1.0.0/", protocol_version=None, subversion="/fake-lab:1.0.0/", connections=0,
        )

    def get_balance(self) -> BackendBalance:
        return BackendBalance(100_000_000, 100_000_000, 0, 0)

    def validate_address(self, address: str) -> dict[str, Any]:
        from .address import AddressError, classify_testnet_address

        try:
            info = classify_testnet_address(address)
        except AddressError as exc:
            return {"valid": False, "is_shielded": False, "address_type": None, "reason": exc.code}
        return {"valid": True, "is_shielded": info.is_shielded, "address_type": info.kind}

    def send_shielded_payment(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        return self.wallet.send_shielded(recipient, amount_zatoshis, memo)

    def get_transaction_status(self, txid: str) -> BackendTxStatus:
        status = self.wallet.transaction_status(txid)
        return BackendTxStatus(
            txid=txid, status=status.status, confirmations=status.confirmations,
            block_height=status.block_height, chain_tip=status.chain_tip, block_hash=status.block_hash, pool=status.pool,
        )

    def get_transaction_history(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        return self.wallet.list_transactions(count=count, skip=skip)

    def get_transaction_details(self, txid: str) -> dict[str, Any]:
        return {"txid": txid, "confirmations": 2}

    def get_block_height(self) -> int:
        return 1000

    def get_confirmations(self, txid: str) -> int:
        return 2


def _setup_kms(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    provider = LocalKeyProvider(root / "keys", DEMO_PASSPHRASE, scrypt_n=4096)
    store = KeyStore(root / "kms.sqlite3")
    service = KeyManagementService(store, provider, clock=lambda: NOW)
    admin = service.bootstrap_administrator("admin-primary", "Demo Administrator", now=NOW)
    team: dict[str, Any] = {"service": service, "store": store, "provider": provider, "admin": admin}
    for identity_id, role in (("treasury-1", "treasury"), ("compliance-1", "compliance"), ("risk-1", "risk")):
        identity = service.create_identity("admin-primary", identity_id, identity_id.title(), now=NOW)
        key = service.generate_key("admin-primary", identity_id, now=NOW)
        service.assign_role("admin-primary", identity_id, role, reason="demo provisioning", now=NOW)
        team[role] = {"identity": identity, "key": key}
    return team


def _make_intent(invoice_id: str) -> dict[str, Any]:
    return create_payment_intent(
        ISSUER, recipient_address=RECIPIENT, amount=20_000, invoice_id=invoice_id,
        purpose="Milestone 008 infrastructure demo (fake backend)", now=NOW, ttl_seconds=3_600,
    )


def _approve_execute(orchestrator: PaymentOrchestrator, engine: PolicyEngine, intent: dict[str, Any], now: int) -> Any:
    decision = engine.evaluate(intent, now=now)
    approvals = [
        create_approval(intent, TREASURY, "treasury", now=now, decision=decision),
        create_approval(intent, COMPLIANCE, "compliance", now=now, decision=decision),
    ]
    orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=now + 1)
    orchestrator.execute(intent, now=now + 2)
    return orchestrator.reconcile(intent["intent_id"], now=now + 3)


def _json_invoice(invoice_id: str) -> bytes:
    payload = {
        "invoice_id": invoice_id, "issuer_name": "Acme Ltd", "amount": "0.0002", "currency": "ZEC",
        "issue_date": "2027-01-01", "due_date": "2027-01-31", "payment_destination": RECIPIENT,
        "network": "zcash-testnet", "description": "Milestone 008 demo",
        "subtotal": "0.00019", "tax": "0.00001", "line_items": [{"description": "Consulting", "amount": "0.00019"}],
    }
    return json.dumps(sign_json_invoice(payload, ISSUER)).encode("utf-8")


def _snapshot_db_files(paths: dict[str, Path], target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    for name, path in paths.items():
        shutil.copyfile(path, target / f"{name}.sqlite3")


def _restore_db_files(paths: dict[str, Path], source: Path) -> None:
    for name, path in paths.items():
        shutil.copyfile(source / f"{name}.sqlite3", path)


def run_infrastructure_demo() -> dict[str, Any]:
    steps: list[dict[str, Any]] = []

    def add(name: str, passed: bool, evidence: Any) -> None:
        steps.append({"step": name, "passed": bool(passed), "status": "PASS" if passed else "FAIL", "evidence": evidence})

    try:
        with tempfile.TemporaryDirectory(prefix="cipherus-infra-demo-") as temp:
            root = Path(temp)
            # 1. Initialize test environment.
            team = _setup_kms(root / "kms")
            key_db = team["store"].path
            policy_db = root / "policy.sqlite3"
            payments_db = root / "payments.sqlite3"
            invoice_db = root / "invoice.sqlite3"
            fraud_db = root / "fraud.sqlite3"
            paths = {"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db, "kms": key_db}
            policy_store = PolicyStore(policy_db)
            policy = TreasuryPolicy()
            policy_store.add_policy(policy, now=NOW)
            engine = PolicyEngine(policy_store, clock=lambda: NOW + 10)
            wallet = LabWallet()
            backend = LabBackend()
            backend.wallet = wallet
            payment_store = PaymentStore(payments_db)
            orchestrator = PaymentOrchestrator(
                backend, payment_store, policy_engine=engine, min_confirmations=1,
                confirm_timeout_seconds=120, poll_interval_seconds=10, clock=lambda: NOW + 10, sleep=lambda _s: None,
            )
            provider = LocalAnchorProvider(
                root / "anchor", application_id=ANCHOR_APP, network=NETWORK_TESTNET, anchor_id="demo-local",
                private_key=ANCHOR_KEY, clock=lambda: NOW + 100,
            )
            manager = TrustStateManager(root / "trust_state.sqlite3", allowed_admins=("admin-primary",))
            gate = TrustGate(manager)
            orchestrator.trust_gate = gate
            add("initialize_test_environment", True, {"workspace": "temporary", "network": NETWORK_TESTNET, "policy_hash": policy.policy_hash, "local_anchor_provider": provider.get_capabilities().provider_type})

            # 2. Register backend adapter.
            caps = backend.get_capabilities()
            info = backend.get_network_info()
            add("register_zcash_backend", info.network == NETWORK_TESTNET and caps.backend_id == "fake-lab-zcash", {"backend_id": caps.backend_id, "provider_type": caps.provider_type, "network": info.network, "fake_only": True})

            # 3. Display capabilities.
            add("backend_capabilities", True, {
                "supports_send": caps.supports_send, "supports_shielded": caps.supports_shielded,
                "supports_transparent": caps.supports_transparent, "supports_orchard": caps.supports_orchard,
                "supports_sapling": caps.supports_sapling, "supports_ironwood": caps.supports_ironwood,
                "supports_memo": caps.supports_memo, "fee_reporting": caps.fee_reporting,
            })

            # 4. Create financial test records (KMS audit, payment, policy/reservation, invoice, fraud).
            team["service"].sign_with_key(team["treasury"]["key"]["key_id"], b"demo-audit", required_role="treasury", now=NOW + 1)
            intent1 = _make_intent("INV-INFRA-1")
            settled1 = _approve_execute(orchestrator, engine, intent1, NOW + 10)
            invoice_result = InvoiceIntelligence(invoice_db, clock=lambda: NOW).process_bytes(_json_invoice("INV-INFRA-1"), "invoice.json", now=NOW + 20)
            amounts = [21_000, 23_000, 22_000, 24_000, 21_500, 22_500]
            dates = ["2026-11-20", "2026-11-28", "2026-12-06", "2026-12-14", "2026-12-22", "2026-12-30"]
            history = tuple(
                HistoricalInvoice(invoice_id=f"INV-2026-{i:05d}", amount_minor=a, currency="ZEC", issue_date=d, recipient=RECIPIENT, verification_passed=True, duplicate_flagged=False, line_item_count=2, tax_ratio=0.1)
                for i, (a, d) in enumerate(zip(amounts, dates), 1)
            )
            context = FraudFeatureContext(
                invoice_id="INV-INFRA-1", issuer_name="Acme Ltd", amount_minor=20_000, currency="ZEC",
                issue_date="2027-01-01", due_date="2027-01-31", description="demo", recipient=RECIPIENT,
                subtotal_minor=19_000, tax_minor=1_000, line_item_count=1, verification_passed=True,
                history=history, trusted_issuer=True, now=NOW + 20,
            )
            ai = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW).assess_features(context, now=NOW + 20)
            combined = fuse_assessment(
                RiskAssessment(risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(), verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED", recommended_action="PROCEED_UNDER_TREASURY_POLICY"),
                ai,
            )
            assessment = persist_assessment(FraudStore(fraud_db), combined, invoice_record_id=invoice_result.record_id, created_at=NOW + 20)
            add("create_financial_records", settled1.status == "confirmed" and policy_store.get_reservation(settled1.policy_decision_id)["status"] == "committed", {
                "payment_status": settled1.status, "reservation": policy_store.get_reservation(settled1.policy_decision_id)["status"],
                "invoice_record": invoice_result.record_id, "fraud_assessment": assessment["assessment_id"], "policy_version": 1,
            })

            # 5. Record integrity evidence.
            integrity = verify_local_records({"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db}, key_db=key_db)
            add("record_integrity_evidence", integrity["valid"] is True, {
                "valid": integrity["valid"], "stores": {name: {"valid": rep.get("valid"), "journal_entries": rep.get("journal_entries"), "head_hash": rep.get("head_hash")} for name, rep in integrity["stores"].items()},
            })

            # 6. Create trust checkpoint.
            state1 = collect_local_state(policy_db=policy_db, key_db=key_db, store_paths={"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db})
            cp1 = create_checkpoint_from_local_state(provider, state1, created_at=NOW + 100, application_id=ANCHOR_APP, network=NETWORK_TESTNET)
            add("create_trust_checkpoint", cp1["sequence"] == 1 and provider.verify_checkpoint(cp1).valid is True, {
                "checkpoint_id": cp1["checkpoint_id"], "sequence": cp1["sequence"], "audit_event_count": cp1["audit_event_count"],
                "audit_head_hash": cp1["audit_head_hash"], "policy_version": cp1["treasury_policy_version"],
                "journal_heads": cp1["journal_heads"], "provider_independent": provider.get_capabilities().independent_trust_anchor,
            })

            # Save clean snapshot at cp1, then advance state and create cp2 (save cp2 clean snapshot).
            snap1 = root / "snapshot-cp1"
            _snapshot_db_files(paths, snap1)
            intent2 = _make_intent("INV-INFRA-2")
            settled2 = _approve_execute(orchestrator, engine, intent2, NOW + 30)
            team["service"].sign_with_key(team["treasury"]["key"]["key_id"], b"demo-audit-2", required_role="treasury", now=NOW + 31)
            state2 = collect_local_state(policy_db=policy_db, key_db=key_db, store_paths={"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db})
            cp2 = create_checkpoint_from_local_state(provider, state2, created_at=NOW + 200, application_id=ANCHOR_APP, network=NETWORK_TESTNET)
            snap2 = root / "snapshot-cp2"
            _snapshot_db_files(paths, snap2)

            # 7. Verify checkpoint and chain.
            chain = verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP, expected_network=NETWORK_TESTNET)
            evaluation0 = evaluate_trust(state2, provider, expected_application_id=ANCHOR_APP, expected_network=NETWORK_TESTNET, last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"])
            add("verify_checkpoint_and_chain", chain.valid is True and evaluation0.outcome == OUTCOME_TRUSTED, {
                "chain_valid": chain.valid, "checkpoint_count": chain.count, "latest_sequence": chain.latest_sequence,
                "latest_checkpoint_id": cp2["checkpoint_id"], "trust_outcome": evaluation0.outcome,
            })

            # 8. Modify a test financial record directly in SQLite.
            conn = sqlite3.connect(str(payments_db), isolation_level=None)
            try:
                conn.execute("UPDATE payments SET amount_zatoshis = 1 WHERE intent_id = ?", (intent1["intent_id"],))
            finally:
                conn.close()
            add("modify_financial_record", True, {"target": "payments.amount_zatoshis", "intent_id": intent1["intent_id"], "note": "simulated direct SQLite modification"})

            # 9. Detect record tampering.
            tampered = verify_local_records({"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db}, key_db=key_db)
            payment_errors = tampered["stores"]["payments"].get("errors", [])
            add("detect_record_tampering", tampered["valid"] is False and any(error.get("code") == "record_content_mismatch" for error in payment_errors), {
                "valid": tampered["valid"], "payment_errors": [error.get("code") for error in payment_errors],
            })

            # 10. Restore earlier local database snapshot (cp1 state) while anchor still has cp2.
            _restore_db_files(paths, snap1)
            add("restore_earlier_snapshot", True, {"restored_snapshot": "cp1", "latest_anchor_checkpoint_sequence": cp2["sequence"]})

            # 11. Detect rollback using trusted checkpoint.
            state_rolled = collect_local_state(policy_db=policy_db, key_db=key_db, store_paths={"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db})
            rollback_eval = evaluate_trust(state_rolled, provider, expected_application_id=ANCHOR_APP, expected_network=NETWORK_TESTNET, last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"])
            add("detect_rollback_with_trusted_checkpoint", rollback_eval.outcome == OUTCOME_ROLLBACK_DETECTED and not rollback_eval.valid, {
                "outcome": rollback_eval.outcome, "errors": [error.get("code") for error in rollback_eval.errors],
                "local_audit_count": state_rolled.audit_event_count, "trusted_audit_count": cp2["audit_event_count"],
            })

            # 12. Enter quarantine and verify security-critical operations are blocked.
            manager.record_trust_failure(rollback_eval.outcome, rollback_eval.message, now=NOW + 300)
            blocked = None
            try:
                orchestrator.approve(_make_intent("INV-INFRA-BLOCKED"), [], now=NOW + 301)
            except Exception as exc:  # noqa: BLE001
                blocked = getattr(exc, "code", type(exc).__name__)
            add("enter_quarantine", manager.state() == STATE_QUARANTINED and blocked == "operation_blocked_by_trust_state", {
                "state": manager.state(), "gate_state": gate.state, "payment_approval_error": blocked, "read_allowed": gate.is_allowed("audit"),
            })

            # 13. Explicit authorized recovery: begin, restore cp2-consistent state, verify, complete, resume.
            manager.begin_recovery(
                "admin-primary", "restore databases from verified cp2 snapshot", checkpoint_id=cp2["checkpoint_id"],
                checkpoint_sequence=cp2["sequence"], affected_records=["policy", "payments", "kms", "invoice", "fraud"], now=NOW + 302,
            )
            pending_state = manager.state()
            _restore_db_files(paths, snap2)
            # Fresh engine/orchestrator references on restored files (as after restart).
            restored_policy_store = PolicyStore(policy_db, trust_gate=gate)
            restored_engine = PolicyEngine(restored_policy_store, clock=lambda: NOW + 310)
            restored_payment_store = PaymentStore(payments_db)
            restored_wallet = LabWallet()
            restored_backend = LabBackend()
            restored_backend.wallet = restored_wallet
            restored_orchestrator = PaymentOrchestrator(
                restored_backend, restored_payment_store, policy_engine=restored_engine, trust_gate=gate,
                min_confirmations=1, confirm_timeout_seconds=120, poll_interval_seconds=10, clock=lambda: NOW + 310, sleep=lambda _s: None,
            )
            state_restored = collect_local_state(policy_db=policy_db, key_db=key_db, store_paths={"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db})
            verified = evaluate_trust(state_restored, provider, expected_application_id=ANCHOR_APP, expected_network=NETWORK_TESTNET, last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"])
            manager.complete_recovery(
                "admin-primary", "integrity and checkpoint verification passed", verification_outcome=verified.outcome,
                checkpoint_id=cp2["checkpoint_id"], checkpoint_sequence=cp2["sequence"],
                affected_records=["policy", "payments", "kms", "invoice", "fraud"], now=NOW + 303,
            )
            recovered_state = manager.state()
            manager.resume("admin-primary", "resume normal operations after recovery", now=NOW + 304)
            # New payment after recovery succeeds, proving gate re-opened in NORMAL.
            post_intent = _make_intent("INV-INFRA-AFTER-RECOVERY")
            post_settled = _approve_execute(restored_orchestrator, restored_engine, post_intent, NOW + 310)
            events_ok = manager.verify_events()
            add("safe_recovery_with_explicit_authorization", pending_state == "RECOVERY_PENDING" and recovered_state == STATE_RECOVERED and manager.state() == STATE_NORMAL and post_settled.status == "confirmed" and events_ok["valid"] is True, {
                "begin_state": "RECOVERY_PENDING", "recovered_state": recovered_state, "final_state": manager.state(),
                "recovery_events": events_ok["event_count"], "recovery_log_valid": events_ok["valid"],
                "actor": "admin-primary", "checkpoint_id": cp2["checkpoint_id"], "post_recovery_payment": post_settled.status,
            })

            # 14. Final integrity state: verify checkpoints, records and trust evaluation.
            final_records = verify_local_records({"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db}, key_db=key_db)
            final_state = collect_local_state(policy_db=policy_db, key_db=key_db, store_paths={"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db})
            final_eval = evaluate_trust(final_state, provider, expected_application_id=ANCHOR_APP, expected_network=NETWORK_TESTNET, last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"])
            final_chain = verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP, expected_network=NETWORK_TESTNET)
            add("verify_final_integrity_state", final_records["valid"] is True and final_eval.valid is True and final_eval.outcome == OUTCOME_TRUSTED and final_chain.valid is True, {
                "records_valid": final_records["valid"], "trust_outcome": final_eval.outcome, "checkpoint_chain_valid": final_chain.valid,
                "uncheckpointed": final_eval.uncheckpointed, "local_anchor_independent": provider.get_capabilities().independent_trust_anchor,
                "local_anchor_rollback_protected": provider.get_capabilities().rollback_protected,
            })
    except Exception as exc:  # noqa: BLE001 - demo reports explicit failure and exits nonzero
        message = f"{type(exc).__name__}: {exc}".replace(CANARY, "[REDACTED]").replace(DEMO_PASSPHRASE, "[REDACTED]")
        steps.append({"step": "unexpected_failure", "passed": False, "status": "FAIL", "evidence": message})
    passed = sum(1 for step in steps if step["passed"])
    ok = passed == len(STEP_NAMES) and len(steps) == len(STEP_NAMES) and all(step["passed"] for step in steps)
    return {
        "ok": ok,
        "demo": "infrastructure-external-trust-layer",
        "network": "none (deterministic fake backend; local development anchor; no real Zcash transaction)",
        "fake_backend_only": True,
        "trust_anchor_provider": "local_development_file_store",
        "independent_trust_anchor": False,
        "rollback_protected": False,
        "steps": steps,
        "passed": passed,
        "failed": len(steps) - passed,
        "total": len(STEP_NAMES),
    }
