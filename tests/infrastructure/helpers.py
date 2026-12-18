"""Reusable deterministic fixtures for Milestone 008 infrastructure tests."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.payments import PaymentStore
from cipherus.policy_store import PolicyStore
from cipherus.record_integrity import IntegrityReport
from cipherus.trust_anchor import (
    checkpoint_fields_from_state,
    collect_local_state,
    create_checkpoint_from_local_state,
    evaluate_trust,
    verify_local_records,
)
from cipherus.trust_checkpoint import ZERO_HASH
from cipherus.trust_recovery import TrustGate, TrustStateManager
from cipherus.zcash_backend import (
    BACKEND_API_VERSION,
    NETWORK_TESTNET,
    BackendBalance,
    BackendCapabilities,
    BackendTxStatus,
    NetworkInfo,
    ZcashBackend,
    ZcashBackendError,
)
from key_fixtures import NOW, setup_team
from security.fault_injection import FaultyWallet, PolicyStack, make_intent, tx_status

TXID = "ab" * 32
TXID2 = "cd" * 32
BLOCK_HASH = "00" * 32
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
OTHER_RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
ANCHOR_KEY = bytes([7]) * 32
ANCHOR_APP_ID = "cipherus"
ANCHOR_NETWORK = NETWORK_TESTNET


def make_capabilities(**overrides: Any) -> BackendCapabilities:
    base = BackendCapabilities(
        api_version=BACKEND_API_VERSION,
        backend_id="fake-zcash",
        provider_type="fake_test",
        network=NETWORK_TESTNET,
        supports_send=True,
        supports_shielded=True,
        supports_transparent=False,
        supports_orchard=True,
        supports_sapling=True,
        supports_ironwood=None,
        supports_memo=True,
        supports_history=True,
        supports_transaction_details=True,
        supports_address_validation=True,
        supports_balance=True,
        supports_network_info=True,
        fee_reporting=False,
        pool_selection_control=False,
        rpc_timeout_seconds=5.0,
        send_timeout_seconds=10.0,
        notes=("deterministic fake backend for tests",),
    )
    return replace(base, **overrides)


def make_status(
    *,
    txid: str = TXID,
    confirmations: int = 1,
    block_height: int | None = 100,
    block_hash: str | None = BLOCK_HASH,
    tip: int = 101,
) -> BackendTxStatus:
    if confirmations < 0:
        status = "expired"
    elif confirmations == 0:
        status = "pending"
    else:
        status = "confirmed"
    return BackendTxStatus(
        txid=txid, status=status, confirmations=confirmations, block_height=block_height if confirmations > 0 else None,
        chain_tip=tip, block_hash=block_hash if confirmations > 0 else None, pool="ironwood" if confirmations > 0 else None,
    )


class FakeBackend(ZcashBackend):
    """Configurable deterministic backend double exercising the full backend contract."""

    def __init__(self, **overrides: Any):
        self.capabilities = make_capabilities(**{k: v for k, v in overrides.items() if k in BackendCapabilities.__dataclass_fields__})
        self.override_capabilities = overrides.pop("capability_override", None)
        if self.override_capabilities is not None:
            self.capabilities = self.override_capabilities
        self.network_info = overrides.get("network_info") or NetworkInfo(
            network=NETWORK_TESTNET, chain="test", block_height=1000, backend_id=self.capabilities.backend_id,
            backend_version="/fake:1.0.0/", protocol_version=170200, subversion="/fake:1.0.0/", connections=1,
        )
        self.balance = overrides.get("balance") or BackendBalance(100_000, 100_000, 0, 0)
        self.statuses: list[Any] = list(overrides.get("statuses") or [make_status()])
        self.history: Any = overrides.get("history", [])
        self.details: Any = overrides.get("details", {"txid": TXID, "confirmations": 1})
        self.send_behavior: Any = overrides.get("send_behavior")
        self.address_result: dict[str, Any] | None = overrides.get("address_result")
        self.height: int = int(overrides.get("height", 1000))
        self.network_error: Any = overrides.get("network_error")
        self.history_error: Any = overrides.get("history_error")
        self.status_error: Any = overrides.get("status_error")
        self.balance_error: Any = overrides.get("balance_error")
        self.send_calls: list[tuple[str, int, str]] = []
        self.status_calls: list[str] = []
        self.history_calls: int = 0
        self.method_calls: list[str] = []

    def get_capabilities(self) -> BackendCapabilities:
        self.method_calls.append("get_capabilities")
        return self.capabilities

    def get_network_info(self) -> NetworkInfo:
        self.method_calls.append("get_network_info")
        if self.network_error is not None:
            raise self.network_error
        self.require_capability("supports_network_info", "get_network_info")
        return self.network_info

    def get_balance(self) -> BackendBalance:
        self.method_calls.append("get_balance")
        if self.balance_error is not None:
            raise self.balance_error
        self.require_capability("supports_balance", "get_balance")
        return self.balance

    def validate_address(self, address: str) -> dict[str, Any]:
        self.method_calls.append("validate_address")
        self.require_capability("supports_address_validation", "validate_address")
        if self.address_result is not None:
            return dict(self.address_result)
        return {"valid": address == RECIPIENT, "is_shielded": address == RECIPIENT, "address_type": "unified", "network": NETWORK_TESTNET}

    def send_shielded_payment(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.method_calls.append("send_shielded_payment")
        self.require_capability("supports_send", "send_shielded_payment")
        self.require_capability("supports_shielded", "send_shielded_payment")
        if memo:
            self.require_capability("supports_memo", "send_shielded_payment with memo")
        self.require_network(NETWORK_TESTNET)
        self.send_calls.append((recipient, amount_zatoshis, memo))
        behavior = self.send_behavior
        if isinstance(behavior, BaseException):
            raise behavior
        if isinstance(behavior, type) and issubclass(behavior, BaseException):
            raise behavior("injected backend send failure")
        if callable(behavior):
            return behavior(recipient, amount_zatoshis, memo)
        if behavior is not None:
            return behavior
        return TXID

    def get_transaction_status(self, txid: str) -> BackendTxStatus:
        self.method_calls.append("get_transaction_status")
        self.status_calls.append(txid)
        if self.status_error is not None:
            raise self.status_error
        from cipherus.zcash_backend import is_canonical_txid

        if not is_canonical_txid(txid):
            raise ZcashBackendError("invalid_txid", "txid must be canonical 64-character lowercase hex")
        item = self.statuses[0] if len(self.statuses) == 1 else self.statuses.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            item = item(txid)
        if isinstance(item, SimpleNamespace):
            confirmations = getattr(item, "confirmations", 0)
            data = BackendTxStatus(
                txid=getattr(item, "txid", txid), status=getattr(item, "status", "unknown"),
                confirmations=confirmations, block_height=getattr(item, "block_height", None),
                chain_tip=getattr(item, "chain_tip", 1000), block_hash=getattr(item, "block_hash", None),
                pool=getattr(item, "pool", None),
            )
            return data
        return item

    def get_transaction_history(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        self.method_calls.append("get_transaction_history")
        if self.history_error is not None:
            raise self.history_error
        self.require_capability("supports_history", "get_transaction_history")
        self.history_calls += 1
        if callable(self.history):
            return self.history()
        return list(self.history)

    def get_transaction_details(self, txid: str) -> dict[str, Any]:
        self.method_calls.append("get_transaction_details")
        self.require_capability("supports_transaction_details", "get_transaction_details")
        from cipherus.zcash_backend import is_canonical_txid

        if not is_canonical_txid(txid):
            raise ZcashBackendError("invalid_txid", "txid must be canonical 64-character lowercase hex")
        if isinstance(self.details, BaseException):
            raise self.details
        return dict(self.details) if isinstance(self.details, dict) else self.details

    def get_block_height(self) -> int:
        self.method_calls.append("get_block_height")
        return self.height

    def get_confirmations(self, txid: str) -> int:
        return self.get_transaction_status(txid).confirmations


class StateEnvironment:
    """Temporary CIPHERUS state used by trust-anchor/record-integrity tests."""

    def __init__(self, root: Path, *, with_records: bool = True, anchor_private_key: Any = ANCHOR_KEY):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        kms_root = self.root / "kms"
        self.team = setup_team(kms_root, clock_now=NOW)
        self.key_db = self.team["store"].path
        self.policy_db = self.root / "policy.sqlite3"
        self.payments_db = self.root / "payments.sqlite3"
        self.invoice_db = self.root / "invoice.sqlite3"
        self.fraud_db = self.root / "fraud.sqlite3"
        self.anchor_dir = self.root / "anchor"
        self.recovery_db = self.root / "trust_state.sqlite3"
        import hashlib as _hashlib

        self.stack = PolicyStack(
            self.root / "app", name="state",
            wallet=FaultyWallet(
                send_behavior=lambda recipient, amount, memo: _hashlib.sha256(memo.encode()).hexdigest(),
                statuses=[lambda txid: tx_status(2, txid=txid)],
            ),
            key_management=None,
        )
        # Move stack stores to canonical paths so tests can snapshot/restore them individually.
        import shutil

        shutil.move(str(self.root / "app" / "state.sqlite3"), self.policy_db)
        shutil.move(str(self.root / "app" / "state-payments.sqlite3"), self.payments_db)
        self.stack.policy_store = PolicyStore(self.policy_db)
        self.stack.payment_store = PaymentStore(self.payments_db)
        from cipherus.policy import PolicyEngine
        from cipherus.payments import PaymentOrchestrator

        self.stack.engine = PolicyEngine(self.stack.policy_store, clock=lambda: NOW)
        self.stack.orchestrator = PaymentOrchestrator(
            self.stack.wallet, self.stack.payment_store, policy_engine=self.stack.engine,
            clock=lambda: NOW, sleep=lambda _s: None, min_confirmations=1, confirm_timeout_seconds=120,
            poll_interval_seconds=10,
        )
        self.intent: dict[str, Any] | None = None
        self.decision_id: str | None = None
        if with_records:
            self.create_records()
        self.provider = LocalAnchorProvider(
            self.anchor_dir, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="test-anchor",
            private_key=anchor_private_key, clock=lambda: NOW + 100,
        )
        self.manager = TrustStateManager(self.recovery_db, allowed_admins=("admin-primary",))
        self.gate = TrustGate(self.manager)

    def create_records(self) -> None:
        # KMS audit event
        service = self.team["service"]
        service.sign_with_key(self.team["treasury"]["key"]["key_id"], b"m008", required_role="treasury", now=NOW + 1)
        intent = make_intent(invoice_id="INV-M008-1")
        decision = self.stack.engine.evaluate(intent, now=NOW + 1)
        from security.fault_injection import approval_set

        approvals = approval_set(intent, decision, now=NOW + 1)
        self.stack.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
        self.stack.orchestrator.execute(intent, now=NOW + 3)
        self.stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 4)
        self.intent = intent
        self.decision_id = decision.decision_id

    def add_payment(self, invoice_id: str, *, now: int = NOW + 20) -> dict[str, Any]:
        from security.fault_injection import approval_set

        intent = make_intent(invoice_id=invoice_id)
        decision = self.stack.engine.evaluate(intent, now=now)
        self.stack.orchestrator.approve(
            intent, approval_set(intent, decision, now=now), decision_id=decision.decision_id, now=now + 1
        )
        self.stack.orchestrator.execute(intent, now=now + 2)
        self.stack.orchestrator.reconcile(intent["intent_id"], now=now + 3)
        return intent

    @property
    def store_paths(self) -> dict[str, Path]:
        return {
            "policy": self.policy_db,
            "payments": self.payments_db,
            "invoice": self.invoice_db,
            "fraud": self.fraud_db,
        }

    def add_invoice_and_fraud_records(self) -> tuple[str, str]:
        from fraud_fixtures import make_context
        from invoice_fixtures import signed_json_bytes
        from cipherus.fraud_intelligence import FraudIntelligence, fuse_assessment, persist_assessment
        from cipherus.fraud_store import FraudStore
        from cipherus.fraud_training import DEFAULT_MODEL_DIR
        from cipherus.invoice_risk import RiskAssessment

        result = InvoiceIntelligence(self.invoice_db, clock=lambda: NOW).process_bytes(
            signed_json_bytes(invoice_id="INV-M008-INV"), "invoice.json", now=NOW + 5
        )
        ai = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW).assess_features(make_context(), now=NOW + 5)
        combined = fuse_assessment(
            RiskAssessment(
                risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(),
                verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED",
                recommended_action="PROCEED_UNDER_TREASURY_POLICY",
            ),
            ai,
        )
        assessment = persist_assessment(FraudStore(self.fraud_db), combined, invoice_record_id=result.record_id, created_at=NOW + 5)
        return result.record_id, assessment["assessment_id"]

    def snapshot(self) -> dict[str, dict[str, Any]]:
        state = collect_local_state(
            policy_db=self.policy_db, key_db=self.key_db, store_paths=self.store_paths
        )
        return state.to_dict()

    def checkpoint(self) -> dict[str, Any]:
        state = collect_local_state(policy_db=self.policy_db, key_db=self.key_db, store_paths=self.store_paths)
        return create_checkpoint_from_local_state(
            self.provider, state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK
        )

    def evaluate(self) -> Any:
        state = collect_local_state(policy_db=self.policy_db, key_db=self.key_db, store_paths=self.store_paths)
        return evaluate_trust(
            state, self.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK
        )

    def verify_records(self) -> dict[str, Any]:
        existing = {name: path for name, path in self.store_paths.items() if Path(path).exists()}
        return verify_local_records(existing, key_db=self.key_db)


def create_invoice_and_fraud_records(env: StateEnvironment) -> tuple[str, str]:
    return env.add_invoice_and_fraud_records()
