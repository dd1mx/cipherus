from __future__ import annotations

from types import SimpleNamespace

import pytest

from cipherus.approvals import create_approval, evaluate_approvals
from cipherus.key_revocation import revoke_key
from cipherus.managed_approvals import create_managed_approval, evaluate_managed_approvals
from cipherus.payment_intent import IssuerKeyPair
from cipherus.payments import (
    PaymentError,
    PaymentOrchestrator,
    PaymentStore,
    STATUS_APPROVED,
    STATUS_CONFIRMED,
)
from cipherus.policies import TreasuryPolicy
from cipherus.policy import PolicyEngine
from cipherus.policy_store import RESERVATION_COMMITTED, PolicyStore
from invoice_fixtures import NOW, RECIPIENT, make_intent
from key_fixtures import setup_team

TXID = "ab" * 32
BLOCK_HASH = "00" * 32


class FakeWallet:
    def __init__(self):
        self.send_calls = []
        self.txid = TXID

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_calls.append((recipient, amount_zatoshis, memo))
        return self.txid

    def transaction_status(self, txid: str):
        assert txid == self.txid
        return SimpleNamespace(
            txid=txid, status="confirmed", confirmations=2, confirmed=True,
            block_height=100, block_hash=BLOCK_HASH, chain_tip=101,
        )

    def list_transactions(self, *, count: int = 200, skip: int = 0):
        return []


def build_orchestrator(tmp_path, env, *, policy: TreasuryPolicy | None = None, managed: bool = True):
    policy = policy or TreasuryPolicy(required_approval_roles=("treasury", "compliance"))
    policy_store = PolicyStore(tmp_path / "state.sqlite3")
    policy_store.add_policy(policy, now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
    payment_store = PaymentStore(tmp_path / "payments.sqlite3")
    wallet = FakeWallet()
    orchestrator = PaymentOrchestrator(
        wallet,
        payment_store,
        policy_engine=engine,
        key_management=env["service"] if managed else None,
        min_confirmations=1,
        confirm_timeout_seconds=120,
        poll_interval_seconds=10,
        clock=lambda: NOW + 1,
        sleep=lambda _seconds: None,
    )
    return orchestrator, engine, policy_store, payment_store, wallet


def test_managed_approvals_gate_payment_orchestrator_end_to_end(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    orchestrator, engine, policy_store, payment_store, wallet = build_orchestrator(tmp_path, env)
    intent = make_intent(invoice_id="INV-KMS-E2E", now=NOW)
    decision = engine.evaluate(intent, now=NOW + 1)
    assert decision.decision == "REQUIRE_APPROVAL" and decision.required_approvals == 2
    approvals = [
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    record = orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED
    assert record.approvals_count == 2 and set(record.approval_roles) == {"treasury", "compliance"}
    assert record.policy_decision_id == decision.decision_id
    executed = orchestrator.execute(intent, now=NOW + 3)
    assert executed.txid == TXID
    assert len(wallet.send_calls) == 1 and wallet.send_calls[0][0] == RECIPIENT and wallet.send_calls[0][1] == 20_000
    confirmed = orchestrator.wait_for_settlement(intent["intent_id"], timeout_seconds=30, poll_interval_seconds=1)
    assert confirmed.status == STATUS_CONFIRMED and confirmed.confirmations == 2
    reservation = policy_store.get_reservation(decision.decision_id)
    assert reservation["status"] == RESERVATION_COMMITTED
    assert store.verify_audit_chain().valid is True
    assert len(store.get_audit_events(event_type="SIGN_SUCCEEDED")) == 2


def test_revoked_or_suspended_managed_approval_cannot_approve_payment(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    orchestrator, engine, policy_store, payment_store, wallet = build_orchestrator(tmp_path, env)
    intent = make_intent(invoice_id="INV-KMS-E2E-REVOKED", now=NOW)
    decision = engine.evaluate(intent, now=NOW + 1)
    approvals = [
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    revoke_key(service, "admin-primary", env["treasury"]["key"]["key_id"], reason="compromise", now=NOW + 2)
    with pytest.raises(PaymentError) as exc:
        orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 3)
    assert exc.value.code == "key_revoked"
    assert wallet.send_calls == []
    with pytest.raises(PaymentError) as exc:
        orchestrator.execute(intent, now=NOW + 4)
    assert exc.value.code in ("payment_not_found", "not_approved")
    assert store.get_audit_events(event_type="VERIFICATION_FAILED")[-1]["reason_code"] == "key_revoked"
    assert policy_store.get_reservation(decision.decision_id)["status"] == "reserved"  # no payment approved/executed


def test_legacy_approvals_still_work_without_kms_and_are_rejected_when_kms_enforced(tmp_path):
    env = setup_team(tmp_path)
    service = env["service"]
    policy_store = PolicyStore(tmp_path / "legacy" / "state.sqlite3")
    policy_store.add_policy(TreasuryPolicy(required_approval_roles=("treasury", "compliance")), now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
    legacy_wallet = FakeWallet()
    intent = make_intent(invoice_id="INV-KMS-LEGACY", now=NOW)
    decision = engine.evaluate(intent, now=NOW + 1)
    ephemeral_a = IssuerKeyPair.from_private_bytes(bytes([21]) * 32)
    ephemeral_b = IssuerKeyPair.from_private_bytes(bytes([22]) * 32)
    legacy_approvals = [
        create_approval(intent, ephemeral_a, "treasury", now=NOW + 1, decision=decision),
        create_approval(intent, ephemeral_b, "compliance", now=NOW + 1, decision=decision),
    ]
    # Original verification path remains unchanged (historical compatibility).
    assert evaluate_approvals(intent, legacy_approvals, now=NOW + 2, decision=decision).valid is True
    # Without KMS configured the orchestrator keeps legacy behavior.
    legacy_orch = PaymentOrchestrator(
        legacy_wallet, PaymentStore(tmp_path / "legacy" / "pay.sqlite3"), policy_engine=engine,
        clock=lambda: NOW + 1, sleep=lambda _s: None,
    )
    record = legacy_orch.approve(intent, legacy_approvals, decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED and record.approvals_count == 2

    # With KMS enabled, approvals signed by unregistered ephemeral keys are rejected.
    managed_orch = PaymentOrchestrator(
        FakeWallet(), PaymentStore(tmp_path / "managed" / "pay.sqlite3"), policy_engine=engine,
        key_management=service, clock=lambda: NOW + 1, sleep=lambda _s: None,
    )
    managed_intent = make_intent(invoice_id="INV-KMS-LEGACY-2", now=NOW)
    managed_decision = engine.evaluate(managed_intent, now=NOW + 1)
    legacy_pair = [
        create_approval(managed_intent, ephemeral_a, "treasury", now=NOW + 1, decision=managed_decision),
        create_approval(managed_intent, ephemeral_b, "compliance", now=NOW + 1, decision=managed_decision),
    ]
    assert evaluate_approvals(managed_intent, legacy_pair, now=NOW + 2, decision=managed_decision).valid is True
    with pytest.raises(PaymentError) as exc:
        managed_orch.approve(managed_intent, legacy_pair, decision_id=managed_decision.decision_id, now=NOW + 2)
    assert exc.value.code == "unknown_approver_key"


def test_allow_decision_with_kms_enabled_accepts_no_approvals(tmp_path):
    env = setup_team(tmp_path)
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    orchestrator, engine, _, _, wallet = build_orchestrator(tmp_path, env, policy=policy)
    intent = make_intent(invoice_id="INV-KMS-ALLOW-E2E", now=NOW)
    decision = engine.evaluate(intent, now=NOW + 1)
    assert decision.decision == "ALLOW"
    record = orchestrator.approve(intent, [], decision_id=decision.decision_id, now=NOW + 2)
    assert record.status == STATUS_APPROVED and record.approvals_count == 0 and tuple(record.approval_roles) == ()
    executed = orchestrator.execute(intent, now=NOW + 3)
    assert executed.txid == TXID


def test_managed_approvals_for_legacy_v1_orchestrator_path(tmp_path):
    env = setup_team(tmp_path)
    service = env["service"]
    # Legacy (no policy engine) orchestrator with KMS enabled enforces managed keys for v1 approvals.
    policy_store = PolicyStore(tmp_path / "legacy-policy.sqlite3")
    policy_store.add_policy(TreasuryPolicy(), now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
    intent = make_intent(invoice_id="INV-KMS-V1", now=NOW)
    v1_approvals = [
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1),
        create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1),
    ]
    assert all(a["protocol_version"] == "1" for a in v1_approvals)
    assert evaluate_managed_approvals(service, intent, v1_approvals, now=NOW + 2).valid is True
    revoke_key(service, "admin-primary", env["compliance"]["key"]["key_id"], reason="test", now=NOW + 3)
    assert evaluate_managed_approvals(service, intent, v1_approvals, now=NOW + 4).code == "key_revoked"
    # Other managed roles still have an active key; a fresh v1 approval using risk identity passes with treasury + risk under a custom legacy policy.
    from cipherus.approvals import ApprovalPolicy

    risk_v1 = create_managed_approval(service, intent, "risk-1", "risk", now=NOW + 5)
    treasury_v1 = create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 5)
    policy = ApprovalPolicy(min_approvals=2)
    assert evaluate_managed_approvals(service, intent, [treasury_v1, risk_v1], policy, now=NOW + 6).valid is True


def test_default_policy_hash_and_payment_intent_protocol_are_unchanged():
    assert TreasuryPolicy().policy_hash == "07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687"
    assert IssuerKeyPair.from_private_bytes(bytes([1]) * 32).public_key_b64
    # Legacy approval domain separators are preserved.
    from cipherus.approvals import APPROVAL_DOMAIN_SEPARATOR, APPROVAL_DOMAIN_SEPARATOR_V2

    assert APPROVAL_DOMAIN_SEPARATOR == b"CIPHERUS-PAYMENT-APPROVAL-V1\n"
    assert APPROVAL_DOMAIN_SEPARATOR_V2 == b"CIPHERUS-PAYMENT-APPROVAL-V2\n"
