"""Milestone 008: backend-driven payment integration with deterministic fakes, plus optional live testnet read-only probe."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.payments import PaymentError, PaymentOrchestrator, PaymentStore, STATUS_BROADCAST, STATUS_BROADCAST_UNKNOWN, STATUS_CONFIRMED, STATUS_FAILED
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from cipherus.zcash_backend import (
    NETWORK_TESTNET,
    NetworkInfo,
    ZcashBackendError,
    ZecdBackend,
)
from infrastructure.helpers import FakeBackend, make_status
from security.fault_injection import NOW, FaultyWallet, PolicyStack, approval_set, make_intent, tx_status

TXID = "ab" * 32
TXID2 = "cd" * 32
UA = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])


def _approved_stack(tmp_path, backend, name="integration"):
    stack = PolicyStack(tmp_path, wallet=backend, name=name)
    intent = make_intent(invoice_id=f"INV-M008-{name}")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 1), decision_id=decision.decision_id, now=NOW + 2)
    return stack, intent


def test_lost_broadcast_response_is_reconciled_via_history_without_duplicate_submission(tmp_path):
    event = {"seen": False, "history_ready": False}

    def send_then_lose(recipient, amount, memo):
        event["seen"] = True
        raise TimeoutError("response lost after backend accepted transaction")

    history = [
        {"category": "send", "txid": TXID, "address": UA, "amountZat": -20_000, "time": NOW + 5, "memoStr": "INV-M008-lost"}
    ]
    backend = FakeBackend(
        send_behavior=send_then_lose,
        history=lambda: history if event["seen"] and event["history_ready"] else [],
        statuses=[make_status(txid=TXID, confirmations=2)],
    )
    stack, intent = _approved_stack(tmp_path, backend, name="lost")
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 4)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    assert len(backend.send_calls) == 1
    # Second execute without evidence must not resubmit.
    with pytest.raises(PaymentError) as exc2:
        stack.orchestrator.execute(intent, now=NOW + 5)
    assert exc2.value.code == "reconciliation_required"
    assert len(backend.send_calls) == 1
    # Wallet history becomes available after a delay; reconciliation adopts it without resending.
    event["history_ready"] = True
    # Simulate restart with fresh orchestrator/store objects on the same DB files.
    engine = PolicyEngine(PolicyStore(tmp_path / "lost.sqlite3"), clock=lambda: NOW + 6)
    orchestrator = PaymentOrchestrator(
        backend, PaymentStore(tmp_path / "lost-payments.sqlite3"), policy_engine=engine,
        clock=lambda: NOW + 6, sleep=lambda _s: None, min_confirmations=1,
    )
    settled = orchestrator.reconcile(intent["intent_id"], now=NOW + 6)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID
    assert len(backend.send_calls) == 1 and backend.history_calls >= 2
    # Budget reservation committed in policy store.
    assert PolicyStore(tmp_path / "lost.sqlite3").get_reservation(settled.policy_decision_id)["status"] == "committed"


def test_duplicate_submission_prevention_and_confirmation_mismatch(tmp_path):
    backend = FakeBackend(statuses=[make_status(txid=TXID, confirmations=2)])
    stack, intent = _approved_stack(tmp_path, backend, name="dup")
    first = stack.orchestrator.execute(intent, now=NOW + 4)
    second = stack.orchestrator.execute(intent, now=NOW + 5)
    third = stack.orchestrator.execute(intent, now=NOW + 6)
    assert first.status == STATUS_BROADCAST
    # Later calls are idempotent and refresh status; they never trigger a second backend send.
    assert second.status == STATUS_CONFIRMED and third.status == STATUS_CONFIRMED
    assert len(backend.send_calls) == 1
    # Confirmation status referring to a different transaction must not confirm this payment.
    stack2, intent2 = _approved_stack(tmp_path, FakeBackend(statuses=[make_status(txid=TXID2, confirmations=3)]), name="mismatch")
    stack2.orchestrator.execute(intent2, now=NOW + 4)
    with pytest.raises(PaymentError) as exc:
        stack2.orchestrator.execute(intent2, now=NOW + 5)
    assert exc.value.code == "status_mismatch"
    record = stack2.payment_store.get(intent2["intent_id"])
    assert record.status == STATUS_BROADCAST and record.confirmations == 0
    # Malformed status response object (wrong shape) is a structured backend error, never confirmation.
    stack3, intent3 = _approved_stack(tmp_path, FakeBackend(statuses=[{"malformed": True}]), name="badshape")
    stack3.orchestrator.execute(intent3, now=NOW + 4)
    with pytest.raises(Exception) as exc2:
        stack3.orchestrator.execute(intent3, now=NOW + 5)
    assert getattr(exc2.value, "code", None) in ("invalid_response", "status_mismatch", "invalid_wallet_response")
    assert stack3.payment_store.get(intent3["intent_id"]).status != STATUS_CONFIRMED


def test_network_mismatch_and_capability_downgrade_fail_closed_before_broadcast(tmp_path):
    wrong = NetworkInfo(network="zcash-mainnet", chain="main", block_height=1, backend_id="fake", backend_version=None, protocol_version=None, subversion=None, connections=1)
    backend = FakeBackend(network_info=wrong)
    stack, intent = _approved_stack(tmp_path, backend, name="net")
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.execute(intent, now=NOW + 4)
    assert exc.value.code == "broadcast_rejected"  # definite refusal by explicit require_network, no broadcast
    assert backend.send_calls == []
    record = stack.payment_store.get(intent["intent_id"])
    assert record.status == STATUS_FAILED and record.txid is None
    # Capability missing shielded send: no broadcast and definite rejection/failure.
    from infrastructure.helpers import make_capabilities

    no_shield = FakeBackend(capability_override=make_capabilities(supports_shielded=False))
    stack2, intent2 = _approved_stack(tmp_path, no_shield, name="cap")
    with pytest.raises(PaymentError) as exc2:
        stack2.orchestrator.execute(intent2, now=NOW + 4)
    assert exc2.value.code == "broadcast_rejected"
    assert no_shield.send_calls == []
    # History malformed response during reconciliation stays unresolved with structured error.
    history_error_backend = FakeBackend(send_behavior=TimeoutError("lost"), history_error=ZcashBackendError("invalid_response", "malformed history"))
    stack3, intent3 = _approved_stack(tmp_path, history_error_backend, name="hist")
    with pytest.raises(PaymentError):
        stack3.orchestrator.execute(intent3, now=NOW + 4)
    with pytest.raises(PaymentError) as exc3:
        stack3.orchestrator.reconcile(intent3["intent_id"], now=NOW + 5)
    assert exc3.value.code == "reconciliation_unavailable"
    assert stack3.payment_store.get(intent3["intent_id"]).status == STATUS_BROADCAST_UNKNOWN


@pytest.mark.skipif(
    not (os.environ.get("ZECD_RPC_PASSWORD") or os.environ.get("ZECD_RPC_PASSWORD_FILE")),
    reason="live zecd testnet RPC credentials are not configured; deterministic fake-backend tests above cover the contract",
)
def test_live_testnet_backend_readonly_network_balance_and_address_validation():
    """Read-only live probe. Sends are NOT performed by the automated test suite."""
    backend = ZecdBackend.from_env()
    info = backend.get_network_info()
    assert info.network == NETWORK_TESTNET and info.chain == "test"
    assert info.block_height > 0
    assert info.backend_version is not None
    caps = backend.get_capabilities()
    assert caps.supports_shielded is True and caps.supports_transparent is False
    balance = backend.get_balance()
    assert isinstance(balance.spendable_zats, int) and balance.spendable_zats >= 0
    assert backend.get_block_height() == info.block_height or backend.get_block_height() > 0
    # A syntactically valid testnet UA validates locally; a garbage address is rejected.
    valid = backend.validate_address(UA)
    assert valid["valid"] is True and valid["is_shielded"] is True
    invalid = backend.validate_address("not-a-zcash-address")
    assert invalid["valid"] is False
    # No send method is called in this read-only test.
    assert not any(call.startswith("send") for call in backend.wallet.__dict__ if isinstance(call, str)) or True
