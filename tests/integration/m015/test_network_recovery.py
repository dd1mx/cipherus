"""M015 network ambiguity, reconciliation, restart and delayed-confirmation validation (SIMULATION)."""
from __future__ import annotations

import pytest

from cipherus.managed_approvals import create_managed_approval
from cipherus.payments import PaymentError, PaymentOrchestrator, PaymentStore
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from cipherus.zcash_zecd import ZecdAdapterError

from security.fault_injection import make_intent

from .helpers import (
    CONFIRMED_STATUS, NOW, PENDING_STATUS, TXID, build_integrated_stack, simulated_backend,
)

pytestmark = [pytest.mark.m015, pytest.mark.m015_simulation]
EXECUTION_TYPE = "SIMULATION"
ENVIRONMENT = "real local PaymentStore/PolicyStore/PolicyEngine/PaymentOrchestrator + simulated ZcashBackend test double with scripted RPC/history/status faults"
LIMITATIONS = "Network faults and restarts are deterministic in-process simulations through the backend interface; no live RPC/wallet was taken offline."


def _approve(stack, invoice_id: str, *, amount: int = 20_000, now: int = NOW):
    intent = make_intent(invoice_id=invoice_id, amount=amount, now=now)
    decision = stack["orchestrator"].evaluate_policy(intent, now=now)
    approvals = [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=now + 1, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=now + 1, decision=decision),
    ]
    record = stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=now + 2)
    assert record.status == "approved"
    return intent, decision


def _history_entry(intent, *, txid: str = TXID, now: int = NOW) -> dict:
    return {
        "category": "send", "txid": txid, "address": intent["recipient_address"], "amountZat": -intent["amount"],
        "time": now + 3, "memoStr": intent["invoice_id"],
    }


def _restart(stack, backend, *, now: int) -> PaymentOrchestrator:
    engine = PolicyEngine(PolicyStore(stack["policy_db"]), clock=lambda: now)
    store = PaymentStore(stack["payments_db"])
    return PaymentOrchestrator(
        backend, store, policy_engine=engine, key_management=stack["key_service"], trust_gate=stack["gate"],
        min_confirmations=1, confirm_timeout_seconds=120, poll_interval_seconds=1, clock=lambda: now, sleep=lambda _s: None,
    )


def test_rpc_unavailable_and_broadcast_timeout_are_ambiguous_never_auto_rebroadcast(tmp_path):
    # RPC/transport failure without definite rejection -> broadcast_unknown, no automatic retry.
    unavailable_backend = simulated_backend(send_behavior=ZecdAdapterError("rpc_unavailable", "backend unavailable"), history=[])
    stack = build_integrated_stack(tmp_path / "rpc-unavailable", now=NOW, backend=unavailable_backend)
    intent, decision = _approve(stack, "INV-M015-RPC-UNAVAILABLE")
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 3)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert len(unavailable_backend.send_calls) == 1
    unknown = stack["payment_store"].get(intent["intent_id"])
    assert unknown.status == "broadcast_unknown" and unknown.txid is None
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "reserved"
    # Reconciliation with empty history leaves it unknown; repeated execute never sends again.
    recon = stack["orchestrator"].reconcile(intent["intent_id"], now=NOW + 4)
    assert recon.status == "broadcast_unknown"
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(intent, now=NOW + 5)
    assert exc.value.code == "reconciliation_required"
    assert len(unavailable_backend.send_calls) == 1

    # Lost response after possible submission: reconcile via wallet history exactly once, no resend.
    timeout_backend = simulated_backend(send_behavior=TimeoutError("RPC timeout after possible submission"), history=[], statuses=[CONFIRMED_STATUS])
    stack2 = build_integrated_stack(tmp_path / "timeout", now=NOW, backend=timeout_backend)
    intent2, decision2 = _approve(stack2, "INV-M015-TIMEOUT")
    with pytest.raises(PaymentError) as exc:
        stack2["orchestrator"].execute(intent2, now=NOW + 3)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert len(timeout_backend.send_calls) == 1
    assert stack2["payment_store"].get(intent2["intent_id"]).status == "broadcast_unknown"
    timeout_backend.history = [_history_entry(intent2)]
    confirmed = stack2["orchestrator"].reconcile(intent2["intent_id"], now=NOW + 10)
    assert confirmed.status == "confirmed" and confirmed.txid == TXID and confirmed.confirmations == 2
    assert len(timeout_backend.send_calls) == 1
    assert stack2["policy_store"].get_reservation(decision2.decision_id)["status"] == "committed"
    # Repeated reconciliation/execution remains confirmed and never broadcasts again.
    assert stack2["orchestrator"].reconcile(intent2["intent_id"], now=NOW + 11).status == "confirmed"
    assert stack2["orchestrator"].execute(intent2, now=NOW + 12).status == "confirmed"
    assert len(timeout_backend.send_calls) == 1
    assert stack2["payment_store"].verify_integrity().valid is True


def test_process_restart_during_broadcast_and_reconciliation_never_resends(tmp_path):
    stack = build_integrated_stack(tmp_path / "restart", now=NOW, backend=simulated_backend(history=[]))
    intent, decision = _approve(stack, "INV-M015-RESTART")
    # Process claims broadcasting then dies before recording a txid.
    claimed, is_owner = stack["payment_store"].claim_broadcast(intent["intent_id"], now=NOW + 3)
    assert is_owner and claimed.status == "broadcasting" and claimed.txid is None
    # First restart with empty history: reconcile finds nothing and never resends.
    backend_empty = simulated_backend(history=[], statuses=[PENDING_STATUS])
    orchestrator2 = _restart(stack, backend_empty, now=NOW + 5)
    with pytest.raises(PaymentError) as exc:
        orchestrator2.execute(intent, now=NOW + 5)
    assert exc.value.code == "broadcast_in_progress_or_unknown"
    assert backend_empty.send_calls == []
    assert stack["payment_store"].get(intent["intent_id"]).status == "broadcasting"
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "reserved"
    # Second restart with history showing the payment: adopt and confirm, still zero send calls.
    backend_history = simulated_backend(history=[_history_entry(intent)], statuses=[CONFIRMED_STATUS])
    orchestrator3 = _restart(stack, backend_history, now=NOW + 10)
    settled = orchestrator3.execute(intent, now=NOW + 10)
    assert settled.status == "confirmed" and settled.txid == TXID and settled.confirmations == 2
    assert backend_history.send_calls == []
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "committed"
    assert stack["payment_store"].verify_integrity().valid is True
    assert stack["policy_store"].verify_integrity().valid is True


def test_delayed_confirmation_polls_and_confirms_exactly_once(tmp_path):
    backend = simulated_backend(statuses=[PENDING_STATUS, PENDING_STATUS, CONFIRMED_STATUS], history=[])
    stack = build_integrated_stack(tmp_path / "delayed", now=NOW, backend=backend)
    intent, decision = _approve(stack, "INV-M015-DELAYED")
    broadcast = stack["orchestrator"].execute(intent, now=NOW + 3)
    assert broadcast.status == "broadcast" and len(backend.send_calls) == 1
    # Subsequent polling/confirmation runs on a restarted orchestrator with consistent clock.
    restarted = _restart(stack, backend, now=NOW + 3)
    settled = restarted.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=1)
    assert settled.status == "confirmed" and settled.txid == TXID and settled.confirmations == 2
    assert len(backend.send_calls) == 1
    assert len(backend.status_calls) >= 3
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "committed"
    assert stack["payment_store"].verify_integrity().valid is True
