"""M015 concurrency/atomicity validation: duplicate execution, approval races and policy change race (SIMULATION)."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from cipherus.managed_approvals import create_managed_approval
from cipherus.payments import PaymentError

from security.fault_injection import make_intent

from .helpers import NOW, PENDING_STATUS, build_integrated_stack, simulated_backend

pytestmark = [pytest.mark.m015, pytest.mark.m015_simulation]
EXECUTION_TYPE = "SIMULATION"
ENVIRONMENT = "real local SQLite PolicyStore/PolicyEngine/PaymentStore/PaymentOrchestrator with threads + simulated ZcashBackend test double"
LIMITATIONS = "Thread-level local concurrency and deterministic simulated backend; no multi-host or live RPC concurrency."


def _approve(stack, invoice_id: str):
    intent = make_intent(invoice_id=invoice_id, now=NOW)
    decision = stack["orchestrator"].evaluate_policy(intent, now=NOW)
    approvals = [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
    return intent, decision, approvals


def test_duplicate_simultaneous_execution_sends_once_and_conflicting_payload_is_rejected(tmp_path):
    backend = simulated_backend(statuses=[PENDING_STATUS], history=[])
    stack = build_integrated_stack(tmp_path / "execute-race", now=NOW, backend=backend)
    intent, decision, _ = _approve(stack, "INV-M015-EXEC-RACE")
    barrier = threading.Barrier(2)

    def execute_worker():
        barrier.wait(timeout=10)
        try:
            return ("ok", stack["orchestrator"].execute(intent, now=NOW + 3).status)
        except PaymentError as exc:
            return ("error", exc.code)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: execute_worker(), range(2)))
    assert any(status == "ok" for status, _ in results), results
    for status, value in results:
        if status == "error":
            assert value in ("broadcast_in_progress_or_unknown", "reconciliation_required")
    assert len(backend.send_calls) == 1
    record = stack["payment_store"].get(intent["intent_id"])
    assert record.status in ("broadcasting", "broadcast") and record.txid in (None, "ab" * 32)
    assert stack["policy_store"].get_reservation(decision.decision_id)["status"] == "reserved"
    # Conflicting payload for the same intent id is rejected before any send.
    conflicting = dict(intent)
    conflicting["amount"] = intent["amount"] - 1
    with pytest.raises(PaymentError) as exc:
        stack["orchestrator"].execute(conflicting, now=NOW + 4)
    assert exc.value.code in ("intent_conflict", "invalid_intent", "invalid_signature")
    assert len(backend.send_calls) == 1
    assert stack["payment_store"].verify_integrity().valid is True
    assert stack["policy_store"].verify_integrity().valid is True


def test_concurrent_approval_submissions_are_idempotent_and_policy_change_race_stays_consistent(tmp_path):
    # Concurrent identical approval submissions: no duplicate approval effect or send.
    stack = build_integrated_stack(tmp_path / "approval-race", now=NOW, backend=simulated_backend(statuses=[PENDING_STATUS]))
    intent = make_intent(invoice_id="INV-M015-APPROVAL-RACE", now=NOW)
    decision = stack["orchestrator"].evaluate_policy(intent, now=NOW)
    approvals = [
        create_managed_approval(stack["key_service"], intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(stack["key_service"], intent, "compliance-1", "compliance", now=NOW + 1, decision=decision),
    ]
    barrier = threading.Barrier(2)

    def approve_worker():
        barrier.wait(timeout=10)
        try:
            return ("ok", stack["orchestrator"].approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2).status)
        except PaymentError as exc:
            return ("error", exc.code)

    with ThreadPoolExecutor(max_workers=2) as pool:
        approve_results = list(pool.map(lambda _: approve_worker(), range(2)))
    assert any(status == "ok" for status, _ in approve_results), approve_results
    for status, value in approve_results:
        if status == "error":
            assert value in ("payment_already_finalized", "invalid_transition", "not_approved")
    record = stack["payment_store"].get(intent["intent_id"])
    assert record.status == "approved" and record.approvals_count == 2
    assert stack["backend"].send_calls == []
    assert stack["payment_store"].verify_integrity().valid is True
    assert stack["policy_store"].verify_integrity().valid is True

    # Concurrent policy update and execution: exactly one consistent outcome per iteration, never partial state.
    outcomes = set()
    for iteration in range(4):
        race = build_integrated_stack(
            tmp_path / f"policy-race-{iteration}", now=NOW, backend=simulated_backend(statuses=[PENDING_STATUS], history=[]),
        )
        race_intent, race_decision, _ = _approve(race, f"INV-M015-POLICY-RACE-{iteration}")
        barrier = threading.Barrier(2)

        def execute_worker():
            barrier.wait(timeout=10)
            try:
                return ("ok", race["orchestrator"].execute(race_intent, now=NOW + 3).status)
            except PaymentError as exc:
                return ("error", exc.code)

        def policy_worker():
            barrier.wait(timeout=10)
            race["policy_store"].add_policy(race["policy"].next_version(max_amount_zatoshis=5 * 100_000_000), now=NOW + 2)
            return "updated"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_exec = pool.submit(execute_worker)
            f_policy = pool.submit(policy_worker)
            exec_result = f_exec.result()
            assert f_policy.result() == "updated"
        record = race["payment_store"].get(race_intent["intent_id"])
        reservation = race["policy_store"].get_reservation(race_decision.decision_id)["status"]
        if exec_result[0] == "ok":
            assert exec_result[1] == "broadcast"
            assert record.status == "broadcast" and record.txid is not None
            assert len(race["backend"].send_calls) == 1 and reservation == "reserved"
            outcomes.add("executed_before_update")
        else:
            assert exec_result[1] == "policy_superseded"
            assert record.status == "failed" and record.txid is None
            assert race["backend"].send_calls == [] and reservation == "released"
            outcomes.add("superseded_before_execute")
        assert race["payment_store"].verify_integrity().valid is True
        assert race["policy_store"].verify_integrity().valid is True
    assert outcomes and outcomes <= {"executed_before_update", "superseded_before_execute"}
