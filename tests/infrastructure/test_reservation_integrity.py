"""Milestone 008: policy, decision and budget reservation integrity versions."""

from __future__ import annotations

import sqlite3
import threading

import pytest

from cipherus.policies import PolicyError, TreasuryPolicy
from cipherus.policy_store import PolicyStore
from cipherus.record_integrity import content_hash
from cipherus.payments import PaymentError
from security.fault_injection import NOW, FaultyWallet, PolicyStack, approval_set, make_intent, tx_status


def test_policy_decision_and_reservation_versions_follow_lifecycle(tmp_path):
    stack = PolicyStack(tmp_path, name="res", wallet=FaultyWallet(statuses=[tx_status(2)]))
    intent = make_intent(invoice_id="INV-M008-RES-1")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    store = stack.policy_store
    # Policy version 1, decision, reservation.
    report = store.verify_integrity()
    assert report.valid is True
    assert set(report.checked_types) == {"TREASURY_POLICY", "POLICY_DECISION", "BUDGET_RESERVATION"}
    # policy has 1 version, decision 1, reservation 1 (reserved).
    policy_id = f"{stack.policy.policy_id}:v1"
    assert len(store.inspect_integrity("TREASURY_POLICY", policy_id)["versions"]) == 1
    assert len(store.inspect_integrity("POLICY_DECISION", decision.decision_id)["versions"]) == 1
    res_versions = store.inspect_integrity("BUDGET_RESERVATION", decision.decision_id)["versions"]
    assert len(res_versions) == 1 and res_versions[0]["record_version"] == 1
    # Approve + execute does not commit yet (still reserved).
    stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 1), decision_id=decision.decision_id, now=NOW + 2)
    stack.orchestrator.execute(intent, now=NOW + 3)
    assert store.get_reservation(decision.decision_id)["status"] == "reserved"
    assert len(store.inspect_integrity("BUDGET_RESERVATION", decision.decision_id)["versions"]) == 1
    # Confirmation commits -> version 2; idempotent commit does not append.
    stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 4)
    assert store.get_reservation(decision.decision_id)["status"] == "committed"
    versions = store.inspect_integrity("BUDGET_RESERVATION", decision.decision_id)["versions"]
    assert [v["record_version"] for v in versions] == [1, 2]
    assert versions[1]["previous_version_hash"] == versions[0]["envelope_hash"]
    head = store.journal_head()
    store.mark_spending_committed(decision.decision_id, now=NOW + 5)  # idempotent no-op
    assert store.journal_head() == head
    with pytest.raises(PolicyError) as exc:
        store.mark_spending_released(decision.decision_id, now=NOW + 6)
    assert exc.value.code == "reservation_already_committed"
    assert store.journal_head() == head
    report2 = store.verify_integrity()
    assert report2.valid is True and report2.records_checked == 3


def test_release_path_appends_version_and_invalid_transition_does_not(tmp_path):
    stack = PolicyStack(tmp_path, name="rel", wallet=FaultyWallet(send_behavior=TimeoutError("lost"), history=[]))
    intent = make_intent(invoice_id="INV-M008-RES-2", ttl=3_600)
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    # Definite rejection -> failed + reservation released.
    stack.orchestrator.wallet.send_behavior = __import__("cipherus.zcash_zecd", fromlist=["ZecdAdapterError"]).ZecdAdapterError("rpc_-26", "rejected")
    stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 1), decision_id=decision.decision_id, now=NOW + 2)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 3)
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "released"
    versions = stack.policy_store.inspect_integrity("BUDGET_RESERVATION", decision.decision_id)["versions"]
    assert [v["record_version"] for v in versions] == [1, 2]
    assert stack.policy_store.verify_integrity().valid is True
    head = stack.policy_store.journal_head()
    # Repeated release is idempotent; commit after release is invalid; neither appends.
    stack.policy_store.mark_spending_released(decision.decision_id, now=NOW + 4)
    with pytest.raises(PolicyError):
        stack.policy_store.mark_spending_committed(decision.decision_id, now=NOW + 5)
    assert stack.policy_store.journal_head() == head


def test_policy_version_chain_and_tamper_detection(tmp_path):
    stack = PolicyStack(tmp_path, name="pol")
    store = stack.policy_store
    v1 = stack.policy
    v2 = TreasuryPolicy(version=2, previous_hash=v1.policy_hash, max_amount_zatoshis=5 * 100_000_000)
    store.add_policy(v2, now=NOW + 2)
    v1_versions = store.inspect_integrity("TREASURY_POLICY", f"{v1.policy_id}:v1")["versions"]
    v2_versions = store.inspect_integrity("TREASURY_POLICY", f"{v2.policy_id}:v2")["versions"]
    assert len(v1_versions) == 1 and len(v2_versions) == 1
    assert store.verify_integrity().valid is True
    # Tamper a policy row (after dropping the append-only trigger) -> content mismatch.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER treasury_policies_no_update")
        conn.execute("UPDATE treasury_policies SET policy_hash = ? WHERE version = 1", ("0" * 64,))
    finally:
        conn.close()
    report = store.verify_integrity()
    assert report.valid is False
    assert any(e["code"] == "record_content_mismatch" and e["record_type"] == "TREASURY_POLICY" for e in report.errors)
    # Restoring the row content restores local verification (journal was untouched).
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("UPDATE treasury_policies SET policy_hash = ? WHERE version = 1", (v1.policy_hash,))
    finally:
        conn.close()
    assert store.verify_integrity().valid is True


def test_tampered_reservation_and_deleted_journal_events_are_detected(tmp_path):
    stack = PolicyStack(tmp_path, name="tamper")
    intent = make_intent(invoice_id="INV-M008-RES-3")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    store = stack.policy_store
    # Modify reservation amount in the business row only.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("UPDATE budget_reservations SET amount_zatoshis = 1 WHERE decision_id = ?", (decision.decision_id,))
    finally:
        conn.close()
    report = store.verify_integrity()
    assert report.valid is False
    assert any(e["code"] == "record_content_mismatch" and e["record_id"] == decision.decision_id for e in report.errors)
    # Recompute local journal hashes for the tampered reservation using the generic helper:
    # local verification can be made to pass by a DB-write attacker (external checkpoint is required).
    # This is demonstrated in test_rollback_detection; here delete journal evidence instead.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
        conn.execute("DELETE FROM record_integrity_journal WHERE record_type = 'BUDGET_RESERVATION'")
    finally:
        conn.close()
    report2 = store.verify_integrity()
    assert report2.valid is False
    assert any(e["code"] == "missing_integrity_evidence" for e in report2.errors)


def test_schema_verification_includes_record_integrity_journal_triggers(tmp_path):
    stack = PolicyStack(tmp_path, name="schema")
    store = stack.policy_store
    store.verify_schema()
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
        conn.execute("CREATE TRIGGER record_integrity_journal_no_delete BEFORE DELETE ON record_integrity_journal BEGIN SELECT 1; END;")
    finally:
        conn.close()
    with pytest.raises(PolicyError) as exc:
        store.verify_schema()
    assert exc.value.code == "schema_integrity_error"
    assert "record_integrity_journal_no_delete" in exc.value.message
    with pytest.raises(PolicyError):
        PolicyStore(store.path)


def test_concurrent_reservations_keep_policy_journal_chain_valid(tmp_path):
    stack = PolicyStack(tmp_path, name="conc", wallet=FaultyWallet())
    store = stack.policy_store
    workers = 6
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []
    ids: list[str] = []
    lock = threading.Lock()

    def create(index: int) -> None:
        try:
            intent = make_intent(invoice_id=f"INV-M008-CONC-RES-{index}")
            barrier.wait(timeout=10)
            decision = stack.engine.evaluate(intent, now=NOW + 1)
            with lock:
                ids.append(decision.decision_id)
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=create, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert errors == [] and len(ids) == workers
    report = store.verify_integrity()
    assert report.valid is True
    assert report.records_checked == 1 + workers + workers  # policy + decisions + reservations
    for decision_id in ids:
        info = store.inspect_integrity("BUDGET_RESERVATION", decision_id)
        assert len(info["versions"]) == 1 and info["valid_chain_locally"] is True
