"""Milestone 007: adversarial thread-level and process-level concurrency tests."""

from __future__ import annotations

import json
import multiprocessing
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from cipherus.fraud_intelligence import FraudIntelligence, fuse_assessment, persist_assessment
from cipherus.fraud_store import FraudStore
from cipherus.fraud_training import DEFAULT_MODEL_DIR
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import sign_json_invoice
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.invoice_risk import RiskAssessment
from key_fixtures import setup_team
from cipherus.key_management import KeyManagementError
from cipherus.key_revocation import revoke_key
from cipherus.key_rotation import rotate_key
from cipherus.managed_approvals import create_managed_approval, evaluate_managed_approvals
from cipherus.payments import (
    PaymentError,
    PaymentStore,
    STATUS_APPROVED,
    STATUS_BROADCAST,
    STATUS_BROADCAST_UNKNOWN,
    STATUS_CONFIRMED,
    STATUS_FAILED,
)
from cipherus.policies import DECISION_ALLOW, DECISION_BLOCK, DECISION_REQUIRE_APPROVAL, PolicyError, TreasuryPolicy
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from invoice_fixtures import ISSUER, make_payload as invoice_payload, signed_json_bytes, json_document
from security.process_workers import evaluate_intent_worker
from security.fault_injection import (
    NOW,
    RECIPIENT,
    TAZ,
    FaultyWallet,
    PolicyStack,
    approval_set,
    make_intent,
    tx_status,
)


class SignallingWallet(FaultyWallet):
    """Wallet whose send blocks on Events so another thread can hit the same state deterministically."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.send_started = threading.Event()
        self.release_send = threading.Event()

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_started.set()
        assert self.release_send.wait(timeout=10), "test failed to release wallet send"
        return super().send_shielded(recipient, amount_zatoshis, memo)


def test_simultaneous_execution_of_same_intent_sends_exactly_once(tmp_path):
    wallet = SignallingWallet(statuses=[tx_status(1)])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-RACE-EXEC")
    stack.approve_default(intent, now=NOW + 1)
    owner_result: dict = {}
    intruder_result: dict = {}

    def owner():
        try:
            owner_result["record"] = stack.orchestrator.execute(intent, now=NOW + 10)
        except BaseException as exc:  # pragma: no cover
            owner_result["error"] = exc

    def intruder():
        try:
            intruder_result["record"] = stack.orchestrator.execute(intent, now=NOW + 10)
        except BaseException as exc:
            intruder_result["error"] = exc

    t1 = threading.Thread(target=owner)
    t1.start()
    assert wallet.send_started.wait(timeout=10)  # owner holds the broadcast claim and is inside send
    t2 = threading.Thread(target=intruder)
    t2.start()
    t2.join(timeout=10)
    wallet.release_send.set()
    t1.join(timeout=10)
    assert not t1.is_alive() and not t2.is_alive()
    # The intruder saw broadcasting, found no history evidence, and refused to send.
    assert isinstance(intruder_result.get("error"), PaymentError)
    assert intruder_result["error"].code == "broadcast_in_progress_or_unknown"
    assert owner_result["record"].status == STATUS_BROADCAST and owner_result["record"].txid
    assert len(wallet.send_calls) == 1
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST


def _race_policy_evaluations(tmp_path, policy, intents, now=NOW + 1):
    store = PolicyStore(tmp_path / "race-policy.sqlite3")
    store.add_policy(policy, now=NOW)
    barrier = threading.Barrier(len(intents))

    def evaluate(intent):
        engine = PolicyEngine(store, clock=lambda: now)
        barrier.wait(timeout=10)
        return engine.evaluate(intent, now=now)

    with ThreadPoolExecutor(max_workers=len(intents)) as pool:
        decisions = list(pool.map(evaluate, intents))
    return store, decisions


def test_two_payments_competing_for_daily_budget_only_one_wins(tmp_path):
    policy = TreasuryPolicy(
        trusted_recipients=(RECIPIENT,), daily_limit_zatoshis=30_000, monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
    )
    intents = [make_intent(invoice_id="INV-DAILY-1"), make_intent(invoice_id="INV-DAILY-2")]
    store, decisions = _race_policy_evaluations(tmp_path, policy, intents)
    decisions_sorted = sorted(decision.decision for decision in decisions)
    assert decisions_sorted == [DECISION_ALLOW, DECISION_BLOCK]
    blocked = next(decision for decision in decisions if decision.decision == DECISION_BLOCK)
    assert "DAILY_LIMIT_EXCEEDED" in blocked.reason_codes
    reservations = store.list_reservations()
    assert len(reservations) == 1 and reservations[0]["status"] == "reserved" and reservations[0]["amount_zatoshis"] == 20_000


def test_two_payments_competing_for_monthly_and_recipient_budget_only_one_wins(tmp_path):
    # Monthly cap is the only binding constraint here.
    policy = TreasuryPolicy(
        trusted_recipients=(RECIPIENT,), daily_limit_zatoshis=None, monthly_limit_zatoshis=30_000,
        recipient_limit_zatoshis=None,
    )
    intents = [make_intent(invoice_id="INV-MONTH-1"), make_intent(invoice_id="INV-MONTH-2")]
    _, decisions = _race_policy_evaluations(tmp_path / "monthly", policy, intents)
    assert sorted(decision.decision for decision in decisions) == [DECISION_ALLOW, DECISION_BLOCK]
    blocked = next(decision for decision in decisions if decision.decision == DECISION_BLOCK)
    assert "MONTHLY_LIMIT_EXCEEDED" in blocked.reason_codes

    # Per-recipient cap is the only binding constraint here.
    policy2 = TreasuryPolicy(
        trusted_recipients=(RECIPIENT,), daily_limit_zatoshis=None, monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=30_000, recipient_limit_period="all_time",
    )
    _, decisions2 = _race_policy_evaluations(tmp_path / "recipient", policy2, intents)
    assert sorted(decision.decision for decision in decisions2) == [DECISION_ALLOW, DECISION_BLOCK]
    blocked2 = next(decision for decision in decisions2 if decision.decision == DECISION_BLOCK)
    assert "RECIPIENT_LIMIT_EXCEEDED" in blocked2.reason_codes


def test_concurrent_reservation_commit_and_release_have_single_terminal_state(tmp_path):
    # Repeat over several fresh stacks to exercise both lock orderings deterministically.
    outcomes = set()
    for iteration in range(8):
        stack = PolicyStack(tmp_path / f"iter{iteration}", name="res")
        intent = make_intent(invoice_id=f"INV-RES-{iteration}")
        decision, _ = stack.approve_default(intent, now=NOW + 1)
        decision_id = decision.decision_id
        barrier = threading.Barrier(2)

        def commit():
            barrier.wait(timeout=10)
            try:
                stack.policy_store.mark_spending_committed(decision_id, now=NOW + 5)
                return "committed"
            except PolicyError as exc:
                return f"commit_error:{exc.code}"

        def release():
            barrier.wait(timeout=10)
            try:
                stack.policy_store.mark_spending_released(decision_id, now=NOW + 5)
                return "released"
            except PolicyError as exc:
                return f"release_error:{exc.code}"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1, f2 = pool.submit(commit), pool.submit(release)
            commit_result, release_result = f1.result(), f2.result()
        final = stack.policy_store.get_reservation(decision_id)["status"]
        if final == "committed":
            assert commit_result == "committed"
            assert release_result == "release_error:reservation_already_committed"
        else:
            assert final == "released"
            assert release_result == "released"
            assert commit_result == "commit_error:reservation_released"
        outcomes.add(final)
        # Once released, commit can never silently succeed later.
        if final == "released":
            with pytest.raises(PolicyError) as exc:
                stack.policy_store.mark_spending_committed(decision_id, now=NOW + 6)
            assert exc.value.code == "reservation_released"
    assert outcomes  # at least one terminal state observed; both are valid linearizations


def test_concurrent_double_commit_and_double_release_are_idempotent(tmp_path):
    stack = PolicyStack(tmp_path, name="idem")
    intent = make_intent(invoice_id="INV-IDEM-1")
    decision, _ = stack.approve_default(intent, now=NOW + 1)
    barrier = threading.Barrier(2)

    def commit():
        barrier.wait(timeout=10)
        stack.policy_store.mark_spending_committed(decision.decision_id, now=NOW + 5)
        return "ok"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda _i: commit(), range(2))) == ["ok", "ok"]
    assert stack.policy_store.get_reservation(decision.decision_id)["status"] == "committed"
    # A second packed/committed path is idempotent; releasing a committed reservation is refused.
    with pytest.raises(PolicyError) as exc:
        stack.policy_store.mark_spending_released(decision.decision_id, now=NOW + 6)
    assert exc.value.code == "reservation_already_committed"

    stack2 = PolicyStack(tmp_path, name="idem2")
    intent2 = make_intent(invoice_id="INV-IDEM-2")
    decision2, _ = stack2.approve_default(intent2, now=NOW + 1)
    stack2.policy_store.mark_spending_released(decision2.decision_id, now=NOW + 5)
    stack2.policy_store.mark_spending_released(decision2.decision_id, now=NOW + 6)  # idempotent
    assert stack2.policy_store.get_reservation(decision2.decision_id)["status"] == "released"
    with pytest.raises(PolicyError) as exc:
        stack2.policy_store.mark_spending_committed(decision2.decision_id, now=NOW + 7)
    assert exc.value.code == "reservation_released"


def test_concurrent_retries_of_unknown_payment_reconcile_without_duplicate_broadcast(tmp_path):
    history_entry = {
        "category": "send", "txid": "ab" * 32, "address": RECIPIENT, "amountZat": -20_000,
        "time": NOW + 11, "memoStr": "INV-RACE-RECON",
    }
    wallet = FaultyWallet(send_behavior=TimeoutError("lost"), history=[history_entry], statuses=[tx_status(2)])
    stack = PolicyStack(tmp_path, wallet=wallet)
    intent = make_intent(invoice_id="INV-RACE-RECON")
    stack.approve_default(intent, now=NOW + 1)
    with pytest.raises(PaymentError):
        stack.orchestrator.execute(intent, now=NOW + 10)
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN
    barrier = threading.Barrier(5)

    def hammer(_index):
        barrier.wait(timeout=10)
        try:
            return ("ok", stack.orchestrator.execute(intent, now=NOW + 12).status)
        except PaymentError as exc:
            return ("error", exc.code)

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(hammer, range(5)))
    # No thread rebroadcast; the record converges on the history transaction and confirms it.
    assert len(wallet.send_calls) == 1
    final = stack.payment_store.get(intent["intent_id"])
    assert final.status == STATUS_CONFIRMED and final.txid == "ab" * 32
    assert all(status in (STATUS_CONFIRMED, STATUS_BROADCAST) for outcome, status in results if outcome == "ok")


def test_concurrent_approval_submissions_are_idempotent(tmp_path):
    stack = PolicyStack(tmp_path)
    intent = make_intent(invoice_id="INV-CONC-APPROVE")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    approvals = approval_set(intent, decision, now=NOW + 1)
    barrier = threading.Barrier(4)

    def submit(_index):
        barrier.wait(timeout=10)
        record = stack.orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=NOW + 2)
        return record.status, record.approvals_count

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(submit, range(4)))
    assert results == [(STATUS_APPROVED, 2)] * 4
    assert len(stack.payment_store.list_all()) == 1
    # One approval at the same time with invalid approvals does not corrupt the valid record.
    invalid = approvals[:1]
    with pytest.raises(PaymentError) as exc:
        stack.orchestrator.approve(intent, invalid, decision_id=decision.decision_id, now=NOW + 3)
    assert exc.value.code == "insufficient_approvals"
    assert stack.payment_store.get(intent["intent_id"]).status == STATUS_APPROVED


def test_concurrent_key_revocation_and_signing_linearized(tmp_path):
    env = setup_team(tmp_path / "kms")
    service, store = env["service"], env["store"]
    key_id = env["treasury"]["key"]["key_id"]
    parties = 7
    barrier = threading.Barrier(parties)

    def signer(index):
        barrier.wait(timeout=10)
        try:
            return ("signed", service.sign_with_key(key_id, f"msg-{index}".encode(), required_role="treasury", now=NOW + 10).audit_event_id)
        except KeyManagementError as exc:
            return ("denied", exc.code)

    def revoker():
        barrier.wait(timeout=10)
        return revoke_key(service, "admin-primary", key_id, reason="concurrent revocation", now=NOW + 10)["status"]

    with ThreadPoolExecutor(max_workers=parties) as pool:
        futures = [pool.submit(signer, i) for i in range(parties - 1)]
        revoke_future = pool.submit(revoker)
        results = [future.result() for future in futures]
        assert revoke_future.result() == "REVOKED"
    events = store.get_audit_events(key_id=key_id)
    revoke_seq = next(event["seq"] for event in events if event["event_type"] == "KEY_REVOKED")
    successes = [event for event in events if event["event_type"] == "SIGN_SUCCEEDED"]
    denied = [event for event in events if event["event_type"] == "SIGN_DENIED"]
    assert all(event["seq"] < revoke_seq for event in successes)
    assert all(event["seq"] > revoke_seq for event in denied)
    assert all(code == "key_revoked" for status, code in results if status == "denied")
    assert len(successes) + len(denied) == parties - 1
    assert service.verify_audit().valid is True


def test_concurrent_rotation_and_managed_approval_creation_never_uses_unknown_key(tmp_path):
    env = setup_team(tmp_path / "kms-rot")
    service, store = env["service"], env["store"]
    old_key_id = env["treasury"]["key"]["key_id"]
    old_public = env["treasury"]["key"]["public_key"]
    decision_stack = PolicyStack(tmp_path / "policy", name="rot-policy")
    intent = make_intent(invoice_id="INV-RACE-ROT")
    decision = decision_stack.engine.evaluate(intent, now=NOW + 1)
    companion = create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision)
    barrier = threading.Barrier(2)
    approval_result: dict = {}

    def create_approval_thread():
        barrier.wait(timeout=10)
        try:
            approval_result["approval"] = create_managed_approval(
                service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision
            )
        except KeyManagementError as exc:
            approval_result["error"] = exc.code

    def rotate_thread():
        barrier.wait(timeout=10)
        return rotate_key(service, "admin-primary", old_key_id, new_key_id="key_rotation_race_new", reason="race", now=NOW + 1)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_create, f_rotate = pool.submit(create_approval_thread), pool.submit(rotate_thread)
        rotation = f_rotate.result()
        f_create.result()
    assert rotation["old_key"]["status"] == "RETIRED" and rotation["new_key"]["status"] == "ACTIVE"
    active = [key for key in store.list_keys(identity_id="treasury-1") if key["status"] == "ACTIVE"]
    assert len(active) == 1 and active[0]["key_id"] == "key_rotation_race_new"
    if "approval" in approval_result:
        approval = approval_result["approval"]
        # A successful approval must have been signed by a key that was active at that moment
        # (old key before activation or new key after activation), never an unknown key.
        assert approval["approver_public_key"] in {old_public, active[0]["public_key"]}
        outcome = evaluate_managed_approvals(service, intent, [approval, companion], now=NOW + 2, decision=decision)
        if approval["approver_public_key"] == old_public:
            # Signed before rotation: valid historically, but retired key cannot authorize now.
            assert outcome.valid is False and outcome.code == "key_retired"
        else:
            assert outcome.valid is True, outcome.code
    else:
        assert approval_result["error"] in ("key_retired", "key_not_active", "no_active_key")


def test_concurrent_policy_update_and_execution_never_leaves_inconsistent_payment(tmp_path):
    outcomes = set()
    for iteration in range(6):
        stack = PolicyStack(tmp_path / f"iter{iteration}", name="policy-race")
        intent = make_intent(invoice_id=f"INV-POL-RACE-{iteration}")
        decision, _ = stack.approve_default(intent, now=NOW + 1)
        new_policy = TreasuryPolicy(version=2, previous_hash=stack.policy.policy_hash, max_amount_zatoshis=5 * TAZ)
        barrier = threading.Barrier(2)

        def execute_thread():
            barrier.wait(timeout=10)
            try:
                return ("ok", stack.orchestrator.execute(intent, now=NOW + 3).status)
            except PaymentError as exc:
                return ("error", exc.code)

        def policy_thread():
            barrier.wait(timeout=10)
            stack.policy_store.add_policy(new_policy, now=NOW + 2)
            return "updated"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_exec, f_pol = pool.submit(execute_thread), pool.submit(policy_thread)
            exec_result = f_exec.result()
            assert f_pol.result() == "updated"
        record = stack.payment_store.get(intent["intent_id"])
        reservation = stack.policy_store.get_reservation(decision.decision_id)["status"]
        if exec_result[0] == "ok":
            # Execution won the lock before the new policy committed: it is durably broadcast.
            assert exec_result[1] == STATUS_BROADCAST and record.status == STATUS_BROADCAST and len(stack.wallet.send_calls) == 1
            assert reservation == "reserved"
            outcomes.add("executed_before_update")
        else:
            assert exec_result[1] == "policy_superseded"
            assert record.status == STATUS_FAILED and record.txid is None and stack.wallet.send_calls == []
            assert reservation == "released"
            outcomes.add("superseded_before_execute")
    assert outcomes  # both orders are valid; neither violates invariants


def test_concurrent_identical_invoice_ingestion_serializes_exact_duplicate(tmp_path):
    db = tmp_path / "invoices.sqlite3"
    data = signed_json_bytes(invoice_id="INV-RACE-INVOICE")
    workers = 4
    barrier = threading.Barrier(workers)

    def process(index):
        service = InvoiceIntelligence(db, clock=lambda: NOW)
        barrier.wait(timeout=10)
        result = service.process_bytes(data, f"copy-{index}.json", now=NOW + index)
        return result.record_id, result.duplicates.outcome

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(process, range(workers)))
    outcomes = [outcome for _, outcome in results]
    assert outcomes.count("NO_DUPLICATE") == 1
    assert outcomes.count("EXACT_DUPLICATE") == workers - 1
    first_id = next(record_id for record_id, outcome in results if outcome == "NO_DUPLICATE")
    service = InvoiceIntelligence(db)
    records = service.store.list_records()
    assert len(records) == workers
    assert len(service.store.find_by_invoice_id("INV-RACE-INVOICE")) == workers
    # Each later transaction links to every record it observed earlier (total 1+2+3 = 6 links).
    links = sum(len(record["duplicate_links"]) for record in records)
    assert links == workers * (workers - 1) // 2
    first_record = service.store.require_record(first_id)
    assert first_record["duplicates"]["outcome"] == "NO_DUPLICATE"


def test_concurrent_duplicate_invoice_processing_with_different_bytes_same_normalized_key(tmp_path):
    db = tmp_path / "invoices2.sqlite3"
    workers = 4
    barrier = threading.Barrier(workers)

    def document_bytes(index: int) -> bytes:
        # Different bytes (description/dates) but identical normalized key: issuer + invoice_id + currency + amount.
        payload = invoice_payload(
            invoice_id="INV-RACE-KEY",
            amount="0.0002",
            currency="ZEC",
            issue_date=f"2027-01-{10 + index:02d}",
            due_date=f"2027-01-{20 + index:02d}",
            description=f"Variant {index}",
            subtotal="0.00019",
            tax="0.00001",
            line_items=[{"description": "Work", "amount": "0.00019"}],
        )
        return json.dumps(sign_json_invoice(payload, ISSUER)).encode("utf-8")

    def process(index):
        service = InvoiceIntelligence(db, clock=lambda: NOW)
        barrier.wait(timeout=10)
        result = service.process_bytes(document_bytes(index), f"variant-{index}.json", now=NOW + index)
        return result.duplicates.outcome, result.duplicates.matches[0].detection_method if result.duplicates.matches else None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(process, range(workers)))
    outcomes = [outcome for outcome, _ in results]
    assert outcomes.count("NO_DUPLICATE") == 1
    assert outcomes.count("EXACT_DUPLICATE") == workers - 1
    methods = {method for outcome, method in results if outcome == "EXACT_DUPLICATE"}
    # Different document bytes -> normalized_key duplicates, not document_sha256 duplicates.
    assert methods == {"normalized_invoice_key"}
    assert InvoiceIntelligence(db).store.count() == workers


def test_concurrent_fraud_assessment_and_model_registration_are_append_only(tmp_path):
    service = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    from fraud_fixtures import make_context

    ai = service.assess_features(make_context(), now=NOW)
    deterministic = RiskAssessment(
        risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(),
        verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED",
        recommended_action="PROCEED_UNDER_TREASURY_POLICY",
    )
    combined = fuse_assessment(deterministic, ai)
    fraud_db = tmp_path / "fraud.sqlite3"
    barrier = threading.Barrier(6)

    def persist(index):
        store = FraudStore(fraud_db)
        barrier.wait(timeout=10)
        return persist_assessment(store, combined, invoice_record_id=f"inv_{index}", created_at=NOW + index)["assessment_id"]

    def register():
        store = FraudStore(fraud_db)
        barrier.wait(timeout=10)
        return store.register_model(service.model_metadata, registered_at=NOW)["model_version"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        persist_futures = [pool.submit(persist, index) for index in range(5)]
        register_future = pool.submit(register)
        assessment_ids = [future.result() for future in persist_futures]
        model_result = register_future.result()
    assert len(set(assessment_ids)) == 5
    store = FraudStore(fraud_db)
    assert store.count() == 5
    assert [m["model_version"] for m in store.list_models()] == [model_result]


def test_process_level_budget_race_only_one_authorization(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    db = tmp_path / "process-policy.sqlite3"
    policy = TreasuryPolicy(
        trusted_recipients=(RECIPIENT,), daily_limit_zatoshis=30_000, monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
    )
    store = PolicyStore(db)
    store.add_policy(policy, now=NOW)
    intents = [make_intent(invoice_id="INV-PROC-1"), make_intent(invoice_id="INV-PROC-2")]
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()
    processes = [
        ctx.Process(target=evaluate_intent_worker, args=(db, intent, barrier, queue, NOW + 1))
        for intent in intents
    ]
    for process in processes:
        process.start()
    results = [queue.get(timeout=60) for _ in processes]
    for process in processes:
        process.join(timeout=60)
        assert process.exitcode == 0
    assert all(result.get("ok") for result in results), results
    decisions = sorted(result["decision"] for result in results)
    assert decisions == [DECISION_ALLOW, DECISION_BLOCK]
    blocked = next(result for result in results if result["decision"] == DECISION_BLOCK)
    assert "DAILY_LIMIT_EXCEEDED" in blocked["reason_codes"]
    assert PolicyStore(db).list_reservations().__len__() == 1

