from __future__ import annotations

import base64
import copy
import threading
import time
import uuid
from types import SimpleNamespace

import pytest

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.approvals import ApprovalPolicy, create_approval
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent
from cipherus.payments import (
    PaymentError,
    PaymentOrchestrator,
    PaymentStore,
    STATUS_APPROVED,
    STATUS_BROADCAST,
    STATUS_BROADCASTING,
    STATUS_BROADCAST_UNKNOWN,
    STATUS_CONFIRMED,
    STATUS_EXPIRED,
    STATUS_FAILED,
)
from cipherus.zcash_zecd import ZecdAdapterError

NOW = 1_800_000_000
TXID = "ab" * 32
TXID2 = "cd" * 32
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
BLOCK_HASH = "00" * 32


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def key(seed: int) -> IssuerKeyPair:
    return IssuerKeyPair.from_private_bytes(bytes([seed]) * 32)


def status(confirmations: int, *, tip: int = 100, block_height: int = 100, confirmed: bool | None = None):
    if confirmed is None:
        confirmed = confirmations >= 1
    return SimpleNamespace(
        txid=TXID,
        status="confirmed" if confirmed else "pending",
        confirmations=confirmations,
        confirmed=confirmed,
        block_height=block_height if confirmations > 0 else None,
        block_hash=BLOCK_HASH if confirmations > 0 else None,
        chain_tip=tip,
    )


class Clock:
    def __init__(self, start: int):
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class FakeWallet:
    def __init__(self, *, txid: str = TXID, statuses=None, history=None, send_behavior=None):
        self.txid = txid
        self.statuses = list(statuses or [])
        self.history = history if isinstance(history, Exception) else list(history or [])
        self.send_behavior = send_behavior if send_behavior is not None else txid
        self.send_calls: list[tuple[str, int, str]] = []

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_calls.append((recipient, amount_zatoshis, memo))
        if isinstance(self.send_behavior, Exception):
            raise self.send_behavior
        if callable(self.send_behavior):
            return self.send_behavior(recipient, amount_zatoshis, memo)
        return self.send_behavior

    def transaction_status(self, txid: str):
        if not self.statuses:
            raise AssertionError("unexpected transaction_status call")
        if len(self.statuses) == 1:
            return self.statuses[0]
        result = self.statuses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    def list_transactions(self, *, count: int = 200, skip: int = 0):
        if isinstance(self.history, Exception):
            raise self.history
        return list(self.history)


@pytest.fixture
def issuer() -> IssuerKeyPair:
    return key(1)


@pytest.fixture
def treasury() -> IssuerKeyPair:
    return key(11)


@pytest.fixture
def compliance() -> IssuerKeyPair:
    return key(12)


@pytest.fixture
def risk() -> IssuerKeyPair:
    return key(13)


def make_intent(issuer, *, intent_id=None, invoice_id="INV-PAY-1", amount=20_000, nonce_seed=1, created=NOW, ttl=900):
    return create_payment_intent(
        issuer,
        recipient_address=RECIPIENT,
        amount=amount,
        invoice_id=invoice_id,
        purpose="Two-wallet payment test",
        created_at=created,
        expires_at=created + ttl,
        ttl_seconds=ttl,
        intent_id=intent_id or str(uuid.uuid4()),
        nonce=b64u(bytes([nonce_seed]) * 32),
        now=created,
    )


def make_approvals(intent, treasury, compliance, *, now=NOW, ttl=600):
    return [
        create_approval(intent, treasury, "treasury", decided_at=now, expires_at=now + ttl, ttl_seconds=ttl, now=now),
        create_approval(intent, compliance, "compliance", decided_at=now, expires_at=now + ttl, ttl_seconds=ttl, now=now),
    ]


def make_orchestrator(tmp_path, wallet, *, clock=None, policy=None, min_confirmations=1):
    store = PaymentStore(tmp_path / "payments.sqlite3")
    clock = clock or Clock(NOW)
    orch = PaymentOrchestrator(
        wallet,
        store,
        policy=policy or ApprovalPolicy(),
        min_confirmations=min_confirmations,
        confirm_timeout_seconds=120,
        poll_interval_seconds=10,
        clock=clock,
        sleep=clock.sleep,
    )
    return orch, store, clock


def approved_setup(tmp_path, issuer, treasury, compliance, wallet, **kwargs):
    orch, store, clock = make_orchestrator(tmp_path, wallet, **kwargs)
    intent = make_intent(issuer)
    record = orch.approve(intent, make_approvals(intent, treasury, compliance, now=int(clock())), now=int(clock()))
    return orch, store, clock, intent, record


def test_approve_records_payment_and_is_idempotent(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(statuses=[status(1)])
    orch, store, clock = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer)
    approvals = make_approvals(intent, treasury, compliance)
    first = orch.approve(intent, approvals, now=NOW)
    assert first.status == STATUS_APPROVED
    assert first.intent_hash and first.invoice_id == "INV-PAY-1"
    assert first.amount_zatoshis == 20_000 and first.recipient_address == RECIPIENT
    assert first.memo == "INV-PAY-1"
    assert first.approvals_count == 2 and set(first.approval_roles) == {"treasury", "compliance"}
    second = orch.approve(intent, approvals, now=NOW + 5, memo="INV-PAY-1")
    assert second == first
    assert len(store.list_all()) == 1


def test_custom_memo_is_recorded(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, _, _ = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer)
    record = orch.approve(intent, make_approvals(intent, treasury, compliance), memo="INV-PAY-1 extra", now=NOW)
    assert record.memo == "INV-PAY-1 extra"


def test_oversized_memo_rejected(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, store, _ = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer)
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, make_approvals(intent, treasury, compliance), memo="x" * 513, now=NOW)
    assert exc.value.code == "invalid_memo"
    assert store.list_all() == []


def test_approve_rejects_insufficient_approvals(issuer, treasury, tmp_path):
    wallet = FakeWallet()
    orch, store, _ = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer)
    single = [create_approval(intent, treasury, "treasury", now=NOW, decided_at=NOW, expires_at=NOW + 600)]
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, single, now=NOW)
    assert exc.value.code == "insufficient_approvals"
    assert store.list_all() == []


def test_approve_rejects_duplicate_approver(issuer, treasury, tmp_path):
    wallet = FakeWallet()
    orch, _, _ = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer)
    approvals = [
        create_approval(intent, treasury, "treasury", decided_at=NOW, expires_at=NOW + 600, now=NOW),
        create_approval(intent, treasury, "compliance", decided_at=NOW, expires_at=NOW + 600, now=NOW),
    ]
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, approvals, now=NOW)
    assert exc.value.code == "duplicate_approver"


def test_approve_rejects_expired_intent(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, _, _ = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer, ttl=60)
    approvals = make_approvals(intent, treasury, compliance, ttl=86_400)
    with pytest.raises(PaymentError) as exc:
        orch.approve(intent, approvals, now=NOW + 60)
    assert exc.value.code == "invalid_intent"


def test_approve_rejects_conflicting_payload_for_same_intent_id(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, store, _ = make_orchestrator(tmp_path, wallet)
    intent_id = "12345678-1234-4234-8234-123456789abc"
    first = make_intent(issuer, intent_id=intent_id, amount=20_000, nonce_seed=1)
    orch.approve(first, make_approvals(first, treasury, compliance), now=NOW)
    second = make_intent(issuer, intent_id=intent_id, amount=99_999, nonce_seed=2)
    with pytest.raises(PaymentError) as exc:
        orch.approve(second, make_approvals(second, treasury, compliance), now=NOW)
    assert exc.value.code == "intent_conflict"
    assert len(store.list_all()) == 1


def test_execute_without_approval_is_rejected(issuer, tmp_path):
    wallet = FakeWallet()
    orch, _, _ = make_orchestrator(tmp_path, wallet)
    intent = make_intent(issuer)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW)
    assert exc.value.code == "not_approved"
    assert wallet.send_calls == []


def test_execute_rejects_payload_mismatch(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    tampered = copy.deepcopy(intent)
    tampered["amount"] += 1
    with pytest.raises(PaymentError) as exc:
        orch.execute(tampered, now=NOW)
    assert exc.value.code == "intent_conflict"
    assert wallet.send_calls == []
    assert store.get(intent["intent_id"]).status == STATUS_APPROVED


def test_happy_path_broadcast_confirm_and_idempotency(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(statuses=[status(0, confirmed=False), status(1, block_height=101, tip=101)])
    orch, store, clock, intent, record = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    broadcast = orch.execute(intent, now=NOW)
    assert broadcast.status == STATUS_BROADCAST and broadcast.txid == TXID
    assert broadcast.broadcast_at == NOW
    assert wallet.send_calls == [(RECIPIENT, 20_000, "INV-PAY-1")]

    # First status poll is still pending; wait advances the fake clock and confirms.
    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED and settled.confirmed
    assert settled.confirmations == 1 and settled.block_height == 101 and settled.block_hash == BLOCK_HASH
    assert settled.confirmed_at == NOW + 10
    assert clock.t == NOW + 10

    # A repeated execute after confirmation is a no-op, even at a later time.
    again = orch.execute(intent, now=NOW + 5000)
    assert again.status == STATUS_CONFIRMED and again.txid == TXID
    assert wallet.send_calls == [(RECIPIENT, 20_000, "INV-PAY-1")]
    assert len(store.list_all()) == 1


def test_execute_on_broadcast_record_only_refreshes(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(statuses=[status(1, block_height=100, tip=100)])
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    orch.execute(intent, now=NOW)
    refreshed = orch.execute(intent, now=NOW + 5)
    assert refreshed.status == STATUS_CONFIRMED
    assert len(wallet.send_calls) == 1


def test_min_confirmations_two_waits_for_second_confirmation(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(statuses=[status(1, block_height=100, tip=101), status(2, block_height=100, tip=101)])
    orch, _, clock, intent, _ = approved_setup(
        tmp_path, issuer, treasury, compliance, wallet, min_confirmations=2
    )
    orch.execute(intent, now=NOW)
    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED and settled.confirmations == 2
    assert clock.t == NOW + 10


def test_definite_wallet_rejection_marks_failed_and_never_resends(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(send_behavior=ZecdAdapterError("rpc_-26", "tx rejected by node"))
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW)
    assert exc.value.code == "broadcast_rejected"
    record = store.get(intent["intent_id"])
    assert record.status == STATUS_FAILED and record.txid is None
    assert "rpc_-26" in record.last_error
    with pytest.raises(PaymentError) as again:
        orch.execute(intent, now=NOW + 1)
    assert again.value.code == "payment_failed"
    assert len(wallet.send_calls) == 1


def test_ambiguous_outcome_is_not_retried_without_reconciliation(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(send_behavior=ZecdAdapterError("zecd_timeout", "timed out after send"))
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW)
    assert exc.value.code == "broadcast_outcome_unknown"
    record = store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST_UNKNOWN and record.txid is None

    # No matching history: execute must refuse to resend.
    with pytest.raises(PaymentError) as again:
        orch.execute(intent, now=NOW + 5)
    assert again.value.code == "reconciliation_required"
    assert len(wallet.send_calls) == 1


def test_reconcile_finds_previously_broadcast_tx_and_confirms(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_unreachable", "connection reset after submit"),
        statuses=[status(1, block_height=105, tip=105)],
        history=[
            {
                "txid": TXID,
                "category": "send",
                "address": RECIPIENT,
                "amountZat": -20_000,
                "memoStr": "INV-PAY-1",
                "time": NOW + 2,
                "status": "mined",
            }
        ],
    )
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW)
    assert exc.value.code == "broadcast_outcome_unknown"
    assert len(wallet.send_calls) == 1

    # Reconcile matches the outgoing history entry and refreshes confirmation.
    settled = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert settled.status == STATUS_CONFIRMED and settled.txid == TXID
    assert settled.block_height == 105 and settled.confirmations == 1
    assert len(wallet.send_calls) == 1

    # A later execute is a no-op because the tx was found and confirmed.
    assert orch.execute(intent, now=NOW + 100).status == STATUS_CONFIRMED
    assert len(wallet.send_calls) == 1


def test_reconcile_ignores_non_matching_history_entries(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"),
        statuses=[status(1)],
        history=[
            {"txid": TXID, "category": "receive", "address": RECIPIENT, "amountZat": 20_000, "memoStr": "INV-PAY-1", "time": NOW},
            {"txid": TXID, "category": "send", "address": RECIPIENT, "amountZat": -19_999, "memoStr": "INV-PAY-1", "time": NOW},
            {"txid": TXID, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "memoStr": "OTHER-INVOICE", "time": NOW},
            {"txid": TXID, "category": "send", "address": "utest1someoneelse", "amountZat": -20_000, "memoStr": "INV-PAY-1", "time": NOW},
            {"txid": TXID, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "memoStr": "INV-PAY-1", "time": NOW - 5000},
        ],
    )
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    result = orch.reconcile(intent["intent_id"], now=NOW + 10)
    assert result.status == STATUS_BROADCAST_UNKNOWN and result.txid is None
    assert len(wallet.send_calls) == 1


def test_ambiguous_history_with_two_candidates_requires_manual_review(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"),
        history=[
            {"txid": TXID, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "time": NOW + 1},
            {"txid": TXID2, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "time": NOW + 2},
        ],
    )
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    result = orch.reconcile(intent["intent_id"], now=NOW + 10)
    assert result.status == STATUS_BROADCAST_UNKNOWN and result.txid is None


def test_ambiguous_history_with_unique_memo_match_reconciles(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"),
        statuses=[status(0, confirmed=False)],
        history=[
            {"txid": TXID2, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "memoStr": "OTHER", "time": NOW + 1},
            {"txid": TXID, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "memoStr": "INV-PAY-1", "time": NOW + 2},
        ],
    )
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    result = orch.reconcile(intent["intent_id"], now=NOW + 10)
    assert result.status == STATUS_BROADCAST and result.txid == TXID


def test_manual_retry_after_review_requires_note_and_resends_once(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"), history=[])
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    assert store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN

    with pytest.raises(PaymentError) as exc:
        orch.retry_after_review(intent, note="   ", now=NOW + 5)
    assert exc.value.code == "review_note_required"
    assert len(wallet.send_calls) == 1

    wallet.send_behavior = TXID2
    retried = orch.retry_after_review(intent, note="checked node and wallet history: not broadcast", now=NOW + 5)
    assert retried.status == STATUS_BROADCAST and retried.txid == TXID2
    assert len(wallet.send_calls) == 2
    final_record = store.get(intent["intent_id"])
    assert final_record.review_note == "checked node and wallet history: not broadcast"
    assert final_record.last_error is None  # cleared once the retry was accepted as broadcast


def test_manual_retry_not_applicable_when_already_broadcast(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(statuses=[status(0, confirmed=False)])
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    orch.execute(intent, now=NOW)
    with pytest.raises(PaymentError) as exc:
        orch.retry_after_review(intent, note="no reason", now=NOW + 1)
    assert exc.value.code == "manual_retry_not_applicable"


def test_manual_retry_finds_history_and_does_not_resend(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"),
        statuses=[status(1, block_height=110, tip=110)],
        history=[
            {"txid": TXID, "category": "send", "address": RECIPIENT, "amountZat": -20_000, "memoStr": "INV-PAY-1", "time": NOW + 1}
        ],
    )
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    result = orch.retry_after_review(intent, note="review", now=NOW + 5)
    assert result.status == STATUS_CONFIRMED and result.txid == TXID
    assert len(wallet.send_calls) == 1


def test_expired_intent_is_not_broadcast(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 900)
    assert exc.value.code == "expired"
    assert store.get(intent["intent_id"]).status == STATUS_EXPIRED
    assert wallet.send_calls == []


def test_unknown_outcome_expires_at_intent_expiry(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"), history=[])
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    with pytest.raises(PaymentError) as exc:
        orch.execute(intent, now=NOW + 900)
    assert exc.value.code in ("payment_expired", "expired")
    assert store.get(intent["intent_id"]).status == STATUS_EXPIRED
    assert len(wallet.send_calls) == 1


def test_wallet_reported_expired_transaction_marks_expired(issuer, treasury, compliance, tmp_path):
    expired = SimpleNamespace(confirmations=-1, confirmed=False, block_height=None, block_hash=None, status="expired", chain_tip=200)
    wallet = FakeWallet(statuses=[expired])
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    orch.execute(intent, now=NOW)
    result = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=30, poll_interval_seconds=5)
    assert result.status == STATUS_EXPIRED
    assert result.txid == TXID


def test_wait_handles_transient_status_errors(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        statuses=[
            ZecdAdapterError("zecd_unreachable", "temporary"),
            status(1, block_height=100, tip=100),
        ]
    )
    orch, _, clock, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    orch.execute(intent, now=NOW)
    result = orch.wait_for_settlement(intent["intent_id"], timeout_seconds=60, poll_interval_seconds=10)
    assert result.status == STATUS_CONFIRMED
    assert clock.t == NOW + 10


def test_wait_times_out_without_resending(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(statuses=[status(0, confirmed=False)])
    orch, store, clock, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    orch.execute(intent, now=NOW)
    with pytest.raises(PaymentError) as exc:
        orch.wait_for_settlement(intent["intent_id"], timeout_seconds=30, poll_interval_seconds=10)
    assert exc.value.code == "confirmation_timeout"
    record = store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST and record.txid == TXID
    assert len(wallet.send_calls) == 1
    assert clock.t >= NOW + 30


def test_wait_on_approved_payment_is_an_error(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet()
    orch, _, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError) as exc:
        orch.wait_for_settlement(intent["intent_id"], timeout_seconds=10)
    assert exc.value.code == "not_broadcast"


def test_reconcile_reports_unavailable_history(issuer, treasury, compliance, tmp_path):
    wallet = FakeWallet(
        send_behavior=ZecdAdapterError("zecd_timeout", "ambiguous"),
        history=ZecdAdapterError("zecd_unreachable", "history unavailable"),
    )
    orch, store, _, intent, _ = approved_setup(tmp_path, issuer, treasury, compliance, wallet)
    with pytest.raises(PaymentError):
        orch.execute(intent, now=NOW)
    with pytest.raises(PaymentError) as exc:
        orch.reconcile(intent["intent_id"], now=NOW + 1)
    assert exc.value.code == "reconciliation_unavailable"
    assert store.get(intent["intent_id"]).status == STATUS_BROADCAST_UNKNOWN


def test_concurrent_execute_only_one_caller_sends(issuer, treasury, compliance, tmp_path):
    store = PaymentStore(tmp_path / "payments.sqlite3")
    clock = Clock(NOW)

    def slow_send(recipient, amount, memo):
        time.sleep(0.15)
        return TXID

    wallet = FakeWallet(send_behavior=slow_send, statuses=[status(0, confirmed=False)])
    orch = PaymentOrchestrator(
        wallet, store, policy=ApprovalPolicy(), clock=clock, sleep=clock.sleep, poll_interval_seconds=1
    )
    intent = make_intent(issuer)
    orch.approve(intent, make_approvals(intent, treasury, compliance), now=NOW)

    barrier = threading.Barrier(2)
    outcomes: list[object] = []
    lock = threading.Lock()

    def worker():
        barrier.wait()
        try:
            result = orch.execute(intent, now=NOW)
            with lock:
                outcomes.append(result.status)
        except PaymentError as exc:
            with lock:
                outcomes.append(exc.code)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(wallet.send_calls) == 1
    assert len(outcomes) == 2
    assert outcomes.count(STATUS_BROADCAST) == 1
    assert outcomes.count("broadcast_in_progress_or_unknown") == 1
    record = store.get(intent["intent_id"])
    assert record.status == STATUS_BROADCAST and record.txid == TXID
