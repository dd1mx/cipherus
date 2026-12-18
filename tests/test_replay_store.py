from __future__ import annotations

import base64
import copy
import threading

import pytest

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.payment_intent import (
    IssuerKeyPair,
    create_payment_intent,
    sign_payment_intent,
    verify_payment_intent,
)
from cipherus.replay_store import IntentStore

NOW = 1_800_000_000
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.fixture
def issuer() -> IssuerKeyPair:
    return IssuerKeyPair.from_private_bytes(bytes(range(32)))


@pytest.fixture
def store(tmp_path) -> IntentStore:
    return IntentStore(tmp_path / "intents.sqlite3")


def new_intent(issuer: IssuerKeyPair, *, invoice_id: str = "INV-1", nonce: bytes = b"\x01" * 32):
    return create_payment_intent(
        issuer,
        recipient_address=RECIPIENT,
        amount=5000,
        invoice_id=invoice_id,
        purpose="Replay test",
        created_at=NOW,
        expires_at=NOW + 900,
        ttl_seconds=900,
        nonce=b64u(nonce),
        now=NOW,
    )


def test_first_verification_is_recorded_and_second_is_duplicate(issuer, store):
    intent = new_intent(issuer)
    first = verify_payment_intent(intent, now=NOW + 1, store=store)
    assert first.valid and first.code == "ok"
    assert store.count() == 1

    second = verify_payment_intent(intent, now=NOW + 2, store=store)
    assert not second.valid and second.code == "duplicate_intent"
    assert store.count() == 1


def test_replay_is_detected_after_store_restart(issuer, tmp_path):
    path = tmp_path / "intents.sqlite3"
    intent = new_intent(issuer)
    assert verify_payment_intent(intent, now=NOW + 1, store=IntentStore(path)).valid

    reopened = IntentStore(path)
    result = verify_payment_intent(intent, now=NOW + 2, store=reopened)
    assert not result.valid and result.code == "duplicate_intent"
    assert reopened.count() == 1
    row = reopened.get(intent["intent_id"])
    assert row is not None
    assert row["nonce"] == intent["nonce"]
    assert row["invoice_id"] == "INV-1"
    assert len(row["payload_hash"]) == 64


def test_same_nonce_with_different_intent_id_is_duplicate_nonce(issuer, store):
    first = new_intent(issuer, invoice_id="INV-1", nonce=b"\x02" * 32)
    assert verify_payment_intent(first, now=NOW + 1, store=store).valid

    second = new_intent(issuer, invoice_id="INV-2", nonce=b"\x02" * 32)
    assert second["intent_id"] != first["intent_id"]
    result = verify_payment_intent(second, now=NOW + 1, store=store)
    assert not result.valid and result.code == "duplicate_nonce"
    assert store.count() == 1


def test_same_intent_id_with_new_nonce_is_duplicate_intent(issuer, store):
    first = new_intent(issuer, nonce=b"\x03" * 32)
    assert verify_payment_intent(first, now=NOW + 1, store=store).valid

    second = new_intent(issuer, nonce=b"\x04" * 32)
    second["intent_id"] = first["intent_id"]
    # The intent ID changed after signing, so this would be an invalid
    # signature. Re-sign it with the reused ID to reach the replay layer.
    second.pop("signature")
    second = sign_payment_intent(second, issuer)
    result = verify_payment_intent(second, now=NOW + 1, store=store)
    assert not result.valid and result.code == "duplicate_intent"
    assert store.count() == 1


def test_invalid_signature_is_not_recorded(issuer, store):
    intent = new_intent(issuer)
    tampered = copy.deepcopy(intent)
    tampered["amount"] += 1
    assert verify_payment_intent(tampered, now=NOW + 1, store=store).code == "invalid_signature"
    assert store.count() == 0
    # The legitimate intent can still be processed.
    assert verify_payment_intent(intent, now=NOW + 1, store=store).valid
    assert store.count() == 1


def test_expired_intent_is_not_recorded(issuer, store):
    intent = new_intent(issuer)
    result = verify_payment_intent(intent, now=NOW + 900, store=store)
    assert not result.valid and result.code == "expired"
    assert store.count() == 0


def test_future_intent_is_not_recorded(issuer, store):
    intent = new_intent(issuer)
    result = verify_payment_intent(intent, now=NOW - 1000, store=store)
    assert not result.valid and result.code == "not_yet_valid"
    assert store.count() == 0


def test_malformed_intent_is_not_recorded(issuer, store):
    intent = new_intent(issuer)
    intent["network"] = "zcash-mainnet"
    assert verify_payment_intent(intent, now=NOW + 1, store=store).code == "unsupported_network"
    assert store.count() == 0


def test_concurrent_same_intent_only_one_succeeds(issuer, tmp_path):
    path = tmp_path / "intents.sqlite3"
    IntentStore(path)
    intent = new_intent(issuer, nonce=b"\x05" * 32)
    results: list[str] = []
    barrier = threading.Barrier(8)
    lock = threading.Lock()

    def worker() -> None:
        own_store = IntentStore(path)
        barrier.wait()
        result = verify_payment_intent(intent, now=NOW + 1, store=own_store)
        with lock:
            results.append(result.code)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(results) == 8
    assert results.count("ok") == 1
    assert results.count("duplicate_intent") == 7
    assert IntentStore(path).count() == 1


def test_many_distinct_intents_are_all_recorded(issuer, store):
    for index in range(25):
        intent = new_intent(
            issuer,
            invoice_id=f"INV-{index}",
            nonce=index.to_bytes(32, "big"),
        )
        assert verify_payment_intent(intent, now=NOW + 1, store=store).valid
    assert store.count() == 25


def test_two_different_intents_can_share_invoice_id_at_this_layer(issuer, store):
    """Invoice-level duplication is a Phase 5 fraud-control concern, not a replay rule."""
    first = new_intent(issuer, invoice_id="INV-SAME", nonce=b"\x10" * 32)
    second = new_intent(issuer, invoice_id="INV-SAME", nonce=b"\x11" * 32)
    assert verify_payment_intent(first, now=NOW + 1, store=store).valid
    assert verify_payment_intent(second, now=NOW + 1, store=store).valid
    assert store.count() == 2
