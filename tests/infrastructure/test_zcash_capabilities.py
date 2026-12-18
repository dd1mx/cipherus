"""Milestone 008: backend capability checks, network mismatch and unsupported operations."""

from __future__ import annotations

import pytest

from cipherus.zcash_backend import NETWORK_TESTNET, NetworkInfo, ZcashBackendError
from infrastructure.helpers import FakeBackend, make_capabilities, make_status


def test_unsupported_operations_are_rejected_before_touching_the_backend():
    caps = make_capabilities(
        supports_send=False,
        supports_shielded=False,
        supports_history=False,
        supports_balance=False,
        supports_network_info=False,
        supports_address_validation=False,
        supports_transaction_details=False,
        supports_memo=False,
    )
    backend = FakeBackend(capability_override=caps)
    operations = [
        (lambda: backend.send_shielded_payment("utest1x", 1000), "send_shielded_payment"),
        (lambda: backend.get_transaction_history(), "get_transaction_history"),
        (lambda: backend.get_balance(), "get_balance"),
        (lambda: backend.get_network_info(), "get_network_info"),
        (lambda: backend.validate_address("utest1x"), "validate_address"),
        (lambda: backend.get_transaction_details("ab" * 32), "get_transaction_details"),
    ]
    for call, label in operations:
        with pytest.raises(ZcashBackendError) as exc:
            call()
        assert exc.value.code == "unsupported_capability", label
        assert label in exc.value.message
    # Capability check happened before any wallet send/status/history call.
    assert backend.send_calls == [] and backend.history_calls == 0
    # Unsupported memo is rejected even when send itself is supported.
    memo_off = FakeBackend(capability_override=make_capabilities(supports_memo=False))
    with pytest.raises(ZcashBackendError) as exc:
        memo_off.send_shielded_payment("utest1x", 1000, "memo")
    assert exc.value.code == "unsupported_capability"
    assert memo_off.send_calls == []
    # Without a memo the same backend can send.
    assert memo_off.send_shielded_payment("utest1x", 1000) == "ab" * 32


def test_transparent_and_shielded_capabilities_are_explicit():
    transparent_backend = FakeBackend(
        capability_override=make_capabilities(supports_transparent=True, supports_shielded=False, supports_orchard=False, supports_sapling=False)
    )
    caps = transparent_backend.get_capabilities()
    assert caps.supports_transparent is True and caps.supports_shielded is False
    assert caps.supports_orchard is False and caps.supports_sapling is False
    with pytest.raises(ZcashBackendError) as exc:
        transparent_backend.send_shielded_payment("utest1x", 1000)
    assert exc.value.code == "unsupported_capability"
    assert transparent_backend.send_calls == []
    # Fake backend default has UNKNOWN Ironwood, never guessed True.
    assert transparent_backend.capabilities.supports_ironwood is None


def test_network_mismatch_fails_before_send_or_history_operations():
    for network in ("zcash-mainnet", "zcash-regtest", "unknown"):
        info = NetworkInfo(
            network=network, chain="test", block_height=10, backend_id="fake-zcash",
            backend_version=None, protocol_version=None, subversion=None, connections=1,
        )
        backend = FakeBackend(network_info=info)
        with pytest.raises(ZcashBackendError) as exc:
            backend.send_shielded_payment("utest1x", 1000, "memo")
        assert exc.value.code == "wrong_network"
        assert backend.send_calls == []
    # require_network checks the explicitly reported network field.
    info = NetworkInfo(network="zcash-mainnet", chain="main", block_height=1, backend_id="x", backend_version=None, protocol_version=None, subversion=None, connections=None)
    backend = FakeBackend(network_info=info)
    with pytest.raises(ZcashBackendError) as exc:
        backend.require_network("zcash-testnet")
    assert exc.value.code == "wrong_network"


def test_backend_error_codes_are_structured_and_no_silent_downgrade():
    # A backend with send enabled but shielded disabled must never fall back to transparent.
    backend = FakeBackend(capability_override=make_capabilities(supports_send=True, supports_shielded=False, supports_transparent=True))
    with pytest.raises(ZcashBackendError) as exc:
        backend.send_shielded_payment("utest1x", 1000, "memo")
    assert exc.value.code == "unsupported_capability"
    assert backend.send_calls == []
    # Injected definite rejection / ambiguous failures keep their structured codes.
    rejected = FakeBackend(send_behavior=ZcashBackendError("rpc_-26", "rejected by node"))
    with pytest.raises(ZcashBackendError) as exc2:
        rejected.send_shielded_payment("utest1x", 1000)
    assert exc2.value.code == "rpc_-26"
    ambiguous = FakeBackend(send_behavior=TimeoutError("timed out"))
    with pytest.raises(Exception) as exc3:
        ambiguous.send_shielded_payment("utest1x", 1000)
    assert isinstance(exc3.value, TimeoutError)


def test_fake_backend_history_and_status_remain_deterministic_for_reconciliation():
    history = [
        {"category": "send", "txid": "ab" * 32, "address": "utest1x", "amountZat": -1000, "time": 10, "memoStr": "INV-1"}
    ]
    backend = FakeBackend(statuses=[make_status(confirmations=2)], history=history)
    assert backend.get_transaction_history() == history
    assert backend.get_transaction_status("ab" * 32).confirmed is True
    assert backend.get_confirmations("ab" * 32) == 2
