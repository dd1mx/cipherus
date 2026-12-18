from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest
import requests

from cipherus.address import (
    UA_TYPECODE_ORCHARD,
    UA_TYPECODE_SAPLING,
    make_sapling_testnet_address,
    make_transparent_testnet_address,
    make_unified_testnet_address,
)
from cipherus.zcash_zecd import (
    ZecdAdapterError,
    ZecdConfig,
    ZecdTestnetWallet,
    ZecdUnsafeOperationError,
    zats_to_zec_string,
    zec_to_zats,
)

TXID = "ab" * 32
ORCHARD_UA = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
SAPLING_UA = make_unified_testnet_address([(UA_TYPECODE_SAPLING, bytes(range(100, 143)))])
SAPLING = make_sapling_testnet_address(bytes(range(43)))
TRANSPARENT = make_transparent_testnet_address(bytes(range(20)))


def make_wallet(**overrides) -> ZecdTestnetWallet:
    config = ZecdConfig(
        rpc_url="http://127.0.0.1:18232/",
        rpc_user="cipherus",
        rpc_password="test-password",
        allow_send=False,
    )
    return ZecdTestnetWallet(dataclasses.replace(config, **overrides))


def test_zat_zeta_conversions_are_exact():
    assert zats_to_zec_string(1) == "0.00000001"
    assert zats_to_zec_string(10_000) == "0.00010000"
    assert zats_to_zec_string(12_345_678) == "0.12345678"
    assert zats_to_zec_string(12_500_000) == "0.12500000"
    assert zats_to_zec_string(2_100_000_000_000_000) == "21000000.00000000"
    assert zec_to_zats(0.125) == 12_500_000
    assert zec_to_zats("0.00010000") == 10_000
    assert zec_to_zats(1) == 100_000_000
    assert zec_to_zats(1.249) == 124_900_000
    assert zec_to_zats(0) == 0


@pytest.mark.parametrize("value", [0, -1, 1.5, "100", True, None, 21_000_000 * 100_000_000 + 1])
def test_zats_to_zec_string_rejects_bad_amounts(value):
    with pytest.raises(ZecdAdapterError) as exc:
        zats_to_zec_string(value)
    assert exc.value.code == "invalid_amount"


def test_zec_to_zats_rejects_sub_zatoshi_precision():
    with pytest.raises(ZecdAdapterError):
        zec_to_zats("0.000000001")


def test_non_loopback_rpc_url_is_refused():
    with pytest.raises(ZecdAdapterError) as exc:
        make_wallet(rpc_url="http://192.168.1.50:18232/")
    assert exc.value.code == "unsafe_rpc_url"
    with pytest.raises(ZecdAdapterError):
        make_wallet(rpc_url="https://rpc.example.com/")
    with pytest.raises(ZecdAdapterError):
        make_wallet(rpc_password="")


def test_localhost_and_ipv6_loopback_are_allowed():
    make_wallet(rpc_url="http://localhost:18232/")
    make_wallet(rpc_url="http://[::1]:18232/")


def test_sending_disabled_by_default():
    wallet = make_wallet()
    with pytest.raises(ZecdUnsafeOperationError) as exc:
        wallet.send_shielded(ORCHARD_UA, 10_000)
    assert exc.value.code == "sending_disabled"


def test_transparent_recipient_is_refused():
    wallet = make_wallet(allow_send=True)
    with pytest.raises(ZecdUnsafeOperationError) as exc:
        wallet.validate_transfer(TRANSPARENT, 10_000)
    assert exc.value.code == "transparent_recipient_refused"


@pytest.mark.parametrize("recipient", [ORCHARD_UA, SAPLING_UA, SAPLING])
def test_shielded_recipients_are_accepted(recipient):
    wallet = make_wallet(allow_send=True)
    info = wallet.validate_transfer(recipient, 10_000, "memo")
    assert info.is_shielded


def test_send_builds_expected_zecd_rpc_call(monkeypatch):
    wallet = make_wallet(allow_send=True)
    calls = []

    def fake_rpc(method, params=None, timeout=None):
        calls.append((method, params, timeout))
        if method == "getblockchaininfo":
            return {"chain": "test", "blocks": 4_745_213}
        if method == "sendtoaddress":
            return TXID
        raise AssertionError(method)

    monkeypatch.setattr(wallet, "_rpc", fake_rpc)
    txid = wallet.send_shielded(ORCHARD_UA, 10_000, "INV-42")
    assert txid == TXID
    assert calls[0][0] == "getblockchaininfo"
    method, params, timeout = calls[1]
    assert method == "sendtoaddress"
    assert timeout == wallet.config.send_timeout_seconds
    assert params[:2] == [ORCHARD_UA, "0.00010000"]
    assert params[4] is False and params[5] is False and params[10] is False
    assert params[11] == b"INV-42".hex()


def test_send_without_memo_omits_memo_argument(monkeypatch):
    wallet = make_wallet(allow_send=True)

    def fake_rpc(method, params=None, timeout=None):
        if method == "getblockchaininfo":
            return {"chain": "test"}
        assert method == "sendtoaddress"
        assert len(params) == 11
        return TXID

    monkeypatch.setattr(wallet, "_rpc", fake_rpc)
    assert wallet.send_shielded(ORCHARD_UA, 1) == TXID


def test_send_refuses_when_zecd_is_not_on_testnet(monkeypatch):
    wallet = make_wallet(allow_send=True)
    monkeypatch.setattr(wallet, "_rpc", lambda method, params=None, timeout=None: {"chain": "main"})
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.send_shielded(ORCHARD_UA, 10_000)
    assert exc.value.code == "not_testnet"


def test_send_rejects_sub_zatoshi_and_oversized_memo():
    wallet = make_wallet(allow_send=True)
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.validate_transfer(ORCHARD_UA, 10_000, "x" * 513)
    assert exc.value.code == "invalid_memo"


def test_balances_convert_decimal_zec_to_zats(monkeypatch):
    wallet = make_wallet()
    responses = {
        "getbalances": {"mine": {"trusted": 0.125, "untrusted_pending": 0.0001, "immature": 0.0}},
        "getbalance": 0.125,
    }
    monkeypatch.setattr(wallet, "_rpc", lambda method, params=None, timeout=None: responses[method])
    assert wallet.balances() == {"trusted": 12_500_000, "untrusted_pending": 10_000, "immature": 0}
    assert wallet.spendable_balance_zats() == 12_500_000


def test_new_address_must_be_shielded_testnet(monkeypatch):
    wallet = make_wallet()
    monkeypatch.setattr(wallet, "_rpc", lambda method, params=None, timeout=None: ORCHARD_UA)
    assert wallet.new_address() == ORCHARD_UA

    monkeypatch.setattr(wallet, "_rpc", lambda method, params=None, timeout=None: TRANSPARENT)
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.new_address()
    assert exc.value.code == "not_shielded"


def test_transaction_status_pending_and_confirmed(monkeypatch):
    wallet = make_wallet()
    state = {"tx": {"confirmations": 0, "details": [{"pool": "ironwood"}]}, "tip": 100}
    monkeypatch.setattr(wallet, "_rpc", lambda method, params=None, timeout=None: state["tx"] if method == "gettransaction" else state["tip"])
    pending = wallet.transaction_status(TXID)
    assert pending.status == "pending" and pending.confirmations == 0 and not pending.confirmed
    assert pending.pool == "ironwood"

    state["tx"] = {
        "confirmations": 2,
        "blockheight": 99,
        "blockhash": "00" * 32,
        "details": [{"pool": "ironwood"}],
    }
    state["tip"] = 100
    confirmed = wallet.transaction_status(TXID)
    assert confirmed.status == "confirmed" and confirmed.confirmed
    assert confirmed.block_height == 99 and confirmed.chain_tip == 100 and confirmed.confirmations == 2


def test_wait_for_confirmations_progresses_and_returns(monkeypatch):
    wallet = make_wallet()
    statuses = iter(
        [
            SimpleNamespace(status="pending", confirmations=0, block_height=None, chain_tip=100, confirmed=False),
            SimpleNamespace(status="confirmed", confirmations=1, block_height=101, chain_tip=101, confirmed=True),
        ]
    )
    monkeypatch.setattr(wallet, "transaction_status", lambda txid: next(statuses))
    monkeypatch.setattr("cipherus.zcash_zecd.time.sleep", lambda _: None)
    result = wallet.wait_for_confirmations(TXID, min_confirmations=1, timeout_seconds=60)
    assert result.confirmed and result.confirmations == 1


def test_wait_for_confirmations_times_out(monkeypatch):
    wallet = make_wallet()
    clock = {"now": 0.0}
    monkeypatch.setattr(
        wallet,
        "transaction_status",
        lambda txid: SimpleNamespace(status="pending", confirmations=0, block_height=None, chain_tip=100, confirmed=False),
    )
    monkeypatch.setattr("cipherus.zcash_zecd.time.monotonic", lambda: clock["now"])
    monkeypatch.setattr("cipherus.zcash_zecd.time.sleep", lambda seconds: clock.__setitem__("now", clock["now"] + seconds))
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.wait_for_confirmations(TXID, timeout_seconds=20, poll_interval_seconds=5)
    assert exc.value.code == "confirmation_timeout"


def test_wait_for_confirmations_reports_expired(monkeypatch):
    wallet = make_wallet()
    monkeypatch.setattr(
        wallet,
        "transaction_status",
        lambda txid: SimpleNamespace(status="expired", confirmations=-1, block_height=None, chain_tip=100, confirmed=False),
    )
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.wait_for_confirmations(TXID, timeout_seconds=20)
    assert exc.value.code == "transaction_expired"


def test_list_transactions_uses_z_listtransactions_shape(monkeypatch):
    wallet = make_wallet()
    calls = []
    sample = [
        {
            "txid": TXID,
            "category": "send",
            "address": ORCHARD_UA,
            "amountZat": -20_000,
            "memoStr": "INV-42",
            "pool": "ironwood",
            "status": "mined",
            "time": 1_800_000_000,
        }
    ]

    def fake_rpc(method, params=None, timeout=None):
        calls.append((method, params))
        return sample

    monkeypatch.setattr(wallet, "_rpc", fake_rpc)
    assert wallet.list_transactions(count=500, skip=0) == sample
    assert calls == [("z_listtransactions", [500, 0, False])]
    for count, skip in ((0, 0), (10_001, 0), (True, 0), (10, -1), (10, True)):
        with pytest.raises(ZecdAdapterError) as exc:
            wallet.list_transactions(count=count, skip=skip)
        assert exc.value.code == "invalid_parameter"
    monkeypatch.setattr(wallet, "_rpc", lambda method, params=None, timeout=None: {"not": "a list"})
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.list_transactions()
    assert exc.value.code == "zecd_bad_response"


def test_invalid_txid_rejected():
    wallet = make_wallet()
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.transaction_status("not-a-txid")
    assert exc.value.code == "invalid_txid"


def test_rpc_error_and_transport_error_mapping(monkeypatch):
    wallet = make_wallet()

    class FakeResponse:
        status_code = 500

        def json(self):
            return {"result": None, "error": {"code": -13, "message": "locked"}, "id": "x"}

    monkeypatch.setattr(wallet._session, "post", lambda *a, **k: FakeResponse())
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.wallet_info()
    assert exc.value.code == "rpc_-13" and "locked" in exc.value.message

    def fail(*args, **kwargs):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(wallet._session, "post", fail)
    with pytest.raises(ZecdAdapterError) as exc:
        wallet.wallet_info()
    assert exc.value.code == "zecd_unreachable"
