from __future__ import annotations

import dataclasses
import json
import subprocess
from types import SimpleNamespace

import pytest

from cipherus.address import (
    UA_TYPECODE_ORCHARD,
    UA_TYPECODE_SAPLING,
    make_transparent_testnet_address,
    make_unified_testnet_address,
)
from cipherus.zcash_testnet import (
    UnsafeOperationError,
    ZcashAdapterError,
    ZingoConfig,
    ZingoTestnetWallet,
    parse_balance,
    parse_quicksend_txids,
    parse_transaction_summaries,
)

TXID = "ab" * 32
TXID2 = "cd" * 32
ORCHARD_UA = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
SAPLING_UA = make_unified_testnet_address([(UA_TYPECODE_SAPLING, bytes(range(100, 143)))])
TRANSPARENT = make_transparent_testnet_address(bytes(range(20)))

BALANCE_TEXT = """
[
    confirmed_ironwood_balance: no view capability
    unconfirmed_ironwood_balance: no view capability
    total_ironwood_balance: no view capability

    confirmed_orchard_balance: 100_000
    unconfirmed_orchard_balance: 0
    total_orchard_balance: 100_000

    confirmed_sapling_balance: 0
    unconfirmed_sapling_balance: 0
    total_sapling_balance: 0

    confirmed_transparent_balance: 5_000
    unconfirmed_transparent_balance: 0
    total_transparent_balance: 5_000
]
"""

TX_SUMMARIES = f"""
{{
    txid: {TXID}
    datetime: 2026-12-14 22:00:00 UTC
    status: confirmed
    blockheight: 4700000
    kind: sent
    value: 12345
    fee: 10000
}}

{{
    txid: {TXID2}
    datetime: 2026-12-14 22:01:00 UTC
    status: mempool
    blockheight: 4700001
    kind: received
    value: 50000
    fee: 10000
}}
"""


def make_wallet(**overrides) -> ZingoTestnetWallet:
    config = ZingoConfig(
        command_prefix=("zingolib-cli",),
        wallet_dir="/tmp/cipherus-testnet-wallet",
        indexer="https://testnet.example:443",
        allow_send=False,
    )
    return ZingoTestnetWallet(dataclasses.replace(config, **overrides))


class FakeRunner:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append(list(command))
        if not self.responses:
            raise AssertionError(f"unexpected zingo invocation: {command}")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return SimpleNamespace(returncode=0, stdout=response, stderr="")

    @property
    def last_command(self):
        return self.calls[-1]


def test_parse_balance_and_totals():
    balance = parse_balance(BALANCE_TEXT)
    assert balance.confirmed_orchard == 100_000
    assert balance.total_orchard == 100_000
    assert balance.total_sapling == 0
    assert balance.total_transparent == 5_000
    assert balance.total_ironwood is None
    assert balance.total_shielded == 100_000


def test_parse_balance_rejects_missing_fields():
    with pytest.raises(ZcashAdapterError) as exc:
        parse_balance("confirmed_orchard_balance: 1\n")
    assert exc.value.code == "parse_error"


def test_parse_transactions_handles_brace_lines_inside_output():
    # Real summaries contain nested braces; those lines must not split records.
    text = TX_SUMMARIES.replace("kind: sent", "kind: sent\n    extra: {nested}")
    parsed = parse_transaction_summaries(text)
    assert parsed[TXID]["status"] == "confirmed"
    assert parsed[TXID]["blockheight"] == 4_700_000
    assert parsed[TXID2]["status"] == "mempool"


def test_parse_transactions_empty_output():
    assert parse_transaction_summaries("") == {}


def test_parse_quicksend_txids_and_error():
    assert parse_quicksend_txids(
        "Launching sync task...\nSync completed succesfully\n" + json.dumps({"txids": [TXID], "transmissions": []})
    ) == (TXID,)
    with pytest.raises(ZcashAdapterError) as exc:
        parse_quicksend_txids(json.dumps({"error": "insufficient funds"}))
    assert exc.value.code == "zingo_error"
    with pytest.raises(ZcashAdapterError):
        parse_quicksend_txids(json.dumps({"txids": ["not-a-txid"]}))
    with pytest.raises(ZcashAdapterError):
        parse_quicksend_txids("no json here")


def test_offline_commands_pin_testnet_and_never_pass_server_or_seed(monkeypatch):
    address_json = json.dumps(
        [
            {
                "account": 0,
                "address_index": 0,
                "has_orchard": True,
                "has_sapling": False,
                "has_transparent": False,
                "encoded_address": ORCHARD_UA,
            }
        ]
    )
    runner = FakeRunner([address_json])
    monkeypatch.setattr(subprocess, "run", runner)
    wallet = make_wallet()
    addresses = wallet.list_addresses()
    assert len(addresses) == 1 and addresses[0].has_orchard
    command = runner.last_command
    assert command == [
        "zingolib-cli",
        "--chain",
        "testnet",
        "--data-dir",
        "/tmp/cipherus-testnet-wallet",
        "addresses",
    ]
    assert "--server" not in command and "--seed" not in command and "mainnet" not in command


def test_online_commands_add_waitsync_and_explicit_server(monkeypatch):
    runner = FakeRunner([BALANCE_TEXT])
    monkeypatch.setattr(subprocess, "run", runner)
    balance = make_wallet().balance(timeout=123)
    assert balance.total_orchard == 100_000
    command = runner.last_command
    assert command[:8] == [
        "zingolib-cli",
        "--chain",
        "testnet",
        "--data-dir",
        "/tmp/cipherus-testnet-wallet",
        "--waitsync",
        "--server",
        "https://testnet.example:443",
    ]
    assert "--waitsync" in command
    assert command[command.index("--server") + 1] == "https://testnet.example:443"
    assert command[-1] == "balance"
    assert command.index("--server") < command.index("balance")


def test_new_address_returns_orchard_address(monkeypatch):
    response = json.dumps(
        {
            "account": 0,
            "address_index": 1,
            "has_orchard": True,
            "has_sapling": False,
            "has_transparent": False,
            "encoded_address": ORCHARD_UA,
        }
    )
    runner = FakeRunner([response])
    monkeypatch.setattr(subprocess, "run", runner)
    address = make_wallet().new_shielded_address("o")
    assert address.encoded_address == ORCHARD_UA
    assert address.info.has_orchard
    assert runner.last_command[-2:] == ["new_address", "o"]


def test_send_is_disabled_by_default(monkeypatch):
    runner = FakeRunner([])
    monkeypatch.setattr(subprocess, "run", runner)
    with pytest.raises(UnsafeOperationError) as exc:
        make_wallet().send_shielded(ORCHARD_UA, 10_000)
    assert exc.value.code == "sending_disabled"
    assert runner.calls == []


@pytest.mark.parametrize("allow_send", [True])
def test_transparent_recipient_is_refused_even_when_sending_enabled(monkeypatch, allow_send):
    runner = FakeRunner([])
    monkeypatch.setattr(subprocess, "run", runner)
    wallet = make_wallet(allow_send=True)
    # Plain transparent and a UA that also carries a transparent receiver.
    for recipient in (TRANSPARENT, "tm9iNYCVAhLLa4rJtfqqHauR5xL1REdpiDs"):
        with pytest.raises(ZcashAdapterError) as exc:
            wallet.validate_transfer(recipient, 10_000)
        assert exc.value.code in ("transparent_recipient_refused", "invalid_address")
    assert runner.calls == []


@pytest.mark.parametrize("recipient", [ORCHARD_UA, SAPLING_UA])
def test_shielded_send_runs_quicksend_and_parses_txid(monkeypatch, recipient):
    response = "Launching sync task...\n" + json.dumps({"txids": [TXID], "transmissions": ["ok"]})
    runner = FakeRunner([response])
    monkeypatch.setattr(subprocess, "run", runner)
    wallet = make_wallet(allow_send=True)
    result = wallet.send_shielded(recipient, 12_345, "invoice INV-1")
    assert result.txids == (TXID,)
    command = runner.last_command
    assert command[-4:] == ["quicksend", recipient, "12345", "invoice INV-1"]
    assert "--chain" in command and command[command.index("--chain") + 1] == "testnet"
    assert "--server" in command and "--waitsync" in command


def test_send_rejects_bad_amounts_and_long_memo(monkeypatch):
    wallet = make_wallet(allow_send=True)
    for amount in (0, -1, 1.5, "100", True, 21_000_000 * 100_000_000 + 1):
        with pytest.raises(ZcashAdapterError) as exc:
            wallet.validate_transfer(ORCHARD_UA, amount)
        assert exc.value.code == "invalid_amount"
    with pytest.raises(ZcashAdapterError) as exc:
        wallet.validate_transfer(ORCHARD_UA, 10_000, "x" * 513)
    assert exc.value.code == "invalid_memo"


def test_wait_for_confirmations_returns_after_enough_blocks(monkeypatch):
    wallet = make_wallet(allow_send=True)
    # First poll: mempool, tip 100. Second poll: confirmed at 100, tip 100.
    # Third poll: confirmed at 100, tip 101 -> 2 confirmations.
    calls = {"transactions": 0}

    def fake_transactions(timeout=None):
        index = calls["transactions"]
        calls["transactions"] += 1
        return {
            TXID: {
                "txid": TXID,
                "status": "mempool" if index == 0 else "confirmed",
                "blockheight": 100,
            }
        }

    heights = iter([100, 100, 101])
    monkeypatch.setattr(wallet, "transactions", fake_transactions)
    monkeypatch.setattr(wallet, "height", lambda timeout=None: next(heights))
    monkeypatch.setattr("cipherus.zcash_testnet.time.sleep", lambda _: None)

    status = wallet.wait_for_confirmations(TXID, min_confirmations=2, timeout_seconds=60)
    assert status.confirmed
    assert status.status == "confirmed"
    assert status.block_height == 100
    assert status.chain_tip == 101
    assert status.confirmations == 2
    assert calls["transactions"] == 3


def test_wait_for_confirmations_times_out(monkeypatch):
    wallet = make_wallet(allow_send=True)
    monkeypatch.setattr(wallet, "transactions", lambda timeout=None: {})
    monkeypatch.setattr(wallet, "height", lambda timeout=None: 100)
    clock = {"now": 0.0}

    def fake_monotonic():
        return clock["now"]

    def fake_sleep(seconds):
        clock["now"] += seconds

    monkeypatch.setattr("cipherus.zcash_testnet.time.monotonic", fake_monotonic)
    monkeypatch.setattr("cipherus.zcash_testnet.time.sleep", fake_sleep)
    with pytest.raises(ZcashAdapterError) as exc:
        wallet.wait_for_confirmations(TXID, min_confirmations=1, timeout_seconds=30, poll_interval_seconds=10)
    assert exc.value.code == "confirmation_timeout"


def test_zingo_process_failure_is_surfaced(monkeypatch):
    def failing_run(command, **kwargs):
        return SimpleNamespace(returncode=101, stdout="", stderr="boom: indexer unreachable")

    monkeypatch.setattr(subprocess, "run", failing_run)
    with pytest.raises(ZcashAdapterError) as exc:
        make_wallet().balance()
    assert exc.value.code == "zingo_failed"
    assert "indexer unreachable" in exc.value.message


def test_quicksend_error_payload_is_surfaced(monkeypatch):
    runner = FakeRunner([json.dumps({"error": "insufficient balance"})])
    monkeypatch.setattr(subprocess, "run", runner)
    with pytest.raises(ZcashAdapterError) as exc:
        make_wallet(allow_send=True).send_shielded(ORCHARD_UA, 10_000)
    assert exc.value.code == "zingo_error"


def test_invalid_txid_rejected_by_wait(monkeypatch):
    with pytest.raises(ZcashAdapterError) as exc:
        make_wallet().wait_for_confirmations("not-a-txid")
    assert exc.value.code == "invalid_txid"
