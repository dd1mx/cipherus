"""Milestone 008: capability-based Zcash backend contract tests (deterministic fakes)."""

from __future__ import annotations

import pytest

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.zcash_backend import (
    BACKEND_API_VERSION,
    NETWORK_TESTNET,
    ZcashBackendError,
    ZecdBackend,
    adapt_wallet,
    default_zecd_capabilities,
    is_canonical_txid,
)
from cipherus.zcash_zecd import ZecdAdapterError, ZecdTxStatus
from infrastructure.helpers import (
    TXID,
    TXID2,
    FakeBackend,
    make_status,
)

ORCHARD_UA = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
TRANSPARENT_UA = make_unified_testnet_address([]) if False else None


class StubZecdWallet:
    """Minimal zecd-compatible wallet object for adapter contract tests."""

    def __init__(self, **overrides):
        from types import SimpleNamespace

        self.config = overrides.get("config", SimpleNamespace(rpc_timeout_seconds=30.0, send_timeout_seconds=300.0))
        self.chain = overrides.get("chain", "test")
        self.tip = overrides.get("tip", 4746000)
        self._network_info = overrides.get("network_info", {"version": 1200, "subversion": "/zecd:0.12.0-rc2/", "protocolversion": 170200, "connections": 1})
        self._balances = overrides.get("balances", {"trusted": 12_430_000, "untrusted_pending": 0, "immature": 0})
        self._spendable = overrides.get("spendable", 12_430_000)
        self._send_result = overrides.get("send_result", TXID)
        self._send_error = overrides.get("send_error")
        self._status = overrides.get("status", ZecdTxStatus(txid=TXID, status="confirmed", confirmations=2, block_height=100, chain_tip=4746000, block_hash="00" * 32, pool="ironwood"))
        self._status_error = overrides.get("status_error")
        self._history = overrides.get("history", [])
        self._history_error = overrides.get("history_error")
        self._details = overrides.get("details", {"txid": TXID, "confirmations": 2})
        self._validate_result = overrides.get("validate_result", {"isvalid": True})
        self.calls: list[tuple] = []

    def blockchain_info(self):
        self.calls.append(("blockchain_info",))
        return {"chain": self.chain, "blocks": self.tip}

    def network_info(self):
        self.calls.append(("network_info",))
        if isinstance(self._network_info, BaseException):
            raise self._network_info
        return dict(self._network_info)

    def chain_tip(self):
        self.calls.append(("chain_tip",))
        return self.tip

    def balances(self):
        self.calls.append(("balances",))
        return dict(self._balances)

    def spendable_balance_zats(self):
        self.calls.append(("spendable_balance_zats",))
        return self._spendable

    def validate_address(self, address):
        self.calls.append(("validate_address", address))
        return dict(self._validate_result)

    def send_shielded(self, recipient, amount_zatoshis, memo=""):
        self.calls.append(("send_shielded", recipient, amount_zatoshis, memo))
        if self._send_error is not None:
            raise self._send_error
        return self._send_result

    def transaction_status(self, txid):
        self.calls.append(("transaction_status", txid))
        if self._status_error is not None:
            raise self._status_error
        return self._status

    def list_transactions(self, *, count=200, skip=0):
        self.calls.append(("list_transactions", count, skip))
        if self._history_error is not None:
            raise self._history_error
        return list(self._history)

    def transaction(self, txid):
        self.calls.append(("transaction", txid))
        return dict(self._details) if isinstance(self._details, dict) else self._details


def test_capabilities_report_explicit_and_conservative_zecd_surface():
    wallet = StubZecdWallet()
    backend = adapt_wallet(wallet)
    caps = backend.get_capabilities()
    assert caps.api_version == BACKEND_API_VERSION
    assert caps.backend_id == "zecd"
    assert caps.provider_type == "local_wallet_rpc"
    assert caps.network == NETWORK_TESTNET
    assert caps.supports_send is True and caps.supports_shielded is True
    assert caps.supports_transparent is False
    assert caps.supports_orchard is True and caps.supports_sapling is True
    assert caps.supports_ironwood is None  # UNKNOWN: adapter does not request/assert Ironwood selection
    assert caps.supports_memo is True and caps.supports_history is True
    assert caps.fee_reporting is False and caps.pool_selection_control is False
    assert caps.rpc_timeout_seconds == 30.0 and caps.send_timeout_seconds == 300.0
    data = caps.to_dict()
    assert data["network"] == "zcash-testnet" and data["supports_transparent"] is False
    assert any("Ironwood" in note and "UNKNOWN" in note for note in data["notes"])
    assert any("Transparent sends are refused" in note for note in data["notes"])


def test_network_info_and_wrong_network_fail_closed_before_operations():
    wallet = StubZecdWallet()
    backend = ZecdBackend(wallet)
    info = backend.get_network_info()
    assert info.network == "zcash-testnet" and info.chain == "test"
    assert info.block_height == 4746000
    assert info.backend_version == "/zecd:0.12.0-rc2/"
    assert info.protocol_version == 170200 and info.connections == 1
    assert info.to_dict()["backend_id"] == "zecd"
    assert backend.get_block_height() == 4746000

    mainnet = ZecdBackend(StubZecdWallet(chain="main"))
    with pytest.raises(ZcashBackendError) as exc:
        mainnet.get_network_info()
    assert exc.value.code == "wrong_network"
    with pytest.raises(ZcashBackendError) as exc2:
        mainnet.send_shielded_payment(ORCHARD_UA, 10_000)
    assert exc2.value.code == "wrong_network"
    assert not any(call[0] == "send_shielded" for call in mainnet.wallet.calls)
    with pytest.raises(ZcashBackendError) as exc3:
        mainnet.require_network("zcash-mainnet")
    assert exc3.value.code == "wrong_network"


def test_balance_address_validation_and_send_contract_validation():
    wallet = StubZecdWallet()
    backend = ZecdBackend(wallet)
    balance = backend.get_balance()
    assert balance.spendable_zats == 12_430_000 and balance.trusted_zats == 12_430_000
    assert balance.to_dict()["untrusted_pending_zats"] == 0
    assert backend.validate_address(ORCHARD_UA)["valid"] is True
    assert backend.validate_address(ORCHARD_UA)["is_shielded"] is True
    # Malformed or mainnet address is rejected locally, never sent to wallet.
    bad = backend.validate_address("not-an-address")
    assert bad["valid"] is False and bad["is_shielded"] is False
    assert bad["reason"]
    # Send validates returned txid strictly.
    assert backend.send_shielded_payment(ORCHARD_UA, 10_000, "INV-1") == TXID
    assert ("send_shielded", ORCHARD_UA, 10_000, "INV-1") in wallet.calls
    for bad_txid in ("AB" * 32, "ab" * 31, "zz" * 32, "", 123, None):
        bad_backend = ZecdBackend(StubZecdWallet(send_result=bad_txid))
        with pytest.raises(ZcashBackendError) as exc:
            bad_backend.send_shielded_payment(ORCHARD_UA, 10_000)
        assert exc.value.code == "invalid_txid_response"
    # Adapter errors stay structured (definite rejection semantics rely on codes).
    rejected = ZecdBackend(StubZecdWallet(send_error=ZecdAdapterError("sending_disabled", "sending disabled")))
    with pytest.raises(ZecdAdapterError) as exc2:
        rejected.send_shielded_payment(ORCHARD_UA, 10_000)
    assert exc2.value.code == "sending_disabled"
    # Unexpected adapter exceptions are wrapped with structured backend error.
    crashed = ZecdBackend(StubZecdWallet(send_error=RuntimeError("boom")))
    with pytest.raises(ZcashBackendError) as exc3:
        crashed.send_shielded_payment(ORCHARD_UA, 10_000)
    assert exc3.value.code == "backend_error" and "RuntimeError" in exc3.value.message
    # Invalid memo type is rejected before wallet call.
    with pytest.raises(ZcashBackendError) as exc4:
        backend.send_shielded_payment(ORCHARD_UA, 10_000, b"bytes")
    assert exc4.value.code == "invalid_memo"


def test_status_and_history_response_validation_rejects_malformed_or_mismatched_data():
    wallet = StubZecdWallet(status=ZecdTxStatus(txid=TXID, status="confirmed", confirmations=2, block_height=100, chain_tip=4746000, block_hash="00" * 32, pool="ironwood"))
    backend = ZecdBackend(wallet)
    status = backend.get_transaction_status(TXID)
    assert status.txid == TXID and status.confirmed and status.confirmations == 2 and status.pool == "ironwood"
    assert backend.get_confirmations(TXID) == 2
    # Invalid txid formats are rejected before requesting the wallet.
    for bad_txid in ("AB" * 32, "ab" * 31, "zz" * 32, "", None, 42):
        calls_before = len(wallet.calls)
        with pytest.raises(ZcashBackendError) as exc:
            backend.get_transaction_status(bad_txid)  # type: ignore[arg-type]
        assert exc.value.code == "invalid_txid"
        assert len(wallet.calls) == calls_before
    # Wrong txid in status response.
    mismatch = ZecdBackend(StubZecdWallet(status=ZecdTxStatus(txid=TXID2, status="confirmed", confirmations=2, block_height=100, chain_tip=4746000, block_hash="00" * 32)))
    with pytest.raises(ZcashBackendError) as exc2:
        mismatch.get_transaction_status(TXID)
    assert exc2.value.code == "status_mismatch"
    # Malformed confirmation count (bool/string), block height/hash/tip.
    for status_obj in (
        ZecdTxStatus(txid=TXID, status="confirmed", confirmations=True, block_height=100, chain_tip=4746000, block_hash="00" * 32),  # type: ignore[arg-type]
        ZecdTxStatus(txid=TXID, status="confirmed", confirmations="2", block_height=100, chain_tip=4746000, block_hash="00" * 32),  # type: ignore[arg-type]
        ZecdTxStatus(txid=TXID, status="confirmed", confirmations=2, block_height=-1, chain_tip=4746000, block_hash="00" * 32),
        ZecdTxStatus(txid=TXID, status="confirmed", confirmations=2, block_height=100, chain_tip=4746000, block_hash="not-hex"),
        ZecdTxStatus(txid=TXID, status="confirmed", confirmations=2, block_height=100, chain_tip=-5, block_hash="00" * 32),
    ):
        bad = ZecdBackend(StubZecdWallet(status=status_obj))
        with pytest.raises(ZcashBackendError) as exc3:
            bad.get_transaction_status(TXID)
        assert exc3.value.code == "invalid_response"
    # Non-status response object is malformed.
    with pytest.raises(ZcashBackendError) as exc4:
        ZecdBackend(StubZecdWallet(status={"txid": TXID})).get_transaction_status(TXID)
    assert exc4.value.code == "invalid_response"
    # History entries are validated strictly.
    good_history = [{"category": "send", "txid": TXID, "amountZat": -20_000, "time": 100, "address": ORCHARD_UA, "memoStr": "INV"}]
    assert backend.list_transactions() == [] or backend.get_transaction_history() == []
    good_backend = ZecdBackend(StubZecdWallet(history=good_history))
    assert good_backend.get_transaction_history() == good_history
    for bad_history in (
        "not-a-list",
        [{"category": "send", "txid": "bad", "amountZat": -1, "time": 1}],
        [{"category": 123, "txid": TXID}],
        [{"category": "send", "txid": TXID, "amountZat": "100"}],
        [{"category": "send", "txid": TXID, "amountZat": 1, "time": True}],
        ["not-an-object"],
    ):
        bad = ZecdBackend(StubZecdWallet(history=bad_history))
        with pytest.raises(ZcashBackendError) as exc5:
            bad.get_transaction_history()
        assert exc5.value.code == "invalid_response"
    with pytest.raises(ZcashBackendError) as exc6:
        backend.get_transaction_history(count=0)
    assert exc6.value.code == "invalid_parameter"
    with pytest.raises(ZcashBackendError) as exc7:
        backend.get_transaction_history(skip=-1)
    assert exc7.value.code == "invalid_parameter"
    # Details contract.
    assert backend.get_transaction_details(TXID)["txid"] == TXID
    with pytest.raises(ZcashBackendError) as exc8:
        backend.get_transaction_details("bad")
    assert exc8.value.code == "invalid_txid"
    with pytest.raises(ZcashBackendError) as exc9:
        ZecdBackend(StubZecdWallet(details=["not", "object"])).get_transaction_details(TXID)
    assert exc9.value.code == "invalid_response"


def test_rpc_timeouts_and_transport_errors_fail_with_structured_errors():
    timeout = ZecdBackend(StubZecdWallet(status_error=ZecdAdapterError("zecd_unreachable", "cannot reach zecd RPC: timed out")))
    with pytest.raises(ZecdAdapterError) as exc:
        timeout.get_transaction_status(TXID)
    assert exc.value.code == "zecd_unreachable"
    generic = ZecdBackend(StubZecdWallet(history_error=TimeoutError("history request timed out")))
    with pytest.raises(ZcashBackendError) as exc2:
        generic.get_transaction_history()
    assert exc2.value.code == "backend_error" and "TimeoutError" in exc2.value.message
    balance_err = ZecdBackend(StubZecdWallet())
    balance_err.wallet._balances = []
    with pytest.raises(ZcashBackendError) as exc3:
        balance_err.get_balance()
    assert exc3.value.code in ("invalid_response", "backend_error")


def test_legacy_wallet_aliases_preserve_payment_orchestrator_compatibility():
    from cipherus.payments import PaymentStore, PaymentOrchestrator
    from security.fault_injection import NOW, PolicyStack, approval_set, make_intent

    backend = FakeBackend(statuses=[make_status(confirmations=2)])
    assert backend.send_shielded(ORCHARD_UA, 10_000, "INV") == TXID
    assert backend.transaction_status(TXID).txid == TXID
    assert backend.list_transactions() == []
    # Backend works directly as payment orchestrator wallet through legacy aliases.
    import tempfile, pathlib

    root = pathlib.Path(tempfile.mkdtemp())
    stack = PolicyStack(root, wallet=backend)
    intent = make_intent(invoice_id="INV-M008-BACKEND")
    decision = stack.engine.evaluate(intent, now=NOW + 1)
    stack.orchestrator.approve(intent, approval_set(intent, decision, now=NOW + 1), decision_id=decision.decision_id, now=NOW + 2)
    broadcast = stack.orchestrator.execute(intent, now=NOW + 3)
    assert broadcast.status == "broadcast" and broadcast.txid == TXID
    settled = stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 4)
    # One direct alias call above + one broadcast through the orchestrator; reconciliation never sends.
    assert settled.status == "confirmed" and len(backend.send_calls) == 2


def test_constructor_and_helpers_reject_invalid_wallet_or_capabilities():
    with pytest.raises(ZcashBackendError) as exc:
        ZecdBackend(object())
    assert exc.value.code == "invalid_wallet"
    assert is_canonical_txid(TXID) is True and is_canonical_txid("AB" * 32) is False
    caps = default_zecd_capabilities(StubZecdWallet())
    assert caps.supports("supports_send") is True and caps.supports("supports_unknown") is False
