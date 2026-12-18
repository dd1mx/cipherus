"""Testnet-only adapter for a local zecd JSON-RPC wallet server.

zecd owns the wallet seed, note selection, shielded proving, signing and
broadcast. This adapter:

* only talks to a loopback RPC endpoint (credentials never leave the host),
* only constructs a testnet intent on the caller side (``network`` is fixed by
  the zecd configuration, not by this module),
* refuses transparent recipients and requires an explicit send opt-in,
* converts decimal ZEC amounts to integer zatoshis without float rounding,
* computes confirmations from ``gettransaction`` and ``getblockcount``.

It never handles a mnemonic, seed, spending key, or the wallet's age identity.
"""

from __future__ import annotations

import itertools
import os
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from .address import AddressError, AddressInfo, classify_testnet_address
from .payment_intent import MAX_AMOUNT_ZATOSHIS

ZATOSHIS_PER_ZEC = Decimal(100_000_000)
TXID_HEX_CHARS = 64
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_ids = itertools.count(1)


class ZecdAdapterError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class ZecdUnsafeOperationError(ZecdAdapterError):
    pass


def zats_to_zec_string(amount_zatoshis: int) -> str:
    if type(amount_zatoshis) is not int or not (1 <= amount_zatoshis <= MAX_AMOUNT_ZATOSHIS):
        raise ZecdAdapterError("invalid_amount", "amount must be a positive integer of zatoshis")
    value = (Decimal(amount_zatoshis) / ZATOSHIS_PER_ZEC).quantize(Decimal("0.00000001"))
    return format(value, "f")


def zec_to_zats(value: Any) -> int:
    """Convert a JSON decimal-ZEC value (number or string) to integer zatoshis."""
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ZecdAdapterError("invalid_amount", f"cannot parse ZEC amount {value!r}") from exc
    zats = dec * ZATOSHIS_PER_ZEC
    if zats != zats.to_integral_value():
        raise ZecdAdapterError("invalid_amount", f"amount {value!r} has sub-zatoshi precision")
    return int(zats)


@dataclass(frozen=True)
class ZecdConfig:
    rpc_url: str = "http://127.0.0.1:18232/"
    rpc_user: str = "cipherus"
    rpc_password: str = ""
    allow_send: bool = False
    rpc_timeout_seconds: float = 30.0
    send_timeout_seconds: float = 300.0

    @classmethod
    def from_env(cls) -> "ZecdConfig":
        password = os.environ.get("ZECD_RPC_PASSWORD", "")
        password_file = os.environ.get("ZECD_RPC_PASSWORD_FILE")
        if password_file:
            try:
                password = Path(password_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise ZecdAdapterError("invalid_config", f"cannot read ZECD_RPC_PASSWORD_FILE: {exc}") from exc
        if not password:
            raise ZecdAdapterError(
                "invalid_config", "set ZECD_RPC_PASSWORD_FILE or ZECD_RPC_PASSWORD for the local zecd RPC"
            )
        return cls(
            rpc_url=os.environ.get("ZECD_RPC_URL", "http://127.0.0.1:18232/"),
            rpc_user=os.environ.get("ZECD_RPC_USER", "cipherus"),
            rpc_password=password,
            allow_send=os.environ.get("CIPHERUS_ALLOW_TESTNET_SEND") == "1",
            rpc_timeout_seconds=float(os.environ.get("ZECD_RPC_TIMEOUT_SECONDS", "30")),
            send_timeout_seconds=float(os.environ.get("ZECD_SEND_TIMEOUT_SECONDS", "300")),
        )


@dataclass(frozen=True)
class ZecdTxStatus:
    txid: str
    status: str
    confirmations: int
    block_height: int | None
    chain_tip: int
    block_hash: str | None = None
    pool: str | None = None

    @property
    def confirmed(self) -> bool:
        return self.status == "confirmed" and self.confirmations >= 1 and self.block_height is not None


class ZecdTestnetWallet:
    def __init__(self, config: ZecdConfig):
        parsed = urlparse(config.rpc_url)
        if parsed.scheme not in ("http", "https") or parsed.hostname not in _LOOPBACK_HOSTS:
            raise ZecdAdapterError(
                "unsafe_rpc_url",
                "ZECD_RPC_URL must be a loopback http(s) endpoint; RPC credentials are spend authority",
            )
        if not config.rpc_password:
            raise ZecdAdapterError("invalid_config", "zecd RPC password is empty")
        self.config = config
        self._session = requests.Session()
        self._session.auth = (config.rpc_user, config.rpc_password)

    @classmethod
    def from_env(cls) -> "ZecdTestnetWallet":
        return cls(ZecdConfig.from_env())

    # -- JSON-RPC plumbing ------------------------------------------------

    def _rpc(self, method: str, params: list[Any] | None = None, *, timeout: float | None = None) -> Any:
        body = {"jsonrpc": "1.0", "id": f"cipherus-{next(_ids)}", "method": method, "params": params or []}
        try:
            response = self._session.post(
                self.config.rpc_url, json=body, timeout=timeout or self.config.rpc_timeout_seconds
            )
        except requests.RequestException as exc:
            raise ZecdAdapterError("zecd_unreachable", f"cannot reach zecd RPC at {self.config.rpc_url}: {exc}") from exc
        try:
            payload = response.json()
        except ValueError as exc:
            raise ZecdAdapterError(
                "zecd_http_error", f"zecd returned HTTP {response.status_code} without JSON"
            ) from exc
        if response.status_code >= 400 and not isinstance(payload, dict):
            raise ZecdAdapterError("zecd_http_error", f"zecd returned HTTP {response.status_code}")
        if not isinstance(payload, dict):
            raise ZecdAdapterError("zecd_bad_response", "zecd JSON-RPC response is not an object")
        error = payload.get("error")
        if error:
            code = error.get("code", "unknown") if isinstance(error, dict) else "unknown"
            message = error.get("message", str(error)) if isinstance(error, dict) else str(error)
            raise ZecdAdapterError(f"rpc_{code}", f"zecd {method} failed: {message}")
        if "result" not in payload:
            raise ZecdAdapterError("zecd_bad_response", f"zecd {method} response has no result")
        return payload["result"]

    # -- chain / wallet reads --------------------------------------------

    def blockchain_info(self) -> dict[str, Any]:
        result = self._rpc("getblockchaininfo")
        if not isinstance(result, dict):
            raise ZecdAdapterError("zecd_bad_response", "getblockchaininfo result is not an object")
        return result

    def assert_testnet(self) -> dict[str, Any]:
        info = self.blockchain_info()
        if info.get("chain") != "test":
            raise ZecdAdapterError(
                "not_testnet", f"refusing to operate: zecd reports chain={info.get('chain')!r}, expected 'test'"
            )
        return info

    def wallet_info(self) -> dict[str, Any]:
        result = self._rpc("getwalletinfo")
        if not isinstance(result, dict):
            raise ZecdAdapterError("zecd_bad_response", "getwalletinfo result is not an object")
        return result

    def network_info(self) -> dict[str, Any]:
        """Return zecd's getnetworkinfo object (version, subversion, protocolversion, connections)."""
        result = self._rpc("getnetworkinfo")
        if not isinstance(result, dict):
            raise ZecdAdapterError("zecd_bad_response", "getnetworkinfo result is not an object")
        return result

    def chain_tip(self) -> int:
        result = self._rpc("getblockcount")
        if type(result) is not int or result <= 0:
            raise ZecdAdapterError("zecd_bad_response", f"unexpected getblockcount result: {result!r}")
        return result

    def balances(self) -> dict[str, int]:
        """Return trusted / untrusted_pending / immature zatoshis from getbalances."""
        result = self._rpc("getbalances")
        if not isinstance(result, dict) or not isinstance(result.get("mine"), dict):
            raise ZecdAdapterError("zecd_bad_response", "unexpected getbalances result")
        mine = result["mine"]
        return {
            "trusted": zec_to_zats(mine.get("trusted", 0)),
            "untrusted_pending": zec_to_zats(mine.get("untrusted_pending", 0)),
            "immature": zec_to_zats(mine.get("immature", 0)),
        }

    def spendable_balance_zats(self) -> int:
        result = self._rpc("getbalance")
        return zec_to_zats(result)

    def list_transactions(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        """Return per-output wallet history (zecd extension z_listtransactions).

        Each entry carries integer ``amountZat``, ``category``, ``txid``,
        ``address``, optional ``memoStr`` and ``time``. Used only for
        reconciliation of ambiguous broadcast outcomes.
        """
        if type(count) is not int or count < 1 or count > 10_000:
            raise ZecdAdapterError("invalid_parameter", "count must be in 1..10000")
        if type(skip) is not int or skip < 0:
            raise ZecdAdapterError("invalid_parameter", "skip must be a non-negative integer")
        result = self._rpc("z_listtransactions", [count, skip, False])
        if not isinstance(result, list) or any(not isinstance(entry, dict) for entry in result):
            raise ZecdAdapterError("zecd_bad_response", "z_listtransactions result is not a list of objects")
        return result

    def new_address(self, address_type: str = "orchard") -> str:
        """Ask zecd for a fresh diversified Unified Address."""
        result = self._rpc("getnewaddress", ["", address_type])
        if not isinstance(result, str):
            raise ZecdAdapterError("zecd_bad_response", "getnewaddress did not return a string")
        try:
            info = classify_testnet_address(result)
        except AddressError as exc:
            raise ZecdAdapterError(
                "unexpected_address", f"zecd returned an address our verifier rejects: {exc.message}"
            ) from exc
        if not info.is_shielded:
            raise ZecdAdapterError("not_shielded", "zecd returned an address without a shielded receiver")
        return result

    def validate_address(self, address: str) -> dict[str, Any]:
        result = self._rpc("validateaddress", [address])
        if not isinstance(result, dict):
            raise ZecdAdapterError("zecd_bad_response", "validateaddress result is not an object")
        return result

    # -- sending ----------------------------------------------------------

    def validate_transfer(self, recipient: str, amount_zatoshis: int, memo: str = "") -> AddressInfo:
        if not self.config.allow_send:
            raise ZecdUnsafeOperationError(
                "sending_disabled",
                "set CIPHERUS_ALLOW_TESTNET_SEND=1 to enable testnet-only broadcasts",
            )
        zats_to_zec_string(amount_zatoshis)  # validates integer range
        if not isinstance(memo, str):
            raise ZecdAdapterError("invalid_memo", "memo must be text")
        if len(memo.encode("utf-8")) > 512:
            raise ZecdAdapterError("invalid_memo", "memo exceeds the 512-byte shielded memo limit")
        try:
            info = classify_testnet_address(recipient)
        except AddressError as exc:
            raise ZecdAdapterError(exc.code, exc.message) from exc
        if not info.is_shielded:
            raise ZecdUnsafeOperationError(
                "transparent_recipient_refused",
                "recipient has no Orchard or Sapling receiver; transparent sends are refused by this adapter",
            )
        return info

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        """Prove, sign and broadcast a shielded testnet payment via zecd."""
        # Local safety gates first: never contact the daemon for a refused send.
        self.validate_transfer(recipient, amount_zatoshis, memo)
        self.assert_testnet()
        params: list[Any] = [
            recipient,
            zats_to_zec_string(amount_zatoshis),
            "",
            "",
            False,
            False,
            None,
            "",
            False,
            None,
            False,
        ]
        if memo:
            params.append(memo.encode("utf-8").hex())
        result = self._rpc("sendtoaddress", params, timeout=self.config.send_timeout_seconds)
        if not isinstance(result, str) or len(result) != TXID_HEX_CHARS:
            raise ZecdAdapterError("zecd_bad_response", f"sendtoaddress returned an unexpected txid: {result!r}")
        try:
            int(result, 16)
        except ValueError as exc:
            raise ZecdAdapterError("zecd_bad_response", f"sendtoaddress returned a non-hex txid: {result!r}") from exc
        return result.lower()

    # -- confirmation tracking -------------------------------------------

    def transaction(self, txid: str) -> dict[str, Any]:
        """Return zecd's raw gettransaction object for a wallet transaction."""
        if not isinstance(txid, str) or len(txid) != TXID_HEX_CHARS:
            raise ZecdAdapterError("invalid_txid", "txid must be 64 hex characters")
        try:
            int(txid, 16)
        except ValueError as exc:
            raise ZecdAdapterError("invalid_txid", "txid must be 64 hex characters") from exc
        tx = self._rpc("gettransaction", [txid])
        if not isinstance(tx, dict):
            raise ZecdAdapterError("zecd_bad_response", "gettransaction result is not an object")
        return tx

    def transaction_status(self, txid: str) -> ZecdTxStatus:
        if not isinstance(txid, str) or len(txid) != TXID_HEX_CHARS:
            raise ZecdAdapterError("invalid_txid", "txid must be 64 hex characters")
        try:
            int(txid, 16)
        except ValueError as exc:
            raise ZecdAdapterError("invalid_txid", "txid must be 64 hex characters") from exc
        tx = self._rpc("gettransaction", [txid])
        if not isinstance(tx, dict):
            raise ZecdAdapterError("zecd_bad_response", "gettransaction result is not an object")
        tip = self.chain_tip()
        raw_confirmations = tx.get("confirmations", 0)
        if type(raw_confirmations) is not int:
            raise ZecdAdapterError("zecd_bad_response", "gettransaction confirmations must be an integer")
        confirmations = raw_confirmations
        block_height = tx.get("blockheight")
        if confirmations > 0 and block_height is None:
            block_height = tip - confirmations + 1
        raw_block_hash = tx.get("blockhash")
        if raw_block_hash is not None and (
            not isinstance(raw_block_hash, str)
            or len(raw_block_hash) != TXID_HEX_CHARS
            or any(ch not in "0123456789abcdefABCDEF" for ch in raw_block_hash)
        ):
            raise ZecdAdapterError("zecd_bad_response", "gettransaction blockhash is malformed")
        if block_height is not None and type(block_height) is not int:
            raise ZecdAdapterError("zecd_bad_response", "gettransaction blockheight must be an integer or null")
        if confirmations < 0:
            status = "expired"
        elif confirmations == 0:
            status = "pending"
        else:
            status = "confirmed"
        pool = None
        details = tx.get("details")
        if isinstance(details, list) and details and isinstance(details[0], dict):
            pool = details[0].get("pool")
        return ZecdTxStatus(
            txid=txid,
            status=status,
            confirmations=confirmations,
            block_height=block_height if isinstance(block_height, int) else None,
            chain_tip=tip,
            block_hash=raw_block_hash.lower() if isinstance(raw_block_hash, str) else None,
            pool=pool,
        )

    def wait_for_confirmations(
        self,
        txid: str,
        *,
        min_confirmations: int = 1,
        timeout_seconds: int = 900,
        poll_interval_seconds: int = 10,
    ) -> ZecdTxStatus:
        if min_confirmations < 1:
            raise ValueError("min_confirmations must be at least 1")
        deadline = time.monotonic() + timeout_seconds
        last: ZecdTxStatus | None = None
        while True:
            last = self.transaction_status(txid)
            if last.confirmations < 0:
                raise ZecdAdapterError("transaction_expired", f"{txid} expired without being mined")
            if last.confirmed and last.confirmations >= min_confirmations:
                return last
            if time.monotonic() >= deadline:
                raise ZecdAdapterError(
                    "confirmation_timeout",
                    f"{txid} did not reach {min_confirmations} confirmation(s); last={last}",
                )
            time.sleep(min(poll_interval_seconds, max(1.0, deadline - time.monotonic())))
