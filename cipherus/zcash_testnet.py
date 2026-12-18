"""Thin, testnet-only adapter around a Zingo light-wallet CLI.

The Rust Zingo wallet owns keys, note selection, shielded proving, signing and
broadcast. This module only:

* invokes it with ``--chain testnet`` and an explicit indexer,
* parses its human/JSON output into small typed records,
* refuses transparent recipients and sends unless explicitly enabled,
* computes confirmations from the wallet's synced chain tip.

No seed phrase or spending key is read, logged, or passed through this module.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from .address import AddressError, AddressInfo, classify_testnet_address
from .payment_intent import MAX_AMOUNT_ZATOSHIS

DEFAULT_INDEXER = "https://testnet.zec.rocks:443"
DEFAULT_WSL_BINARY = "/mnt/d/zcash-toolchain/target-dev/release/zingolib-cli"
DEFAULT_WSL_WALLET_DIR = "/home/user/.cipherus/testnet-wallet"
DEFAULT_LINUX_BINARY = "/mnt/d/zcash-toolchain/target-dev/release/zingolib-cli"
DEFAULT_LINUX_WALLET_DIR = "~/.cipherus/testnet-wallet"

_TXID_RE = re.compile(r"^[0-9a-f]{64}$")
_BALANCE_RE = re.compile(
    r"^\s*(confirmed|unconfirmed|total)_(ironwood|orchard|sapling|transparent)_balance:\s*"
    r"([0-9][0-9_]*|no view capability)\s*$",
    re.MULTILINE,
)


class ZcashAdapterError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class UnsafeOperationError(ZcashAdapterError):
    pass


@dataclass(frozen=True)
class ZingoConfig:
    command_prefix: tuple[str, ...]
    wallet_dir: str
    indexer: str = DEFAULT_INDEXER
    allow_send: bool = False
    timeout_seconds: int = 900

    @classmethod
    def from_env(cls) -> "ZingoConfig":
        prefix_env = os.environ.get("ZINGO_CLI_CMD")
        if prefix_env:
            prefix = tuple(shlex.split(prefix_env, posix=True))
        elif os.name == "nt":
            prefix = ("wsl", "-d", os.environ.get("ZINGO_WSL_DISTRO", "Ubuntu"), "--", DEFAULT_WSL_BINARY)
        else:
            prefix = (DEFAULT_LINUX_BINARY,)
        if not prefix:
            raise ZcashAdapterError("invalid_config", "ZINGO_CLI_CMD is empty")
        default_dir = DEFAULT_WSL_WALLET_DIR if os.name == "nt" else DEFAULT_LINUX_WALLET_DIR
        return cls(
            command_prefix=prefix,
            wallet_dir=os.environ.get("ZINGO_WALLET_DIR", default_dir),
            indexer=os.environ.get("ZCASH_TESTNET_INDEXER", DEFAULT_INDEXER),
            allow_send=os.environ.get("CIPHERUS_ALLOW_TESTNET_SEND") == "1",
            timeout_seconds=int(os.environ.get("ZINGO_TIMEOUT_SECONDS", "900")),
        )


@dataclass(frozen=True)
class WalletAddress:
    encoded_address: str
    account: int
    address_index: int
    has_orchard: bool
    has_sapling: bool
    has_transparent: bool
    info: AddressInfo = field(repr=False, compare=False)


@dataclass(frozen=True)
class Balance:
    confirmed_ironwood: int | None
    unconfirmed_ironwood: int | None
    total_ironwood: int | None
    confirmed_orchard: int | None
    unconfirmed_orchard: int | None
    total_orchard: int | None
    confirmed_sapling: int | None
    unconfirmed_sapling: int | None
    total_sapling: int | None
    confirmed_transparent: int | None
    unconfirmed_transparent: int | None
    total_transparent: int | None

    @property
    def total_shielded(self) -> int:
        pools = (self.total_ironwood, self.total_orchard, self.total_sapling)
        return sum(pool for pool in pools if pool is not None)


@dataclass(frozen=True)
class TxStatus:
    txid: str
    status: str
    block_height: int | None
    chain_tip: int | None
    confirmations: int

    @property
    def confirmed(self) -> bool:
        return self.status == "confirmed" and self.block_height is not None and self.confirmations >= 1


@dataclass(frozen=True)
class SendResult:
    txids: tuple[str, ...]
    raw_stdout: str


def _as_int(value: Any, field_name: str) -> int:
    if type(value) is not int:
        raise ZcashAdapterError("parse_error", f"{field_name} is not an integer: {value!r}")
    return value


def _find_json(stdout: str) -> Any:
    """Extract the first complete JSON value printed by the CLI."""
    decoder = json.JSONDecoder()
    for match in re.finditer(r"[\[{]", stdout):
        try:
            value, _ = decoder.raw_decode(stdout, match.start())
            return value
        except json.JSONDecodeError:
            continue
    raise ZcashAdapterError("parse_error", f"no JSON value found in zingo-cli output: {stdout[-500:]!r}")


def parse_balance(stdout: str) -> Balance:
    values: dict[str, int | None] = {}
    for kind, pool, raw in _BALANCE_RE.findall(stdout):
        values[f"{kind}_{pool}"] = None if raw == "no view capability" else int(raw.replace("_", ""))
    expected = [
        f"{kind}_{pool}"
        for kind in ("confirmed", "unconfirmed", "total")
        for pool in ("ironwood", "orchard", "sapling", "transparent")
    ]
    missing = [key for key in expected if key not in values]
    if missing:
        raise ZcashAdapterError("parse_error", f"balance output is missing fields: {', '.join(missing)}")
    return Balance(**values)


def parse_transaction_summaries(stdout: str) -> dict[str, dict[str, Any]]:
    """Parse the text summaries printed by ``transactions`` into records."""
    summaries: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped == "{":
            current = {}
            continue
        if stripped == "}":
            if current and "txid" in current:
                summaries[str(current["txid"])] = current
            current = None
            continue
        if current is None or ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip(), value.strip()
        if key == "txid":
            current["txid"] = value.lower()
        elif key == "status":
            current["status"] = value.lower()
        elif key == "blockheight":
            try:
                current["blockheight"] = int(value)
            except ValueError:
                current["blockheight"] = None
    for record in summaries.values():
        txid = record.get("txid")
        if not isinstance(txid, str) or not _TXID_RE.fullmatch(txid):
            raise ZcashAdapterError("parse_error", f"malformed txid in transactions output: {txid!r}")
    return summaries


def parse_quicksend_txids(stdout: str) -> tuple[str, ...]:
    payload = _find_json(stdout)
    if not isinstance(payload, dict):
        raise ZcashAdapterError("parse_error", "quicksend output is not a JSON object")
    if payload.get("error"):
        raise ZcashAdapterError("zingo_error", str(payload["error"]))
    raw_txids = payload.get("txids")
    if not isinstance(raw_txids, list) or not raw_txids:
        raise ZcashAdapterError("parse_error", f"quicksend returned no txids: {payload!r}")
    txids: list[str] = []
    for txid in raw_txids:
        if not isinstance(txid, str) or not _TXID_RE.fullmatch(txid):
            raise ZcashAdapterError("parse_error", f"quicksend returned a malformed txid: {txid!r}")
        txids.append(txid)
    return tuple(txids)


class ZingoTestnetWallet:
    """Testnet-only wrapper around one dedicated Zingo wallet data directory."""

    def __init__(self, config: ZingoConfig):
        if not config.command_prefix:
            raise ZcashAdapterError("invalid_config", "empty zingo command prefix")
        self.config = config

    @classmethod
    def from_env(cls) -> "ZingoTestnetWallet":
        return cls(ZingoConfig.from_env())

    # -- process plumbing -------------------------------------------------

    def _command(self, args: list[str], *, online: bool, sync: bool) -> list[str]:
        command = [
            *self.config.command_prefix,
            "--chain",
            "testnet",
            "--data-dir",
            self.config.wallet_dir,
        ]
        if online:
            if sync:
                command.append("--waitsync")
            command.extend(["--server", self.config.indexer])
        command.extend(args)
        return command

    def _run(
        self,
        args: list[str],
        *,
        online: bool = False,
        sync: bool = False,
        timeout: int | None = None,
    ) -> str:
        command = self._command(args, online=online, sync=sync)
        # Defensive: this adapter never passes a seed, view key, or private key.
        if any(token in ("--seed", "--viewkey", "-s") for token in command):
            raise UnsafeOperationError("key_material_must_not_be_passed_on_command_line")
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout or self.config.timeout_seconds,
                check=False,
            )
        except FileNotFoundError as exc:
            raise ZcashAdapterError("zingo_not_found", f"cannot start zingo command: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise ZcashAdapterError(
                "zingo_timeout", f"zingo-cli timed out after {timeout or self.config.timeout_seconds}s"
            ) from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()[-1200:]
            raise ZcashAdapterError(
                "zingo_failed", f"zingo-cli exited with {completed.returncode}: {detail}"
            )
        return completed.stdout

    # -- offline wallet operations ---------------------------------------

    def version_info(self) -> str:
        completed = subprocess.run(
            [*self.config.command_prefix, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        return (completed.stdout or completed.stderr).strip()

    def list_addresses(self) -> list[WalletAddress]:
        stdout = self._run(["addresses"], online=False)
        payload = _find_json(stdout)
        if isinstance(payload, dict) and payload.get("error"):
            raise ZcashAdapterError("zingo_error", str(payload["error"]))
        if not isinstance(payload, list):
            raise ZcashAdapterError("parse_error", "addresses output is not a JSON array")
        result: list[WalletAddress] = []
        for item in payload:
            if not isinstance(item, dict):
                raise ZcashAdapterError("parse_error", "address entry is not an object")
            encoded = item.get("encoded_address")
            if not isinstance(encoded, str):
                raise ZcashAdapterError("parse_error", "address entry has no encoded_address")
            try:
                info = classify_testnet_address(encoded)
            except AddressError as exc:
                raise ZcashAdapterError(
                    "unexpected_address", f"wallet returned an address our verifier rejects: {exc.message}"
                ) from exc
            result.append(
                WalletAddress(
                    encoded_address=encoded,
                    account=_as_int(item.get("account"), "account"),
                    address_index=_as_int(item.get("address_index"), "address_index"),
                    has_orchard=bool(item.get("has_orchard")),
                    has_sapling=bool(item.get("has_sapling")),
                    has_transparent=bool(item.get("has_transparent")),
                    info=info,
                )
            )
        return result

    def new_shielded_address(self, receivers: str = "o") -> WalletAddress:
        if receivers not in ("o", "z", "oz"):
            raise ValueError("receivers must be 'o', 'z', or 'oz'")
        stdout = self._run(["new_address", receivers], online=False)
        payload = _find_json(stdout)
        if not isinstance(payload, dict) or "encoded_address" not in payload:
            raise ZcashAdapterError("parse_error", f"unexpected new_address output: {payload!r}")
        encoded = payload["encoded_address"]
        try:
            info = classify_testnet_address(encoded)
        except AddressError as exc:
            raise ZcashAdapterError("unexpected_address", exc.message) from exc
        if not info.is_shielded:
            raise ZcashAdapterError("not_shielded", "wallet generated an address without a shielded receiver")
        return WalletAddress(
            encoded_address=encoded,
            account=_as_int(payload.get("account"), "account"),
            address_index=_as_int(payload.get("address_index"), "address_index"),
            has_orchard=bool(payload.get("has_orchard")),
            has_sapling=bool(payload.get("has_sapling")),
            has_transparent=bool(payload.get("has_transparent")),
            info=info,
        )

    def get_or_create_orchard_address(self) -> WalletAddress:
        """Return an existing Orchard-capable UA or derive a new Orchard-only one."""
        for address in self.list_addresses():
            if address.has_orchard:
                return address
        return self.new_shielded_address("o")

    # -- online wallet operations ----------------------------------------

    def info(self) -> dict[str, Any]:
        stdout = self._run(["info"], online=True, sync=False)
        payload = _find_json(stdout)
        if not isinstance(payload, dict):
            raise ZcashAdapterError("parse_error", "info output is not an object")
        if payload.get("error"):
            raise ZcashAdapterError("zingo_error", str(payload["error"]))
        return payload

    def balance(self, *, timeout: int | None = None) -> Balance:
        stdout = self._run(["balance"], online=True, sync=True, timeout=timeout)
        return parse_balance(stdout)

    def height(self, *, timeout: int | None = None) -> int:
        stdout = self._run(["height"], online=True, sync=True, timeout=timeout)
        payload = _find_json(stdout)
        if not isinstance(payload, dict) or "height" not in payload:
            raise ZcashAdapterError("parse_error", f"unexpected height output: {payload!r}")
        return _as_int(payload["height"], "height")

    def transactions(self, *, timeout: int | None = None) -> dict[str, dict[str, Any]]:
        stdout = self._run(["transactions"], online=True, sync=True, timeout=timeout)
        if "Error:" in stdout and "txid:" not in stdout:
            raise ZcashAdapterError("zingo_error", stdout.strip()[-1000:])
        return parse_transaction_summaries(stdout)

    def validate_transfer(self, recipient: str, amount_zatoshis: int, memo: str = "") -> AddressInfo:
        if not self.config.allow_send:
            raise UnsafeOperationError(
                "sending_disabled",
                "set CIPHERUS_ALLOW_TESTNET_SEND=1 to enable testnet-only broadcasts",
            )
        if type(amount_zatoshis) is not int or not (1 <= amount_zatoshis <= MAX_AMOUNT_ZATOSHIS):
            raise ZcashAdapterError("invalid_amount", "amount must be a positive integer of zatoshis")
        if not isinstance(memo, str):
            raise ZcashAdapterError("invalid_memo", "memo must be text")
        if len(memo.encode("utf-8")) > 512:
            raise ZcashAdapterError("invalid_memo", "memo exceeds the 512-byte shielded memo limit")
        try:
            info = classify_testnet_address(recipient)
        except AddressError as exc:
            raise ZcashAdapterError(exc.code, exc.message) from exc
        if not info.is_shielded:
            # Never silently turn a requested shielded payment into a transparent one.
            raise UnsafeOperationError(
                "transparent_recipient_refused",
                "recipient has no Orchard or Sapling receiver; transparent sends are refused by this adapter",
            )
        return info

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> SendResult:
        """Send from shielded funds via Zingo's ``quicksend`` (prove, sign, broadcast)."""
        self.validate_transfer(recipient, amount_zatoshis, memo)
        args = ["quicksend", recipient, str(amount_zatoshis)]
        if memo:
            args.append(memo)
        stdout = self._run(args, online=True, sync=True)
        return SendResult(txids=parse_quicksend_txids(stdout), raw_stdout=stdout)

    def wait_for_confirmations(
        self,
        txid: str,
        *,
        min_confirmations: int = 1,
        timeout_seconds: int = 900,
        poll_interval_seconds: int = 15,
    ) -> TxStatus:
        """Poll the wallet until the transaction is confirmed or time runs out."""
        if not _TXID_RE.fullmatch(txid):
            raise ZcashAdapterError("invalid_txid", "txid must be 64 lowercase hex characters")
        if min_confirmations < 1:
            raise ValueError("min_confirmations must be at least 1")
        deadline = time.monotonic() + timeout_seconds
        last = TxStatus(txid=txid, status="unknown", block_height=None, chain_tip=None, confirmations=0)
        while True:
            remaining = max(1, int(deadline - time.monotonic()))
            summaries = self.transactions(timeout=min(self.config.timeout_seconds, remaining + 30))
            tip = self.height(timeout=min(self.config.timeout_seconds, remaining + 30))
            record = summaries.get(txid)
            if record is not None:
                status = str(record.get("status", "unknown"))
                block_height = record.get("blockheight")
                confirmations = 0
                if status == "confirmed" and isinstance(block_height, int) and block_height > 0:
                    confirmations = max(0, tip - block_height + 1)
                last = TxStatus(txid, status, block_height, tip, confirmations)
                if status == "failed":
                    raise ZcashAdapterError("transaction_failed", f"wallet marked {txid} as failed")
                if last.confirmed and confirmations >= min_confirmations:
                    return last
            if time.monotonic() >= deadline:
                raise ZcashAdapterError(
                    "confirmation_timeout",
                    f"{txid} did not reach {min_confirmations} confirmation(s); last={last}",
                )
            time.sleep(min(poll_interval_seconds, max(1, int(deadline - time.monotonic()))))
