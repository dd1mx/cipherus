"""Capability-based Zcash backend abstraction (Milestone 008).

Business logic (payments, policy, reconciliation) talks to a ``ZcashBackend``
instead of a concrete wallet implementation. Every operation that depends on
an optional capability checks it first and fails with a structured error rather
than silently downgrading or assuming all backends are equivalent.

The only concrete backend shipped is ``ZecdBackend`` (local loopback ``zecd``
JSON-RPC, testnet only), selected on the evidence documented in
``docs/ZCASH_INFRASTRUCTURE_RESEARCH.md``. The interface is deliberately
provider-agnostic so another verified implementation can be added later.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Any, Mapping

from .address import AddressError, classify_testnet_address
from .zcash_zecd import ZecdAdapterError, ZecdTestnetWallet, ZecdTxStatus

CANONICAL_TXID_CHARS = 64
NETWORK_TESTNET = "zcash-testnet"
BACKEND_API_VERSION = "cipherus-zcash-backend-v1"


class ZcashBackendError(ZecdAdapterError):
    """Structured backend error.

    Subclasses ``ZecdAdapterError`` so existing payment fault handling (which
    distinguishes definite send rejections from ambiguous outcomes by ``code``)
    continues to work unchanged for any backend adapter.
    """

    def __init__(self, code: str, message: str):
        super().__init__(code, message)


@dataclass(frozen=True)
class BackendCapabilities:
    """Explicit capability report. Unknown values are ``None``, never guessed."""

    api_version: str
    backend_id: str
    provider_type: str
    network: str
    supports_send: bool
    supports_shielded: bool
    supports_transparent: bool
    supports_orchard: bool | None
    supports_sapling: bool | None
    supports_ironwood: bool | None
    supports_memo: bool
    supports_history: bool
    supports_transaction_details: bool
    supports_address_validation: bool
    supports_balance: bool
    supports_network_info: bool
    fee_reporting: bool
    pool_selection_control: bool
    rpc_timeout_seconds: float | None = None
    send_timeout_seconds: float | None = None
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["notes"] = list(self.notes)
        return data

    def supports(self, capability: str) -> bool:
        value = getattr(self, capability, False)
        return value is True


@dataclass(frozen=True)
class NetworkInfo:
    network: str
    chain: str
    block_height: int
    backend_id: str
    backend_version: str | None
    protocol_version: int | None
    subversion: str | None
    connections: int | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BackendBalance:
    spendable_zats: int
    trusted_zats: int
    untrusted_pending_zats: int
    immature_zats: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BackendTxStatus:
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

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["confirmed"] = self.confirmed
        return data


def is_canonical_txid(value: Any) -> bool:
    return isinstance(value, str) and len(value) == CANONICAL_TXID_CHARS and all(ch in "0123456789abcdef" for ch in value)


class ZcashBackend(ABC):
    """Backend contract used by CIPHERUS payment/policy code.

    New canonical method names are abstract; legacy wallet-style aliases
    (``send_shielded``, ``transaction_status``, ``list_transactions``) delegate
    to them so ``PaymentOrchestrator`` keeps its existing interface.
    """

    @abstractmethod
    def get_capabilities(self) -> BackendCapabilities:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_network_info(self) -> NetworkInfo:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_balance(self) -> BackendBalance:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def validate_address(self, address: str) -> dict[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def send_shielded_payment(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:  # pragma: no cover
        raise NotImplementedError

    @abstractmethod
    def get_transaction_status(self, txid: str) -> BackendTxStatus:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_transaction_history(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:  # pragma: no cover
        raise NotImplementedError

    @abstractmethod
    def get_transaction_details(self, txid: str) -> dict[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_block_height(self) -> int:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_confirmations(self, txid: str) -> int:  # pragma: no cover - interface
        raise NotImplementedError

    def require_capability(self, capability: str, operation: str) -> None:
        capabilities = self.get_capabilities()
        if not capabilities.supports(capability):
            raise ZcashBackendError(
                "unsupported_capability",
                f"backend {capabilities.backend_id!r} does not support {operation} (missing capability {capability})",
            )

    def require_network(self, expected_network: str = NETWORK_TESTNET) -> NetworkInfo:
        info = self.get_network_info()
        if info.network != expected_network:
            raise ZcashBackendError(
                "wrong_network", f"backend reports network {info.network!r}, expected {expected_network!r}"
            )
        return info

    # -- legacy aliases used by PaymentOrchestrator -----------------------
    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        return self.send_shielded_payment(recipient, amount_zatoshis, memo)

    def transaction_status(self, txid: str) -> BackendTxStatus:
        return self.get_transaction_status(txid)

    def list_transactions(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        return self.get_transaction_history(count=count, skip=skip)


def default_zecd_capabilities(wallet: ZecdTestnetWallet) -> BackendCapabilities:
    """Capabilities of the verified zecd adapter surface.

    These describe what this adapter can call and validate, not a claim about
    every zecd build. Pool availability is wallet/network managed: the adapter
    cannot request a specific shielded pool, and Ironwood selection is not
    independently asserted here (kept UNKNOWN).
    """
    config = getattr(wallet, "config", None)
    return BackendCapabilities(
        api_version=BACKEND_API_VERSION,
        backend_id="zecd",
        provider_type="local_wallet_rpc",
        network=NETWORK_TESTNET,
        supports_send=True,
        supports_shielded=True,
        supports_transparent=False,
        supports_orchard=True,
        supports_sapling=True,
        supports_ironwood=None,
        supports_memo=True,
        supports_history=True,
        supports_transaction_details=True,
        supports_address_validation=True,
        supports_balance=True,
        supports_network_info=True,
        fee_reporting=False,
        pool_selection_control=False,
        rpc_timeout_seconds=float(getattr(config, "rpc_timeout_seconds", 30.0)) if config is not None else None,
        send_timeout_seconds=float(getattr(config, "send_timeout_seconds", 300.0)) if config is not None else None,
        notes=(
            "zecd JSON-RPC adapter over loopback HTTP only; RPC credentials are spend authority.",
            "Sends are testnet-only and disabled unless explicit opt-in is configured.",
            "Transparent sends are refused by this adapter; transparent recipients return a validation result but are never sent to.",
            "Ironwood pool selection is wallet-managed and reported as UNKNOWN by this adapter.",
            "zecd does not expose a fee-estimate RPC used by this adapter; fee_reporting=false.",
        ),
    )


class ZecdBackend(ZcashBackend):
    """Zcash backend adapter for a loopback zecd wallet server (testnet only)."""

    def __init__(self, wallet: Any, *, capabilities: BackendCapabilities | None = None):
        if not hasattr(wallet, "send_shielded") or not hasattr(wallet, "transaction_status"):
            raise ZcashBackendError("invalid_wallet", "zecd backend requires a wallet object with RPC methods")
        self.wallet = wallet
        self._capabilities = capabilities or default_zecd_capabilities(wallet)
        if self._capabilities.network != NETWORK_TESTNET:
            raise ZcashBackendError("unsupported_network", "this adapter supports zcash-testnet only")

    @classmethod
    def from_env(cls, **kwargs: Any) -> "ZecdBackend":
        return cls(ZecdTestnetWallet.from_env(), **kwargs)

    def get_capabilities(self) -> BackendCapabilities:
        return self._capabilities

    def get_network_info(self) -> NetworkInfo:
        self.require_capability("supports_network_info", "get_network_info")
        try:
            info = self.wallet.blockchain_info()
            network = self.wallet.network_info() if hasattr(self.wallet, "network_info") else {}
            tip = self.wallet.chain_tip()
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"cannot read network info: {type(exc).__name__}") from exc
        if not isinstance(info, dict) or info.get("chain") != "test":
            raise ZcashBackendError(
                "wrong_network",
                f"refusing to operate: zecd reports chain={info.get('chain') if isinstance(info, dict) else None!r}, expected 'test'",
            )
        if not isinstance(network, dict):
            network = {}
        version = network.get("version")
        protocol = network.get("protocolversion")
        subversion = network.get("subversion")
        connections = network.get("connections")
        return NetworkInfo(
            network=NETWORK_TESTNET,
            chain="test",
            block_height=tip,
            backend_id=self._capabilities.backend_id,
            backend_version=str(subversion) if isinstance(subversion, str) else (f"numeric:{version}" if type(version) is int else None),
            protocol_version=protocol if type(protocol) is int else None,
            subversion=subversion if isinstance(subversion, str) else None,
            connections=connections if type(connections) is int else None,
        )

    def get_block_height(self) -> int:
        try:
            height = self.wallet.chain_tip()
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"cannot read block height: {type(exc).__name__}") from exc
        if type(height) is not int or height <= 0:
            raise ZcashBackendError("invalid_response", "backend returned a non-positive block height")
        return height

    def get_balance(self) -> BackendBalance:
        self.require_capability("supports_balance", "get_balance")
        try:
            balances = self.wallet.balances()
            spendable = self.wallet.spendable_balance_zats()
            tip = self.wallet.chain_tip()
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"cannot read balance: {type(exc).__name__}") from exc
        if not isinstance(balances, dict) or not isinstance(spendable, int) or isinstance(spendable, bool):
            raise ZcashBackendError("invalid_response", "backend returned malformed balance data")
        if type(tip) is not int or tip <= 0:
            raise ZcashBackendError("invalid_response", "backend returned malformed chain tip during balance query")
        for key in ("trusted", "untrusted_pending", "immature"):
            value = balances.get(key)
            if type(value) is not int or value < 0:
                raise ZcashBackendError("invalid_response", f"backend returned malformed balance field {key!r}")
        if spendable < 0:
            raise ZcashBackendError("invalid_response", "backend returned negative spendable balance")
        return BackendBalance(
            spendable_zats=spendable,
            trusted_zats=balances["trusted"],
            untrusted_pending_zats=balances["untrusted_pending"],
            immature_zats=balances["immature"],
        )

    def validate_address(self, address: str) -> dict[str, Any]:
        self.require_capability("supports_address_validation", "validate_address")
        if not isinstance(address, str) or not address or len(address) > 1024:
            raise ZcashBackendError("invalid_address", "address must be a non-empty string")
        try:
            local = classify_testnet_address(address)
        except AddressError as exc:
            return {"valid": False, "is_shielded": False, "address_type": None, "network": NETWORK_TESTNET, "reason": exc.code}
        except Exception as exc:  # defensive: malformed address must be an explicit rejection
            return {"valid": False, "is_shielded": False, "address_type": None, "network": NETWORK_TESTNET, "reason": "invalid_address"}
        result: dict[str, Any] = {
            "valid": True,
            "is_shielded": bool(local.is_shielded),
            "address_type": local.kind,
            "network": getattr(local, "network", NETWORK_TESTNET),
            "has_orchard": bool(getattr(local, "has_orchard", False)),
            "has_sapling": bool(getattr(local, "has_sapling", False)),
            "has_transparent": bool(getattr(local, "has_transparent", False)),
            "reason": None,
        }
        # The wallet validation is advisory only; local classification is authoritative for refusal.
        if hasattr(self.wallet, "validate_address"):
            try:
                wallet_result = self.wallet.validate_address(address)
                if isinstance(wallet_result, dict) and "isvalid" in wallet_result:
                    result["wallet_isvalid"] = bool(wallet_result["isvalid"])
            except ZecdAdapterError:
                raise
            except Exception as exc:
                raise ZcashBackendError("backend_error", f"wallet address validation failed: {type(exc).__name__}") from exc
        return result

    def send_shielded_payment(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        caps = self.get_capabilities()
        self.require_capability("supports_send", "send_shielded_payment")
        self.require_capability("supports_shielded", "send_shielded_payment")
        if not isinstance(memo, str):
            raise ZcashBackendError("invalid_memo", "memo must be text")
        if memo and not caps.supports_memo:
            raise ZcashBackendError("unsupported_capability", "backend does not support shielded memos")
        self.require_network(NETWORK_TESTNET)
        try:
            txid = self.wallet.send_shielded(recipient, amount_zatoshis, memo)
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"wallet send failed: {type(exc).__name__}") from exc
        if not is_canonical_txid(txid):
            raise ZcashBackendError("invalid_txid_response", "wallet returned a non-canonical transaction id")
        return txid

    def _validate_status(self, status: Any, txid: str) -> BackendTxStatus:
        if isinstance(status, ZecdTxStatus):
            data = status
            got_txid = data.txid
            confirmations = data.confirmations
            block_height = data.block_height
            block_hash = data.block_hash
            chain_tip = data.chain_tip
            pool = data.pool
        elif hasattr(status, "txid") and hasattr(status, "confirmations"):
            got_txid = getattr(status, "txid", None)
            confirmations = getattr(status, "confirmations")
            block_height = getattr(status, "block_height", None)
            block_hash = getattr(status, "block_hash", None)
            chain_tip = getattr(status, "chain_tip", 0)
            pool = getattr(status, "pool", None)
        else:
            raise ZcashBackendError("invalid_response", "transaction status response is malformed")
        if got_txid != txid:
            raise ZcashBackendError("status_mismatch", "transaction status refers to a different txid")
        if type(confirmations) is not int:
            raise ZcashBackendError("invalid_response", "confirmation count must be an integer")
        if block_height is not None and (type(block_height) is not int or block_height < 0):
            raise ZcashBackendError("invalid_response", "block height must be a non-negative integer or null")
        if block_hash is not None and not is_canonical_txid(block_hash):
            raise ZcashBackendError("invalid_response", "block hash must be canonical 64-character lowercase hex")
        if type(chain_tip) is not int or chain_tip < 0:
            raise ZcashBackendError("invalid_response", "chain tip must be a non-negative integer")
        if confirmations < 0:
            label = "expired"
        elif confirmations == 0:
            label = "pending"
        else:
            label = "confirmed"
        return BackendTxStatus(
            txid=txid,
            status=label,
            confirmations=confirmations,
            block_height=block_height,
            chain_tip=chain_tip,
            block_hash=block_hash,
            pool=pool if isinstance(pool, str) else None,
        )

    def get_transaction_status(self, txid: str) -> BackendTxStatus:
        if not is_canonical_txid(txid):
            raise ZcashBackendError("invalid_txid", "txid must be canonical 64-character lowercase hex")
        try:
            raw = self.wallet.transaction_status(txid)
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"transaction status failed: {type(exc).__name__}") from exc
        return self._validate_status(raw, txid)

    def get_transaction_history(self, *, count: int = 200, skip: int = 0) -> list[dict[str, Any]]:
        self.require_capability("supports_history", "get_transaction_history")
        if type(count) is not int or not (1 <= count <= 10_000):
            raise ZcashBackendError("invalid_parameter", "count must be an integer in 1..10000")
        if type(skip) is not int or skip < 0:
            raise ZcashBackendError("invalid_parameter", "skip must be a non-negative integer")
        try:
            entries = self.wallet.list_transactions(count=count, skip=skip)
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"transaction history failed: {type(exc).__name__}") from exc
        if not isinstance(entries, list):
            raise ZcashBackendError("invalid_response", "transaction history is not a list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ZcashBackendError("invalid_response", "transaction history entry is not an object")
            if "category" in entry and not isinstance(entry["category"], str):
                raise ZcashBackendError("invalid_response", "transaction history category must be a string")
            if "txid" in entry and not is_canonical_txid(entry["txid"]):
                raise ZcashBackendError("invalid_response", "transaction history contains a non-canonical txid")
            if "amountZat" in entry and type(entry["amountZat"]) is not int:
                raise ZcashBackendError("invalid_response", "transaction history amountZat must be an integer")
            if "time" in entry and type(entry["time"]) is not int:
                raise ZcashBackendError("invalid_response", "transaction history time must be an integer")
        return entries

    def get_transaction_details(self, txid: str) -> dict[str, Any]:
        self.require_capability("supports_transaction_details", "get_transaction_details")
        if not is_canonical_txid(txid):
            raise ZcashBackendError("invalid_txid", "txid must be canonical 64-character lowercase hex")
        try:
            tx = self.wallet.transaction(txid)
        except ZecdAdapterError:
            raise
        except Exception as exc:
            raise ZcashBackendError("backend_error", f"transaction details failed: {type(exc).__name__}") from exc
        if not isinstance(tx, dict):
            raise ZcashBackendError("invalid_response", "transaction details response is not an object")
        return tx

    def get_confirmations(self, txid: str) -> int:
        return self.get_transaction_status(txid).confirmations

    def wait_for_confirmations(
        self,
        txid: str,
        *,
        min_confirmations: int = 1,
        timeout_seconds: int = 900,
        poll_interval_seconds: int = 10,
    ) -> BackendTxStatus:
        if type(min_confirmations) is not int or min_confirmations < 1:
            raise ZcashBackendError("invalid_parameter", "min_confirmations must be a positive integer")
        deadline = time.monotonic() + timeout_seconds
        last: BackendTxStatus | None = None
        while True:
            last = self.get_transaction_status(txid)
            if last.confirmations < 0:
                raise ZcashBackendError("transaction_expired", f"{txid} expired without being mined")
            if last.confirmed and last.confirmations >= min_confirmations:
                return last
            if time.monotonic() >= deadline:
                raise ZcashBackendError(
                    "confirmation_timeout",
                    f"{txid} did not reach {min_confirmations} confirmation(s); last={last.status} confirmations={last.confirmations}",
                )
            time.sleep(min(poll_interval_seconds, max(1.0, deadline - time.monotonic())))


def adapt_wallet(wallet: Any, **kwargs: Any) -> ZcashBackend:
    """Wrap a zecd-compatible wallet object in the capability-checked backend."""
    return ZecdBackend(wallet, **kwargs)
