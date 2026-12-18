#!/usr/bin/env python3
"""CIPHERUS Zcash testnet spike using a local zecd wallet server.

Read-only by default. A broadcast requires BOTH:
  * ``--send`` on the command line, and
  * ``CIPHERUS_ALLOW_TESTNET_SEND=1`` in the environment.

The local zecd daemon (must already be running) owns the testnet wallet seed,
shielded proving, signing and broadcast. This script never reads a mnemonic,
seed, spending key, or the zecd age identity, and never puts RPC credentials
in evidence. It creates a signed payment intent for a fresh shielded address,
verifies it, optionally broadcasts the matching shielded payment, waits for
on-chain confirmation, and records redacted evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.payment_intent import (  # noqa: E402
    IssuerKeyPair,
    create_payment_intent,
    verify_payment_intent,
)
from cipherus.replay_store import IntentStore  # noqa: E402
from cipherus.zcash_zecd import (  # noqa: E402
    ZecdAdapterError,
    ZecdConfig,
    ZecdTestnetWallet,
    zats_to_zec_string,
)


def load_dotenv(path: Path) -> None:
    """Load simple KEY=VALUE lines without overriding the real environment."""
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def write_evidence(state_dir: Path, payload: dict[str, Any]) -> Path:
    evidence_dir = state_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = evidence_dir / f"testnet-spike-{stamp}.json"
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def wait_until_synced(wallet: ZecdTestnetWallet, timeout_seconds: int = 180) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while True:
        info = wallet.wallet_info()
        if not info.get("scanning"):
            return info
        if time.monotonic() >= deadline:
            raise ZecdAdapterError("wallet_not_synced", f"zecd wallet is still scanning: {info.get('scanning')}")
        time.sleep(3)


def funded_source_address(wallet: ZecdTestnetWallet) -> str | None:
    """Pick the wallet's own address with a confirmed receipt, if any."""
    received = wallet._rpc("listreceivedbyaddress", [1, False])
    if isinstance(received, list):
        candidates = [entry for entry in received if isinstance(entry, dict) and entry.get("amount", 0) > 0]
        if candidates:
            return str(candidates[0]["address"])
    return None


def sanitize_transaction(tx: dict[str, Any]) -> dict[str, Any]:
    """Drop the raw transaction hex from evidence; keep public wallet metadata."""
    return {key: value for key, value in tx.items() if key != "hex"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--amount", type=int, default=10_000, help="shielded payment in zatoshis (default 10000)")
    parser.add_argument("--memo", default="", help="optional memo prefix (invoice id is appended)")
    parser.add_argument("--recipient", help="optional existing shielded testnet recipient; default: fresh zecd address")
    parser.add_argument("--send", action="store_true", help="actually prove, sign and broadcast the shielded transaction")
    parser.add_argument("--min-confirmations", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=900, help="confirmation timeout in seconds")
    parser.add_argument("--poll-interval", type=int, default=10)
    parser.add_argument("--state-dir", default=str(ROOT / ".state"), help="local (git-ignored) state and evidence root")
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args()

    load_dotenv(ROOT / ".env")
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)

    evidence: dict[str, Any] = {
        "spike": "cipherus-zcash-testnet-shielded-payment",
        "started_at_unix": int(time.time()),
        "network": "zcash-testnet",
        "broadcast_requested": bool(args.send),
    }

    try:
        config = ZecdConfig.from_env()
        wallet = ZecdTestnetWallet(config)
        evidence["zecd_rpc_url"] = config.rpc_url
        evidence["rpc_send_enabled_by_env"] = config.allow_send

        chain = wallet.assert_testnet()
        evidence["blockchain"] = {
            "chain": chain.get("chain"),
            "blocks": chain.get("blocks"),
            "bestblockhash": chain.get("bestblockhash"),
            "consensus": chain.get("consensus"),
            "upgrades": {
                key: {"name": value.get("name"), "status": value.get("status"), "activationheight": value.get("activationheight")}
                for key, value in (chain.get("upgrades") or {}).items()
                if isinstance(value, dict)
            },
        }
        print(f"zecd chain={chain.get('chain')} blocks={chain.get('blocks')} consensus={chain.get('consensus')}")

        info = wait_until_synced(wallet)
        evidence["wallet_info_before"] = {
            key: info.get(key)
            for key in ("walletname", "balance", "unconfirmed_balance", "txcount", "scanning", "private_keys_enabled")
        }

        before = wallet.balances()
        evidence["balance_before_zatoshis"] = before
        evidence["spendable_before_zatoshis"] = wallet.spendable_balance_zats()
        source = funded_source_address(wallet)
        evidence["source_address"] = source
        print(f"balances={before} spendable={evidence['spendable_before_zatoshis']} source={source}")

        recipient = args.recipient or wallet.new_address("orchard")
        validation = wallet.validate_address(recipient)
        evidence["recipient_address"] = recipient
        evidence["recipient_zecd_validation"] = {
            key: validation.get(key)
            for key in ("isvalid", "address", "ismine", "isvalid_orchard", "receiver_types")
        }
        print(f"recipient={recipient} ismine={validation.get('ismine')} receivers={validation.get('receiver_types')}")

        if args.send:
            if source is None:
                raise ZecdAdapterError(
                    "no_funded_source",
                    "wallet has no confirmed receipt; obtain testnet TAZ from a faucet first (see README)",
                )
            minimum = args.amount + 20_000  # leave room for the ZIP-317 fee
            if evidence["spendable_before_zatoshis"] < minimum:
                raise ZecdAdapterError(
                    "insufficient_spendable_balance",
                    f"need at least {minimum} spendable zatoshis, have {evidence['spendable_before_zatoshis']}",
                )

        issuer_secret = os.environ.get("CIPHERUS_ISSUER_PRIVATE_KEY")
        issuer = (
            IssuerKeyPair.from_private_key_b64(issuer_secret) if issuer_secret else IssuerKeyPair.generate()
        )
        evidence["issuer_public_key"] = issuer.public_key_b64
        evidence["issuer_key_source"] = "env" if issuer_secret else "ephemeral-process-key"

        invoice_id = f"CIPHERUS-SPIKE-{int(time.time())}"
        intent = create_payment_intent(
            issuer,
            recipient_address=recipient,
            amount=args.amount,
            invoice_id=invoice_id,
            purpose="CIPHERUS testnet shielded self-payment spike",
        )
        evidence["payment_intent"] = intent
        store = IntentStore(state_dir / "intents.sqlite3")
        first_check = verify_payment_intent(intent, store=store, require_shielded=True)
        replay_check = verify_payment_intent(intent, store=store, require_shielded=True)
        evidence["intent_verification"] = {"first": first_check.code, "replay": replay_check.code}
        print("intent:", intent["intent_id"], "amount_zats=", args.amount, "first=", first_check.code, "replay=", replay_check.code)
        if not first_check.valid or replay_check.code != "duplicate_intent":
            raise ZecdAdapterError("intent_check_failed", "signed intent did not verify or replay was not detected")

        if not args.send:
            evidence["status"] = "read_only_complete"
            print("read-only run complete; pass --send (and set CIPHERUS_ALLOW_TESTNET_SEND=1) to broadcast")
        else:
            memo = f"{args.memo} {invoice_id}".strip()
            print(f"proving and broadcasting {args.amount} zatoshis ({zats_to_zec_string(args.amount)} TAZ)...")
            txid = wallet.send_shielded(recipient, args.amount, memo)
            evidence["txid"] = txid
            evidence["memo"] = memo
            print("broadcast txid:", txid)

            status = wallet.wait_for_confirmations(
                txid,
                min_confirmations=args.min_confirmations,
                timeout_seconds=args.timeout,
                poll_interval_seconds=args.poll_interval,
            )
            evidence["confirmation"] = {
                "status": status.status,
                "confirmations": status.confirmations,
                "block_height": status.block_height,
                "block_hash": status.block_hash,
                "chain_tip": status.chain_tip,
                "pool": status.pool,
                "confirmed_at_unix": int(time.time()),
            }
            print(
                f"confirmed: status={status.status} confirmations={status.confirmations} "
                f"height={status.block_height} tip={status.chain_tip} pool={status.pool}"
            )

            evidence["wallet_transaction"] = sanitize_transaction(wallet.transaction(txid))
            evidence["wallet_info_after"] = wait_until_synced(wallet)
            evidence["balance_after_zatoshis"] = wallet.balances()
            evidence["spendable_after_zatoshis"] = wallet.spendable_balance_zats()
            evidence["status"] = "confirmed_testnet_shielded_payment"
        evidence["finished_at_unix"] = int(time.time())
        evidence["ok"] = True
    except ZecdAdapterError as exc:
        evidence["ok"] = False
        evidence["status"] = "blocked"
        evidence["error"] = {"code": exc.code, "message": exc.message}
        evidence["finished_at_unix"] = int(time.time())
        print(f"ERROR {exc.code}: {exc.message}", file=sys.stderr)
        if not args.no_evidence:
            path = write_evidence(state_dir, evidence)
            print("evidence:", path, file=sys.stderr)
        return 1

    if not args.no_evidence:
        path = write_evidence(state_dir, evidence)
        print("evidence:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
