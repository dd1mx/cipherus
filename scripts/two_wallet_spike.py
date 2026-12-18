#!/usr/bin/env python3
"""CIPHERUS two-wallet testnet payment: A -> B through approvals + orchestrator.

Read-only unless BOTH ``--send`` and ``CIPHERUS_ALLOW_TESTNET_SEND=1`` are set.

Wallet A (ZECD_RPC_*, port 18232) is the funded payer. Wallet B (ZECD_B_RPC_*,
port 18233) is a second, independent zecd wallet on the same testnet. The run:

1. derives a fresh Orchard-only UA from wallet B;
2. creates and signs a Payment Intent for 20,000 zatoshis;
3. collects a 2-of-3 approval policy (treasury + compliance Ed25519 statements);
4. records the approved payment in SQLite;
5. proves/signs/broadcasts from wallet A via zecd exactly once;
6. waits for A-side confirmation, then for B to see the confirmed receipt;
7. checks value conservation (A spent = B received + fee);
8. records independent ZecBlock evidence.

No seed, spending key, RPC password, or age identity is written to evidence.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import requests

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.approvals import ApprovalError, create_approval, evaluate_approvals  # noqa: E402
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent, verify_payment_intent  # noqa: E402
from cipherus.payments import PaymentError, PaymentOrchestrator, PaymentStore, TERMINAL_STATUSES  # noqa: E402
from cipherus.policies import (  # noqa: E402
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    PolicyError,
    TreasuryPolicy,
)
from cipherus.policy import PolicyEngine  # noqa: E402
from cipherus.policy_store import PolicyStore  # noqa: E402
from cipherus.replay_store import IntentStore  # noqa: E402
from cipherus.zcash_zecd import (  # noqa: E402
    ZecdAdapterError,
    ZecdConfig,
    ZecdTestnetWallet,
    zats_to_zec_string,
)


def load_dotenv(path: Path) -> None:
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


def wallet_b_config_from_env() -> ZecdConfig:
    password = os.environ.get("ZECD_B_RPC_PASSWORD", "")
    password_file = os.environ.get("ZECD_B_RPC_PASSWORD_FILE")
    if password_file:
        try:
            password = Path(password_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ZecdAdapterError("invalid_config", f"cannot read ZECD_B_RPC_PASSWORD_FILE: {exc}") from exc
    if not password:
        raise ZecdAdapterError("invalid_config", "set ZECD_B_RPC_PASSWORD_FILE or ZECD_B_RPC_PASSWORD for wallet B")
    return ZecdConfig(
        rpc_url=os.environ.get("ZECD_B_RPC_URL", "http://127.0.0.1:18233/"),
        rpc_user=os.environ.get("ZECD_B_RPC_USER", "cipherus-b"),
        rpc_password=password,
        allow_send=False,  # wallet B never spends in this run
    )


def wait_until_synced(wallet: ZecdTestnetWallet, timeout_seconds: int = 180) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while True:
        info = wallet.wallet_info()
        if not info.get("scanning"):
            return info
        if time.monotonic() >= deadline:
            raise ZecdAdapterError("wallet_not_synced", f"wallet is still scanning: {info.get('scanning')}")
        time.sleep(3)


def wait_for_b_receipt(
    wallet_b: ZecdTestnetWallet,
    txid: str,
    amount_zats: int,
    memo: str,
    *,
    min_confirmations: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    """Wait until wallet B reports the confirmed receipt in history and balance."""
    deadline = time.monotonic() + timeout_seconds
    last: dict[str, Any] = {}
    while True:
        entries = wallet_b.list_transactions(count=100)
        match = next(
            (
                entry
                for entry in entries
                if entry.get("txid") == txid
                and entry.get("category") == "receive"
                and int(entry.get("amountZat", 0)) == amount_zats
                and memo in (entry.get("memoStr") or "")
            ),
            None,
        )
        balances = wallet_b.balances()
        if match is not None:
            last = {"entry": match, "balances": balances}
            confirmations = int(match.get("confirmations", 0))
            if confirmations >= min_confirmations and balances["trusted"] >= amount_zats:
                return last
        if time.monotonic() >= deadline:
            raise ZecdAdapterError(
                "recipient_receipt_timeout",
                f"wallet B did not report confirmed receipt of {txid}; last={json.dumps(last, default=str)[:800]}",
            )
        time.sleep(5)


def explorer_check(txid: str) -> dict[str, Any]:
    url = f"https://testnet.zecblock.com/tx/{txid}"
    response = requests.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=30)
    text = response.text
    description = re.search(r'<meta name="description" content="([^"]+)"', text)
    title = re.search(r"<title>(.*?)</title>", text, re.S)
    marker = '\\"initialMeta\\":'
    start_at = text.find(marker)
    summary: dict[str, Any] | None = None
    if start_at != -1:
        start = text.find("{", start_at + len(marker) - 1)
        depth = 0
        for index in range(start, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    summary = json.loads(text[start : index + 1].replace('\\"', '"'))
                    break
    return {
        "explorer": "ZecBlock testnet",
        "url": url,
        "http_status": response.status_code,
        "checked_at_unix": int(time.time()),
        "title": title.group(1) if title else None,
        "description": description.group(1) if description else None,
        "transaction_summary": summary,
    }


def write_evidence(state_dir: Path, payload: dict[str, Any]) -> Path:
    evidence_dir = state_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = evidence_dir / f"two-wallet-spike-{stamp}.json"
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--amount", type=int, default=20_000, help="payment amount in zatoshis (default 20000)")
    parser.add_argument("--send", action="store_true", help="actually broadcast from A to B")
    parser.add_argument("--min-confirmations", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=600, help="confirmation timeout seconds")
    parser.add_argument("--poll-interval", type=int, default=10)
    parser.add_argument("--recipient-timeout", type=int, default=300, help="seconds to wait for B to see receipt")
    parser.add_argument("--state-dir", default=str(ROOT / ".state"))
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args()

    load_dotenv(ROOT / ".env")
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    started = int(time.time())

    evidence: dict[str, Any] = {
        "spike": "cipherus-zcash-testnet-two-wallet-payment",
        "started_at_unix": started,
        "network": "zcash-testnet",
        "broadcast_requested": bool(args.send),
        "requested_amount_zatoshis": args.amount,
    }

    try:
        config_a = ZecdConfig.from_env()
        config_b = wallet_b_config_from_env()
        wallet_a = ZecdTestnetWallet(config_a)
        wallet_b = ZecdTestnetWallet(config_b)
        chain_a = wallet_a.assert_testnet()
        chain_b = wallet_b.assert_testnet()
        evidence["payer_rpc_url"] = config_a.rpc_url
        evidence["recipient_rpc_url"] = config_b.rpc_url
        evidence["chain"] = {
            "A_chain": chain_a.get("chain"),
            "B_chain": chain_b.get("chain"),
            "A_blocks": chain_a.get("blocks"),
            "B_blocks": chain_b.get("blocks"),
            "A_consensus": chain_a.get("consensus"),
            "B_consensus": chain_b.get("consensus"),
        }
        print(
            f"A: chain={chain_a.get('chain')} blocks={chain_a.get('blocks')} consensus={chain_a.get('consensus')} | "
            f"B: chain={chain_b.get('chain')} blocks={chain_b.get('blocks')} consensus={chain_b.get('consensus')}"
        )

        info_a = wait_until_synced(wallet_a)
        info_b = wait_until_synced(wallet_b)
        evidence["payer_wallet"] = {"name": info_a.get("walletname"), "txcount": info_a.get("txcount")}
        evidence["recipient_wallet"] = {"name": info_b.get("walletname"), "txcount": info_b.get("txcount")}

        balance_a_before = wallet_a.balances()
        balance_b_before = wallet_b.balances()
        spendable_a = wallet_a.spendable_balance_zats()
        evidence["balances_before_zatoshis"] = {"A": balance_a_before, "B": balance_b_before, "A_spendable": spendable_a}
        print(f"before: A={balance_a_before} (spendable {spendable_a}) B={balance_b_before}")

        recipient = wallet_b.new_address("orchard")
        recipient_validation = wallet_b.validate_address(recipient)
        evidence["recipient_address"] = recipient
        evidence["recipient_validation"] = {
            key: recipient_validation.get(key)
            for key in ("isvalid", "address", "ismine", "isvalid_orchard", "receiver_types")
        }
        print(f"B recipient: {recipient} ismine={recipient_validation.get('ismine')}")

        if args.send:
            minimum = args.amount + 20_000
            if spendable_a < minimum:
                raise ZecdAdapterError(
                    "insufficient_spendable_balance",
                    f"wallet A needs at least {minimum} spendable zats, has {spendable_a}",
                )

        issuer_secret = os.environ.get("CIPHERUS_ISSUER_PRIVATE_KEY")
        issuer = (
            IssuerKeyPair.from_private_key_b64(issuer_secret) if issuer_secret else IssuerKeyPair.generate()
        )
        treasury = IssuerKeyPair.generate()
        compliance = IssuerKeyPair.generate()
        risk = IssuerKeyPair.generate()
        evidence["issuer"] = {
            "public_key": issuer.public_key_b64,
            "source": "env" if issuer_secret else "ephemeral-process-key",
        }
        evidence["approvers"] = {
            "treasury": treasury.public_key_b64,
            "compliance": compliance.public_key_b64,
            "risk_unused": risk.public_key_b64,
            "key_source": "ephemeral-process-keys",
        }

        now = int(time.time())
        invoice_id = f"CIPHERUS-2W-{now}"
        intent = create_payment_intent(
            issuer,
            recipient_address=recipient,
            amount=args.amount,
            invoice_id=invoice_id,
            purpose="CIPHERUS two-wallet testnet payment",
            now=now,
        )
        evidence["payment_intent"] = intent
        evidence["intent_verification"] = {}
        intent_store = IntentStore(state_dir / "intents.sqlite3")
        first = verify_payment_intent(intent, store=intent_store, require_shielded=True)
        replay = verify_payment_intent(intent, store=intent_store, require_shielded=True)
        evidence["intent_verification"] = {"first": first.code, "replay": replay.code}
        print("intent:", intent["intent_id"], "amount_zats=", args.amount, "first=", first.code, "replay=", replay.code)
        if not first.valid or replay.code != "duplicate_intent":
            raise ZecdAdapterError("intent_check_failed", "signed intent failed verification or replay was not detected")

        # Treasury Policy Engine: evaluate BEFORE any approval or wallet action.
        payment_db = state_dir / "payments.sqlite3"
        policy_store = PolicyStore(payment_db)
        try:
            active_policy = policy_store.get_active_policy("cipherus-treasury")
        except PolicyError as exc:
            if exc.code != "policy_not_found":
                raise
            active_policy = TreasuryPolicy()  # immutable version 1, default conservative testnet policy
            policy_store.add_policy(active_policy, now=now)
        engine = PolicyEngine(policy_store)
        decision = engine.evaluate(intent, now=now)
        evidence["treasury_policy"] = active_policy.to_dict()
        evidence["policy_decision"] = decision.to_dict()
        print(
            "policy decision:", decision.decision, list(decision.reason_codes),
            "required_approvals=", decision.required_approvals, "required_roles=", decision.required_roles,
        )
        if decision.decision == DECISION_BLOCK:
            raise PaymentError("policy_blocked", f"policy blocked the intent: {decision.reason_codes}")
        evidence["policy_decision_check"] = {
            "persisted_decision_matches": policy_store.get_decision(decision.decision_id) == decision,
            "active_policy_hash": active_policy.policy_hash,
        }

        role_keys = {"treasury": treasury, "compliance": compliance, "risk": risk}
        if decision.decision == DECISION_REQUIRE_APPROVAL:
            approval_policy = engine.approval_policy_for(decision)
            selected_roles: list[str] = list(approval_policy.required_roles)
            for role in ("treasury", "compliance", "risk"):
                if len(selected_roles) >= approval_policy.min_approvals:
                    break
                if role in approval_policy.allowed_roles and role not in selected_roles:
                    selected_roles.append(role)
            if len(selected_roles) != approval_policy.min_approvals:
                raise PaymentError(
                    "approval_roles_unavailable",
                    f"need {approval_policy.min_approvals} roles from {sorted(approval_policy.allowed_roles)}, "
                    f"selected {selected_roles}",
                )
            approvals = [
                create_approval(
                    intent, role_keys[role], role, decided_at=now, expires_at=now + 600, ttl_seconds=600, now=now,
                    decision=decision,
                )
                for role in selected_roles
            ]
            approval_eval = evaluate_approvals(intent, approvals, approval_policy, now=now + 1, decision=decision)
            evidence["approval_policy"] = {
                "type": f"{approval_policy.min_approvals}-of-{len(approval_policy.allowed_roles)}",
                "allowed_roles": sorted(approval_policy.allowed_roles),
                "min_approvals": approval_policy.min_approvals,
                "required_roles": list(approval_policy.required_roles),
                "bound_to_decision_id": decision.decision_id,
                "bound_to_policy_version": decision.policy_version,
                "bound_to_policy_hash": decision.policy_hash,
            }
            negative_eval = evaluate_approvals(
                intent, approvals[: max(0, len(approvals) - 1)], approval_policy, now=now + 1, decision=decision
            )
            evidence["negative_approval_check"] = {"with_too_few_approvals": negative_eval.code}
        elif decision.decision == DECISION_ALLOW:
            approvals = []
            approval_eval = evaluate_approvals(intent, [], now=now + 1, decision=decision)
            evidence["approval_policy"] = {
                "type": "ALLOW - no approvals required",
                "allowed_roles": [],
                "min_approvals": 0,
                "required_roles": [],
                "bound_to_decision_id": decision.decision_id,
            }
            try:
                create_approval(
                    intent, treasury, "treasury", decided_at=now, expires_at=now + 600, ttl_seconds=600, now=now,
                    decision=decision,
                )
                negative_code = "unexpectedly_created"
            except ApprovalError as exc:
                negative_code = exc.code
            evidence["negative_approval_check"] = {"approval_for_allow": negative_code}
        else:  # pragma: no cover - DECISION_BLOCK handled above
            raise PaymentError("policy_blocked", f"unexpected decision {decision.decision}")

        evidence["approval_statements"] = approvals
        evidence["approval_evaluation"] = {
            "valid": approval_eval.valid,
            "code": approval_eval.code,
            "approvals_count": approval_eval.approvals_count,
            "roles": list(approval_eval.roles),
        }
        print("approvals:", approval_eval.code, approval_eval.approvals_count, approval_eval.roles)
        if not approval_eval.valid:
            raise PaymentError(approval_eval.code, approval_eval.message)

        payment_store = PaymentStore(payment_db)
        orchestrator = PaymentOrchestrator(
            wallet_a,
            payment_store,
            policy_engine=engine,
            min_confirmations=args.min_confirmations,
            confirm_timeout_seconds=args.timeout,
            poll_interval_seconds=args.poll_interval,
        )
        record = orchestrator.approve(intent, approvals, memo=invoice_id, now=now + 2, decision_id=decision.decision_id)
        evidence["payment_after_approval"] = dataclasses.asdict(record)
        print(
            "payment state:", record.status, "memo:", record.memo,
            "policy_decision_id=", record.policy_decision_id, "required_approvals=", record.required_approvals,
        )

        if not args.send:
            evidence["status"] = "read_only_complete"
            evidence["ok"] = True
            print("read-only run complete; pass --send and set CIPHERUS_ALLOW_TESTNET_SEND=1 to broadcast")
        else:
            print(f"broadcasting {args.amount} zats ({zats_to_zec_string(args.amount)} TAZ) from A to B...")
            try:
                record = orchestrator.execute(intent, now=int(time.time()))
            except PaymentError as exc:
                # Persisted state already reflects failure/unknown; capture it and stop.
                evidence["execution_error"] = {"code": exc.code, "message": exc.message}
                evidence["payment_after_execute_error"] = dataclasses.asdict(
                    payment_store.get(intent["intent_id"])
                    or record  # type: ignore[arg-type]
                )
                raise
            evidence["txid"] = record.txid
            print("broadcast txid:", record.txid, "state:", record.status)

            record = orchestrator.wait_for_settlement(
                intent["intent_id"], timeout_seconds=args.timeout, poll_interval_seconds=args.poll_interval
            )
            evidence["payment_final"] = dataclasses.asdict(record)
            evidence["budget_reservation_final"] = policy_store.get_reservation(decision.decision_id)
            print(
                f"payer settlement: status={record.status} confirmations={record.confirmations} "
                f"block={record.block_height} txid={record.txid} "
                f"reservation={evidence['budget_reservation_final']['status'] if evidence['budget_reservation_final'] else None}"
            )
            if record.status != "confirmed":
                raise PaymentError("payment_not_confirmed", f"payer-side payment ended in status {record.status}")

            receipt = wait_for_b_receipt(
                wallet_b,
                record.txid,
                args.amount,
                invoice_id,
                min_confirmations=args.min_confirmations,
                timeout_seconds=args.recipient_timeout,
            )
            entry = receipt["entry"]
            evidence["recipient_receipt"] = {
                "txid": entry.get("txid"),
                "category": entry.get("category"),
                "amountZat": entry.get("amountZat"),
                "memoStr": entry.get("memoStr"),
                "pool": entry.get("pool"),
                "confirmations": entry.get("confirmations"),
                "blockheight": entry.get("blockheight"),
                "status": entry.get("status"),
                "wallet_B_balances": receipt["balances"],
            }
            print(
                f"recipient B receipt: txid={entry.get('txid')} amountZat={entry.get('amountZat')} "
                f"pool={entry.get('pool')} confirmations={entry.get('confirmations')} memo={entry.get('memoStr')}"
            )

            # Wait for A's change to become trusted, then check conservation.
            deadline = time.monotonic() + args.timeout
            while True:
                balance_a_after = wallet_a.balances()
                if balance_a_after["trusted"] > 0 or time.monotonic() >= deadline:
                    break
                time.sleep(5)
            balance_b_after = wallet_b.balances()
            evidence["balances_after_zatoshis"] = {"A": balance_a_after, "B": balance_b_after}
            fee_paid = int(round(record_last_fee(evidence) * 100_000_000))
            conservation = {
                "A_spent_zatoshis": spendable_a - balance_a_after["trusted"],
                "B_received_zatoshis": balance_b_after["trusted"] - balance_b_before["trusted"],
                "fee_zatoshis_from_wallet_tx": fee_paid,
            }
            conservation["conserved"] = (
                conservation["A_spent_zatoshis"]
                == conservation["B_received_zatoshis"] + conservation["fee_zatoshis_from_wallet_tx"]
                and conservation["B_received_zatoshis"] == args.amount
            )
            evidence["value_conservation"] = conservation
            print("after: A=", balance_a_after, "B=", balance_b_after, "conservation=", conservation)

            try:
                tx = wallet_a.transaction(record.txid)
                evidence["payer_wallet_transaction"] = {key: value for key, value in tx.items() if key != "hex"}
                # Use actual fee from the wallet transaction for conservation if available.
                if isinstance(tx.get("fee"), (int, float)):
                    actual_fee = int(round(abs(tx["fee"]) * 100_000_000))
                    conservation["fee_zatoshis_from_wallet_tx"] = actual_fee
                    conservation["conserved"] = (
                        conservation["A_spent_zatoshis"]
                        == conservation["B_received_zatoshis"] + actual_fee
                        and conservation["B_received_zatoshis"] == args.amount
                    )
            except ZecdAdapterError as exc:
                evidence["payer_wallet_transaction_note"] = f"{exc.code}: {exc.message}"

            evidence["explorer_check"] = explorer_check(record.txid)
            evidence["status"] = "confirmed_two_wallet_testnet_payment"
            evidence["ok"] = True

        evidence["finished_at_unix"] = int(time.time())
    except (ZecdAdapterError, PaymentError) as exc:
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


def record_last_fee(evidence: dict[str, Any]) -> float:
    """Best-effort fee (ZEC) from a payer wallet transaction snapshot in evidence."""
    tx = evidence.get("payment_final") or {}
    fee = tx.get("fee")
    if isinstance(fee, (int, float)):
        return abs(float(fee))
    return 0.0001  # ZIP-317 standard one-action fee observed in this wallet


if __name__ == "__main__":
    raise SystemExit(main())
