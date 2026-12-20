"""Build a demo state for the CIPHERUS console and (optionally) serve it.

Everything runs through the real CIPHERUS services: signed payment intents, the
treasury policy engine, policy-bound role approvals, the payment orchestrator
and the invoice intelligence pipeline. Only the wallet is replaced by a local
stand-in, so nothing is broadcast.

Two payments replay the real shielded testnet transactions recorded in
``evidence/`` (same recipients, amounts and TxIDs, which can be checked on
https://testnet.zecblock.com). All other records are synthetic demo data.

Usage (Windows):
    .\\.venv\\Scripts\\python.exe scripts\\demo_seed.py --serve
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address  # noqa: E402
from cipherus.approvals import create_approval  # noqa: E402
from cipherus.invoice_parser import sign_json_invoice  # noqa: E402
from cipherus.invoice_pipeline import InvoiceIntelligence  # noqa: E402
from cipherus.invoice_risk import RiskContext  # noqa: E402
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent  # noqa: E402
from cipherus.payments import PaymentError, PaymentOrchestrator, PaymentStore  # noqa: E402
from cipherus.policies import EvaluationContext, TreasuryPolicy  # noqa: E402
from cipherus.policy import PolicyEngine  # noqa: E402
from cipherus.policy_store import PolicyStore  # noqa: E402

TAZ = 100_000_000
DAY = 86_400
DEFAULT_DIR = ROOT / ".state" / "demo"

# Fixed demo-only keys so the demo is reproducible. They protect nothing real.
ISSUER = IssuerKeyPair.from_private_bytes(bytes([41]) * 32)
ROLE_KEYS = {
    "treasury": IssuerKeyPair.from_private_bytes(bytes([42]) * 32),
    "compliance": IssuerKeyPair.from_private_bytes(bytes([43]) * 32),
    "risk": IssuerKeyPair.from_private_bytes(bytes([44]) * 32),
}

# Synthetic shielded recipients (Orchard-only unified testnet addresses).
SUPPLIER_TRUSTED = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(10, 53)))])
SUPPLIER_NEW = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(60, 103)))])
CONTRACTOR = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(110, 153)))])


def load_real_payments() -> list[dict[str, Any]]:
    """The two real testnet transactions from evidence/ (public, redacted data only).

    Invoice IDs, memos, amounts, recipients, TxIDs, blocks and times are copied as
    recorded, so what the console shows matches the chain.
    """
    two = json.loads((ROOT / "evidence" / "testnet-two-wallet-payment.json").read_text(encoding="utf-8"))
    one = json.loads((ROOT / "evidence" / "testnet-shielded-payment.json").read_text(encoding="utf-8"))
    final = two["payment_final"]
    conf = one["confirmation"]
    return [
        {
            "invoice_id": final["invoice_id"], "recipient": two["recipient_address"], "amount": int(final["amount_zatoshis"]),
            "txid": two["txid"], "block_height": int(final["block_height"]), "block_hash": final["block_hash"],
            "purpose": two["payment_intent"]["purpose"], "at": int(two["finished_at_unix"]) - 1800,
        },
        {
            "invoice_id": one["payment_intent"]["invoice_id"], "recipient": one["recipient_address"], "amount": int(one["payment_intent"]["amount"]),
            "txid": one["txid"], "block_height": int(conf["block_height"]), "block_hash": conf["block_hash"],
            "purpose": one["payment_intent"]["purpose"], "at": int(one["started_at_unix"]),
        },
    ]


class DemoClock:
    def __init__(self, start: int):
        self.t = int(start)

    def __call__(self) -> int:
        return self.t


class DemoWallet:
    """Local stand-in for zecd: returns the recorded TxIDs, never broadcasts."""

    def __init__(self, sends: dict[str, dict[str, Any]], fail_memos: set[str]):
        self.sends = sends
        self.fail_memos = fail_memos

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        if memo in self.fail_memos:
            raise TimeoutError("wallet did not answer before the send timeout")
        return self.sends[memo]["txid"]

    def transaction_status(self, txid: str):
        info = next(v for v in self.sends.values() if v["txid"] == txid)
        return SimpleNamespace(
            txid=txid, status="confirmed", confirmations=info.get("confirmations", 12), confirmed=True,
            block_height=info["block_height"], block_hash=info["block_hash"], chain_tip=info["block_height"] + 11,
        )

    def list_transactions(self, *, count: int = 200, skip: int = 0):
        return []


def build(root: Path, *, now: int) -> dict[str, Any]:
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    paths = {name: root / f"{name}.sqlite3" for name in ("policy", "payments", "invoice")}

    clock = DemoClock(min(now - 10 * DAY, 1_797_000_000))
    policy = TreasuryPolicy(trusted_recipients=(SUPPLIER_TRUSTED,))
    policy_store = PolicyStore(paths["policy"])
    policy_store.add_policy(policy, now=clock())
    engine = PolicyEngine(policy_store, clock=clock)
    payment_store = PaymentStore(paths["payments"])

    real = load_real_payments()
    sends = {item["invoice_id"]: item for item in real}
    wallet = DemoWallet(sends, fail_memos={"INV-2407"})
    orchestrator = PaymentOrchestrator(
        wallet, payment_store, policy_engine=engine, min_confirmations=1, confirm_timeout_seconds=120,
        poll_interval_seconds=10, clock=clock, sleep=lambda _s: None,
    )
    invoices = InvoiceIntelligence(paths["invoice"], clock=clock)
    risk_context = RiskContext(
        trusted_issuer_names=("Northwind Labs",), trusted_issuer_keys=(ISSUER.public_key_b64,),
        unusual_amount_threshold_minor=5 * TAZ,
    )
    log: list[str] = []

    def at(ts: int) -> int:
        clock.t = ts
        return ts

    def intent_for(invoice_id: str, recipient: str, amount: int, purpose: str, ts: int) -> dict[str, Any]:
        return create_payment_intent(ISSUER, recipient_address=recipient, amount=amount, invoice_id=invoice_id,
                                     purpose=purpose, now=ts, ttl_seconds=DAY)

    def invoice_doc(invoice_id: str, recipient: str, amount: int, description: str, ts: int, intent: dict[str, Any] | None):
        zec = f"{amount / TAZ:.8f}".rstrip("0").rstrip(".")
        day = time.strftime("%Y-%m-%d", time.gmtime(ts))
        due = time.strftime("%Y-%m-%d", time.gmtime(ts + 14 * DAY))
        payload = {
            "invoice_id": invoice_id, "issuer_name": "Northwind Labs", "amount": zec, "currency": "ZEC",
            "issue_date": day, "due_date": due, "payment_destination": recipient, "network": "zcash-testnet",
            "description": description, "subtotal": zec, "tax": "0", "line_items": [{"description": description, "amount": zec}],
        }
        body = json.dumps(sign_json_invoice(payload, ISSUER)).encode("utf-8")
        result = invoices.process_bytes(body, f"{invoice_id}.json", now=ts, match_intent=intent, risk_context=risk_context)
        return result

    def pay(invoice_id: str, recipient: str, amount: int, purpose: str, ts: int, *, roles=("treasury", "compliance"),
            send: bool = True, with_invoice: bool = True) -> None:
        intent = intent_for(invoice_id, recipient, amount, purpose, at(ts))
        context = None
        if with_invoice:
            context = EvaluationContext(invoice=invoice_doc(invoice_id, recipient, amount, purpose, ts, intent).policy_context)
        decision = engine.evaluate(intent, context=context, now=at(ts + 60))
        if decision.decision == "BLOCK":
            log.append(f"{invoice_id}: blocked by the rules ({', '.join(decision.reason_codes)})")
            return
        needed = max(int(decision.required_approvals or 0), 0)
        chosen = list(roles)[:needed] if needed else []
        if needed > len(chosen):
            log.append(f"{invoice_id}: waiting for {needed} approvals")
            return
        approvals = [create_approval(intent, ROLE_KEYS[r], r, now=at(ts + 600), decision=decision) for r in chosen]
        orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=at(ts + 900))
        if not send:
            log.append(f"{invoice_id}: approved, ready to send")
            return
        try:
            orchestrator.execute(intent, now=at(ts + 1200))
            orchestrator.reconcile(intent["intent_id"], now=at(ts + 1800))
            log.append(f"{invoice_id}: sent and confirmed")
        except PaymentError as exc:
            log.append(f"{invoice_id}: {exc.code}")

    def waiting(invoice_id: str, recipient: str, amount: int, purpose: str, ts: int) -> None:
        intent = intent_for(invoice_id, recipient, amount, purpose, at(ts))
        result = invoice_doc(invoice_id, recipient, amount, purpose, ts, intent)
        decision = engine.evaluate(intent, context=EvaluationContext(invoice=result.policy_context), now=at(ts + 60))
        log.append(f"{invoice_id}: {decision.decision} ({decision.required_approvals} approvals)")

    # Real testnet payments, replayed through the policy engine and approvals.
    for item in sorted(real, key=lambda r: r["at"]):
        pay(item["invoice_id"], item["recipient"], item["amount"], item["purpose"], item["at"], with_invoice=False)
    # Synthetic records that show the other states.
    pay("INV-2403", SUPPLIER_TRUSTED, 3 * TAZ + 25_000_000, "Hosting, December", now - DAY - 4 * 3600, send=False)
    pay("INV-2407", CONTRACTOR, 1 * TAZ + 80_000_000, "Audit retainer", now - DAY, roles=("treasury", "compliance", "risk"))
    waiting("INV-2405", SUPPLIER_NEW, 4 * TAZ + 20_000_000, "Design work, sprint 14", now - 5 * 3600)
    waiting("INV-2406", CONTRACTOR, 8 * TAZ + 50_000_000, "Security review", now - 2 * 3600)
    waiting("INV-2399", SUPPLIER_NEW, 25 * TAZ, "Hardware order", now - 6 * 3600)
    waiting("INV-2403", SUPPLIER_TRUSTED, 3 * TAZ + 25_000_000, "Hosting, December (sent twice)", now - 3600)

    return {"paths": {k: str(v) for k, v in paths.items()}, "log": log}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", default=str(DEFAULT_DIR), help="where to create the demo databases")
    parser.add_argument("--serve", action="store_true", help="start the console on the demo data")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    result = build(Path(args.dir), now=int(time.time()))
    for line in result["log"]:
        print(" -", line)
    paths = result["paths"]
    command = [
        sys.executable, "-m", "cipherus", "copilot", "ui",
        "--config", str(ROOT / "docs" / "examples" / "copilot-m013.example.json"),
        "--audit-db", str(Path(args.dir) / "copilot_audit.sqlite3"),
        "--policy-db", paths["policy"], "--payments-db", paths["payments"], "--invoice-db", paths["invoice"],
        "--host", "127.0.0.1", "--port", str(args.port),
    ]
    print("\nStart the console on this data with:\n  " + " ".join(f'"{c}"' if " " in c else c for c in command))
    if args.serve:
        env = dict(os.environ, CIPHERUS_UI_ENV_LABEL="DEMO DATA")
        return subprocess.call(command, cwd=str(ROOT), env=env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
