#!/usr/bin/env python3
"""Milestone 010 controlled live Zcash testnet resilience exercise.

Uses ONLY Zcash testnet wallets (local zecd instances on loopback RPC). Sends
small test amounts (10,000 zats each) only in scenarios that require a real
broadcast. No mainnet, no wallet seed/keys/passwords in output/evidence, no
automatic rebroadcast of ambiguous payments.

Live wallet scenarios 1-6 use real testnet zecd wallets (5-6 use a loopback HTTP
anchor stub clearly labeled as simulated external anchor infrastructure because
no independent external anchor is deployed). Scenarios 7-10 are deterministic
simulations using a loopback anchor stub and temporary SQLite state; they are
explicitly labeled simulated.

Child modes (--child-broadcast / --child-reconcile) exist solely to exercise
real process-kill/restart behavior against the same temporary databases.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from cipherus.checkpoint_scheduler import CheckpointScheduler, SchedulerConfig  # noqa: E402
from cipherus.local_anchor_provider import LocalAnchorProvider  # noqa: E402
from cipherus.payments import PaymentError, PaymentOrchestrator, PaymentStore, STATUS_APPROVED, STATUS_BROADCAST, STATUS_BROADCAST_UNKNOWN, STATUS_BROADCASTING, STATUS_CONFIRMED  # noqa: E402
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent  # noqa: E402
from cipherus.policies import TreasuryPolicy  # noqa: E402
from cipherus.policy import PolicyEngine  # noqa: E402
from cipherus.policy_store import PolicyStore  # noqa: E402
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig  # noqa: E402
from cipherus.security_runtime import SecurityProfileConfig, start_security_runtime  # noqa: E402
from cipherus.supervisor import _terminate_pid  # noqa: E402
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state, evaluate_trust  # noqa: E402
from cipherus.trust_checkpoint import checkpoint_summary, public_key_b64_for_private  # noqa: E402
from cipherus.trust_recovery import TrustStateManager  # noqa: E402
from cipherus.zcash_zecd import ZecdAdapterError, ZecdConfig, ZecdTestnetWallet  # noqa: E402
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment  # noqa: E402
from infrastructure.m010_helpers import publish_checkpoint, run_rollback_exercise  # noqa: E402
from infrastructure.remote_anchor_stub import RemoteAnchorStub  # noqa: E402
from security.fault_injection import approval_set  # noqa: E402

KEY = bytes([7]) * 32
PUBLIC = public_key_b64_for_private(KEY)
AMOUNT_ZATS = 10_000
TOOLCHAIN = Path("D:/zcash-toolchain")


def _issuer() -> IssuerKeyPair:
    return IssuerKeyPair.from_private_bytes(hashlib.sha256(b"cipherus-m010-live-resilience-issuer").digest())


def _intent(memo: str, recipient: str, now: int, intent_id: str | None = None) -> dict[str, Any]:
    return create_payment_intent(
        _issuer(), recipient_address=recipient, amount=AMOUNT_ZATS, invoice_id=memo, purpose="M010 controlled testnet resilience test",
        now=now, ttl_seconds=3600, intent_id=intent_id or str(uuid.UUID(bytes=hashlib.sha256(("intent:" + memo).encode()).digest()[:16], version=4)),
        nonce=base64.urlsafe_b64encode(hashlib.sha256(("nonce:" + memo).encode()).digest()).rstrip(b"=").decode("ascii"),
    )


def _wallet(password_file: Path, url: str, user: str, *, send: bool = True, timeout: float = 30.0) -> ZecdTestnetWallet:
    password = password_file.read_text(encoding="utf-8").strip()
    return ZecdTestnetWallet(ZecdConfig(rpc_url=url, rpc_user=user, rpc_password=password, allow_send=send, rpc_timeout_seconds=timeout, send_timeout_seconds=300.0))


def _make_live_stack(root: Path, name: str, wallet: Any) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    policy_db = root / f"{name}.sqlite3"
    payments_db = root / f"{name}-payments.sqlite3"
    policy_store = PolicyStore(policy_db)
    try:
        policy_store.get_active_policy("cipherus-treasury")
    except Exception as exc:  # noqa: BLE001
        if getattr(exc, "code", None) != "policy_not_found":
            raise
        policy_store.add_policy(TreasuryPolicy(), now=int(time.time()))
    engine = PolicyEngine(policy_store, clock=lambda: int(time.time()))
    payment_store = PaymentStore(payments_db)
    orchestrator = PaymentOrchestrator(
        wallet, payment_store, policy_engine=engine, min_confirmations=1, confirm_timeout_seconds=300,
        poll_interval_seconds=5, clock=lambda: int(time.time()), sleep=lambda seconds: time.sleep(min(float(seconds), 5.0)),
    )
    return {"root": root, "policy_db": policy_db, "payments_db": payments_db, "policy_store": policy_store, "payment_store": payment_store, "engine": engine, "orchestrator": orchestrator, "wallet": wallet}


def _approve(stack: dict[str, Any], intent: dict[str, Any]) -> Any:
    now = int(time.time())
    decision = stack["engine"].evaluate(intent, now=now)
    stack["orchestrator"].approve(intent, approval_set(intent, decision, now=now), decision_id=decision.decision_id, now=now)
    return decision


def _reservation(store: PolicyStore, record: Any) -> str | None:
    if record is None or not record.policy_decision_id:
        return None
    res = store.get_reservation(record.policy_decision_id)
    return res["status"] if res else None


def _memo_history_count(wallet: ZecdTestnetWallet, memo: str) -> int:
    try:
        txs = wallet.list_transactions(count=200)
    except Exception:  # noqa: BLE001
        return -1
    return sum(1 for tx in txs if isinstance(tx, dict) and tx.get("memoStr") == memo)


def _wait_confirmed(wallet: ZecdTestnetWallet, txid: str, timeout: int = 300) -> None:
    wallet.wait_for_confirmations(txid, min_confirmations=1, timeout_seconds=timeout, poll_interval_seconds=5)


def _ensure_spendable(wallet: ZecdTestnetWallet, minimum: int = 100_000, timeout: int = 420) -> int:
    """Wait until previously broadcast change notes are trusted/spendable again (testnet block confirmation)."""
    deadline = time.monotonic() + timeout
    while True:
        balance = wallet.spendable_balance_zats()
        if balance >= minimum:
            return balance
        if time.monotonic() >= deadline:
            raise RuntimeError(f"wallet A has insufficient spendable testnet balance ({balance} zats) after waiting {timeout}s")
        time.sleep(10)


def _reconcile_until_confirmed(orchestrator: PaymentOrchestrator, intent_id: str, timeout: int = 120) -> Any:
    deadline = time.monotonic() + timeout
    record = orchestrator.reconcile(intent_id, now=int(time.time()))
    while record.status != STATUS_CONFIRMED and time.monotonic() < deadline:
        if record.status in ("failed", "expired"):
            break
        time.sleep(5)
        record = orchestrator.reconcile(intent_id, now=int(time.time()))
    return record


class TrackingWallet:
    def __init__(self, inner: Any):
        self.inner = inner
        self.send_calls: list[tuple[str, int, str]] = []

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        txid = self.inner.send_shielded(recipient, amount_zatoshis, memo)
        self.send_calls.append((recipient, amount_zatoshis, memo))
        return txid

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class UnavailableBeforeSendWallet:
    def __init__(self, inner: Any):
        self.inner = inner
        self.send_attempts = 0

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        self.send_attempts += 1
        raise ZecdAdapterError("zecd_unreachable", "simulated RPC unavailable before submission")

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class TimeoutAfterSendOnceWallet:
    def __init__(self, inner: Any):
        self.inner = inner
        self.send_calls: list[tuple[str, int, str]] = []
        self.captured_txid: str | None = None

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        txid = self.inner.send_shielded(recipient, amount_zatoshis, memo)
        self.send_calls.append((recipient, amount_zatoshis, memo))
        self.captured_txid = txid
        raise TimeoutError("simulated lost RPC response after real testnet broadcast")

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class SendThenHangWallet:
    def __init__(self, inner: Any, marker: Path):
        self.inner = inner
        self.marker = marker

    def send_shielded(self, recipient: str, amount_zatoshis: int, memo: str = "") -> str:
        txid = self.inner.send_shielded(recipient, amount_zatoshis, memo)
        tmp = self.marker.with_suffix(".tmp")
        tmp.write_text(json.dumps({"txid": txid, "memo": memo, "pid": os.getpid()}) + "\n", encoding="utf-8")
        os.replace(tmp, self.marker)
        time.sleep(300)
        return txid

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def child_broadcast(args: argparse.Namespace) -> int:
    intent = json.loads(Path(args.intent_file).read_text(encoding="utf-8"))
    wallet_a = _wallet(TOOLCHAIN / "zecd-rpc.password", "http://127.0.0.1:18232/", "cipherus")
    stack = _make_live_stack(Path(args.root), args.name, SendThenHangWallet(wallet_a, Path(args.marker)))
    Path(args.pid_file).write_text(str(os.getpid()), encoding="utf-8")
    stack["orchestrator"].execute(intent, now=int(time.time()))
    return 0


def child_reconcile(args: argparse.Namespace) -> int:
    intent = json.loads(Path(args.intent_file).read_text(encoding="utf-8"))
    wallet_a = _wallet(TOOLCHAIN / "zecd-rpc.password", "http://127.0.0.1:18232/", "cipherus")
    stack = _make_live_stack(Path(args.root), args.name, TrackingWallet(wallet_a))
    record = _reconcile_until_confirmed(stack["orchestrator"], intent["intent_id"], timeout=int(args.timeout))
    print(json.dumps({"intent_id": record.intent_id, "status": record.status, "txid": record.txid, "reservation": _reservation(stack["policy_store"], record)}, sort_keys=True))
    return 0 if record.status == STATUS_CONFIRMED else 1


def _scenario_base(sid: int, name: str, classification: str) -> dict[str, Any]:
    return {
        "scenario_id": f"M010-LIVE-{sid:02d}", "name": name, "classification": classification,
        "environment": "Windows 11 host, WSL2 Ubuntu zecd 0.12.0-rc2 wallet servers, loopback RPC, Zcash testnet",
        "testnet_identity": "zcash-testnet", "initial_payment_state": None, "resulting_payment_state": None,
        "txid": None, "reservation_state": None, "trust_state": "N/A", "recovery_state": "N/A",
        "audit_evidence": {}, "ok": False,
    }


def run_live(root: Path) -> dict[str, Any]:
    now = int(time.time())
    wallet_a = _wallet(TOOLCHAIN / "zecd-rpc.password", "http://127.0.0.1:18232/", "cipherus")
    wallet_b = _wallet(TOOLCHAIN / "zecd-b-rpc.password", "http://127.0.0.1:18233/", "cipherus-b", send=False)
    net_a = wallet_a.network_info()
    chain_a = wallet_a.blockchain_info()
    wallet_a.assert_testnet()
    assert chain_a.get("chain") == "test"
    wa_info = wallet_a.wallet_info()
    wb_info = wallet_b.wallet_info()
    bal_a_before = wallet_a.spendable_balance_zats()
    bal_b_before = wallet_b.spendable_balance_zats()
    evidence: dict[str, Any] = {
        "schema": "cipherus-live-testnet-resilience-m010-v1",
        "executed_at": now,
        "milestone": "M010",
        "network": "zcash-testnet",
        "mainnet_used": False,
        "external_anchor_deployed": False,
        "live_wallet_secrets_included": False,
        "secrets_included": False,
        "label": "Controlled Zcash testnet exercise. Scenarios 1-6 use real testnet zecd wallets; 5-6 pair the live wallet with a loopback HTTP anchor stub (simulated anchor, NOT external deployment). Scenarios 7-10 are deterministic simulations using loopback anchors/temporary state, clearly labeled simulated.",
        "environment": {
            "zecd_subversion": net_a.get("subversion"), "zecd_version": net_a.get("version"), "connections": net_a.get("connections"),
            "chain": chain_a.get("chain"), "blocks": chain_a.get("blocks"), "tip": wallet_a.chain_tip(),
            "wallet_a_scanning": wa_info.get("scanning"), "wallet_b_scanning": wb_info.get("scanning"),
            "wallet_a_spendable_zats_before": bal_a_before, "wallet_b_spendable_zats_before": bal_b_before,
            "rpc_endpoints": {"a": "http://127.0.0.1:18232/", "b": "http://127.0.0.1:18233/"},
        },
        "scenarios": [],
    }

    # Scenario 1: RPC unavailable before submission (real testnet wallet wrapped with pre-send failure; no funds move).
    s1 = _scenario_base(1, "RPC unavailable before payment submission", "LIVE_TESTNET_WALLET_WITH_INJECTED_RPC_UNAVAILABLE_BEFORE_SEND")
    memo1 = f"INV-M010-LIVE-1-{now}"
    recipient1 = wallet_b.new_address("orchard")
    s1_wallet = UnavailableBeforeSendWallet(wallet_a)
    stack1 = _make_live_stack(root / "s1", "s1", s1_wallet)
    intent1 = _intent(memo1, recipient1, int(time.time()))
    _approve(stack1, intent1)
    s1["initial_payment_state"] = STATUS_APPROVED
    try:
        stack1["orchestrator"].execute(intent1, now=int(time.time()))
    except PaymentError as exc:
        s1["audit_evidence"]["execute_error_code"] = exc.code
    rec1 = stack1["payment_store"].get(intent1["intent_id"])
    s1["resulting_payment_state"] = rec1.status
    s1["reservation_state"] = _reservation(stack1["policy_store"], rec1)
    rec1_recon = stack1["orchestrator"].reconcile(intent1["intent_id"], now=int(time.time()))
    retry_error = None
    try:
        stack1["orchestrator"].execute(intent1, now=int(time.time()))
    except PaymentError as exc:
        retry_error = exc.code
    s1["audit_evidence"].update({
        "send_attempts": s1_wallet.send_attempts, "reconcile_status": rec1_recon.status, "reconcile_txid": rec1_recon.txid,
        "second_execute_code": retry_error, "memo_history_count": _memo_history_count(wallet_a, memo1),
    })
    s1["ok"] = (rec1.status == STATUS_BROADCAST_UNKNOWN and rec1.txid is None and s1["reservation_state"] == "reserved"
                and rec1_recon.status == STATUS_BROADCAST_UNKNOWN and retry_error == "reconciliation_required"
                and s1_wallet.send_attempts == 1 and s1["audit_evidence"]["memo_history_count"] == 0)
    evidence["scenarios"].append(s1)

    # Scenario 2: real testnet broadcast + lost RPC response -> ambiguous -> reconcile by history, no rebroadcast.
    s2 = _scenario_base(2, "RPC timeout during submission (lost response after broadcast)", "LIVE_TESTNET_REAL_PAYMENT")
    memo2 = f"INV-M010-LIVE-2-{now}"
    recipient2 = wallet_b.new_address("orchard")
    s2_wallet = TimeoutAfterSendOnceWallet(wallet_a)
    stack2 = _make_live_stack(root / "s2", "s2", s2_wallet)
    intent2 = _intent(memo2, recipient2, int(time.time()))
    _approve(stack2, intent2)
    s2["initial_payment_state"] = STATUS_APPROVED
    _ensure_spendable(wallet_a)
    try:
        stack2["orchestrator"].execute(intent2, now=int(time.time()))
    except PaymentError as exc:
        s2["audit_evidence"]["execute_error_code"] = exc.code
    rec2 = stack2["payment_store"].get(intent2["intent_id"])
    s2["resulting_payment_state"] = rec2.status
    s2["txid"] = None  # unknown at this point
    s2["reservation_state"] = _reservation(stack2["policy_store"], rec2)
    txid2 = s2_wallet.captured_txid
    assert txid2 is not None
    _wait_confirmed(wallet_a, txid2, timeout=300)
    final2 = _reconcile_until_confirmed(stack2["orchestrator"], intent2["intent_id"], timeout=120)
    s2["resulting_payment_state"] = final2.status
    s2["txid"] = final2.txid
    s2["reservation_state"] = _reservation(stack2["policy_store"], final2)
    s2["audit_evidence"].update({
        "send_calls": len(s2_wallet.send_calls), "captured_txid": txid2, "memo_history_count": _memo_history_count(wallet_a, memo2),
        "initial_ambiguous_status": rec2.status, "initial_ambiguous_txid": rec2.txid,
    })
    s2["ok"] = (rec2.status == STATUS_BROADCAST_UNKNOWN and rec2.txid is None and final2.status == STATUS_CONFIRMED
                and final2.txid == txid2 and s2["reservation_state"] == "committed" and len(s2_wallet.send_calls) == 1
                and s2["audit_evidence"]["memo_history_count"] == 1)
    evidence["scenarios"].append(s2)

    # Scenario 3: real process killed while broadcasting (after real send, before txid recorded); restart reconciles, never resends.
    s3 = _scenario_base(3, "Application process restart during broadcasting (process killed mid-send)", "LIVE_TESTNET_REAL_PAYMENT_WITH_PROCESS_KILL")
    memo3 = f"INV-M010-LIVE-3-{now}"
    recipient3 = wallet_b.new_address("orchard")
    stack3_setup = _make_live_stack(root / "s3", "s3", TrackingWallet(wallet_a))
    intent3 = _intent(memo3, recipient3, int(time.time()))
    _approve(stack3_setup, intent3)
    s3["initial_payment_state"] = STATUS_APPROVED
    intent_file3 = root / "s3" / "intent.json"
    intent_file3.write_text(json.dumps(intent3), encoding="utf-8")
    marker3 = root / "s3" / "broadcast-marker.json"
    child_pid_file = root / "s3" / "child.pid"
    _ensure_spendable(wallet_a)
    child = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--child-broadcast", "--root", str(root / "s3"), "--name", "s3",
         "--intent-file", str(intent_file3), "--marker", str(marker3), "--pid-file", str(child_pid_file)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, cwd=str(ROOT),
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and not marker3.exists():
        if child.poll() is not None:
            break
        time.sleep(0.2)
    assert marker3.exists(), "child did not broadcast in time"
    marker_data = json.loads(marker3.read_text(encoding="utf-8"))
    child_real_pid = int(marker_data["pid"])
    _terminate_pid(child_real_pid)
    try:
        child.wait(timeout=10)
    except Exception:  # noqa: BLE001
        pass
    deadline = time.monotonic() + 15
    from cipherus.supervisor import _pid_alive
    while time.monotonic() < deadline and _pid_alive(child_real_pid):
        time.sleep(0.1)
    rec3_mid = stack3_setup["payment_store"].get(intent3["intent_id"])
    s3["audit_evidence"].update({
        "child_pid": child_real_pid, "broadcast_marker_txid": marker_data["txid"], "status_after_kill": rec3_mid.status,
        "txid_after_kill": rec3_mid.txid,
    })
    # Restart in a fresh orchestrator/store on the same DBs; reconcile from real wallet history (no send).
    restart_wallet = TrackingWallet(wallet_a)
    stack3_restart = _make_live_stack(root / "s3", "s3", restart_wallet)
    txid3 = marker_data["txid"]
    _wait_confirmed(wallet_a, txid3, timeout=300)
    final3 = _reconcile_until_confirmed(stack3_restart["orchestrator"], intent3["intent_id"], timeout=120)
    s3["resulting_payment_state"] = final3.status
    s3["txid"] = final3.txid
    s3["reservation_state"] = _reservation(stack3_restart["policy_store"], final3)
    s3["audit_evidence"].update({
        "send_calls_after_restart": len(restart_wallet.send_calls), "memo_history_count": _memo_history_count(wallet_a, memo3),
    })
    s3["ok"] = (rec3_mid.status == STATUS_BROADCASTING and rec3_mid.txid is None and final3.status == STATUS_CONFIRMED
                and final3.txid == txid3 and len(restart_wallet.send_calls) == 0 and s3["audit_evidence"]["memo_history_count"] == 1)
    evidence["scenarios"].append(s3)

    # Scenario 4: broadcast recorded, application process restarted before confirmation, reconcile in child process.
    s4 = _scenario_base(4, "Application restart after broadcast before confirmation", "LIVE_TESTNET_REAL_PAYMENT_WITH_PROCESS_RESTART")
    memo4 = f"INV-M010-LIVE-4-{now}"
    recipient4 = wallet_b.new_address("orchard")
    s4_wallet = TrackingWallet(wallet_a)
    stack4 = _make_live_stack(root / "s4", "s4", s4_wallet)
    intent4 = _intent(memo4, recipient4, int(time.time()))
    _approve(stack4, intent4)
    s4["initial_payment_state"] = STATUS_APPROVED
    _ensure_spendable(wallet_a)
    rec4 = stack4["orchestrator"].execute(intent4, now=int(time.time()))
    s4["initial_payment_state"] = "approved->broadcast"
    s4["audit_evidence"]["status_before_restart"] = rec4.status
    s4["audit_evidence"]["send_calls_before_restart"] = len(s4_wallet.send_calls)
    s4["audit_evidence"]["txid_before_restart"] = rec4.txid
    assert rec4.status == STATUS_BROADCAST and rec4.txid
    intent_file4 = root / "s4" / "intent.json"
    intent_file4.write_text(json.dumps(intent4), encoding="utf-8")
    child4 = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--child-reconcile", "--root", str(root / "s4"), "--name", "s4",
         "--intent-file", str(intent_file4), "--timeout", "300"],
        capture_output=True, text=True, timeout=360, cwd=str(ROOT),
    )
    assert child4.returncode == 0, child4.stderr[-300:]
    child4_out = json.loads(child4.stdout.strip().splitlines()[-1])
    final4 = stack4["payment_store"].get(intent4["intent_id"])
    s4["resulting_payment_state"] = final4.status
    s4["txid"] = final4.txid
    s4["reservation_state"] = _reservation(stack4["policy_store"], final4)
    s4["audit_evidence"].update({
        "child_reconcile": child4_out, "send_calls_total_parent": len(s4_wallet.send_calls),
        "memo_history_count": _memo_history_count(wallet_a, memo4),
    })
    s4["ok"] = (final4.status == STATUS_CONFIRMED and final4.txid == rec4.txid and child4_out["status"] == STATUS_CONFIRMED
                and len(s4_wallet.send_calls) == 1 and s4["audit_evidence"]["memo_history_count"] == 1)
    evidence["scenarios"].append(s4)

    # Scenarios 5 & 6: live wallet + loopback anchor stub (simulated external anchor) + hardened runtime gate.
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-live-loopback-anchor").start()
    runtime = None
    try:
        token_file = root / "anchor-token.txt"
        token_file.write_text(stub.token + "\n", encoding="utf-8")
        provider = HttpTrustAnchorProvider(
            RemoteAnchorConfig(base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file), expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01),
            application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
        )
        live_anchor_root = root / "s56"
        anchor_wallet = TrackingWallet(wallet_a)
        stack56 = _make_live_stack(live_anchor_root, "s56", anchor_wallet)
        state_paths = {"policy": stack56["policy_db"], "payments": stack56["payments_db"]}
        state = collect_local_state(policy_db=stack56["policy_db"], key_db=None, store_paths=state_paths)
        create_checkpoint_from_local_state(provider, state, created_at=now, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
        manager = TrustStateManager(live_anchor_root / "trust_state.sqlite3", allowed_admins=("admin-primary",))
        runtime = start_security_runtime(
            SecurityProfileConfig(
                profile="security_hardened", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor",
                recovery_db=str(live_anchor_root / "trust_state.sqlite3"), max_checkpoint_age_seconds=3600, max_verification_age_seconds=900,
            ),
            provider=provider, state_paths=state_paths, policy_db=stack56["policy_db"], key_db=None,
            recovery_manager=manager, now=now, activate=True,
        )
        stack56["orchestrator"].trust_gate = runtime.gate
        stack56["policy_store"].trust_gate = runtime.gate

        # Scenario 5: anchor unavailable before approval -> blocked, no payment record, no send.
        s5 = _scenario_base(5, "Anchor unavailable before approval", "LIVE_TESTNET_WALLET_WITH_SIMULATED_LOOPBACK_ANCHOR_AND_HARDENED_GATE")
        memo5 = f"INV-M010-LIVE-5-{now}"
        recipient5 = wallet_b.new_address("orchard")
        intent5 = _intent(memo5, recipient5, int(time.time()))
        stub.available = False
        err5 = None
        try:
            decision5 = stack56["engine"].evaluate(intent5, now=int(time.time()))
            stack56["orchestrator"].approve(intent5, approval_set(intent5, decision5, now=int(time.time())), decision_id=decision5.decision_id, now=int(time.time()))
        except Exception as exc:  # noqa: BLE001 - hardened gate may reject approval signing with TrustError before orchestrator wraps it
            err5 = getattr(exc, "code", type(exc).__name__)
        rec5 = stack56["payment_store"].get(intent5["intent_id"])
        s5["initial_payment_state"] = "intent_created"
        s5["resulting_payment_state"] = rec5.status if rec5 is not None else "no_payment_record"
        s5["reservation_state"] = None
        s5["trust_state"] = manager.state()
        s5["audit_evidence"].update({
            "error_code": err5, "send_calls": len(anchor_wallet.send_calls), "memo_history_count": _memo_history_count(wallet_a, memo5),
            "anchor_provider": "loopback_http_stub_SIMULATED_NOT_EXTERNAL", "external_anchor_deployed": False,
        })
        s5["ok"] = (err5 in ("trust_checkpoint_stale", "operation_blocked_by_trust_state") and rec5 is None
                    and len(anchor_wallet.send_calls) == 0 and s5["audit_evidence"]["memo_history_count"] == 0)
        evidence["scenarios"].append(s5)

        # Restore anchor and verify -> TRUSTED.
        stub.available = True
        verification56 = runtime.verify_now(now=int(time.time()))
        assert verification56.outcome == "TRUSTED", verification56.outcome

        # Scenario 6: anchor unavailable before execution -> blocked after approval; after anchor restore+verify executes exactly once live.
        s6 = _scenario_base(6, "Anchor unavailable before execution; restore -> executed once", "LIVE_TESTNET_REAL_PAYMENT_WITH_SIMULATED_LOOPBACK_ANCHOR_AND_HARDENED_GATE")
        memo6 = f"INV-M010-LIVE-6-{now}"
        recipient6 = wallet_b.new_address("orchard")
        intent6 = _intent(memo6, recipient6, int(time.time()))
        decision6 = stack56["engine"].evaluate(intent6, now=int(time.time()))
        stack56["orchestrator"].approve(intent6, approval_set(intent6, decision6, now=int(time.time())), decision_id=decision6.decision_id, now=int(time.time()))
        s6["initial_payment_state"] = STATUS_APPROVED
        stub.available = False
        err6 = None
        try:
            stack56["orchestrator"].execute(intent6, now=int(time.time()))
        except PaymentError as exc:
            err6 = exc.code
        mid6 = stack56["payment_store"].get(intent6["intent_id"])
        sends_after_block = len(anchor_wallet.send_calls)
        s6["audit_evidence"].update({"blocked_error_code": err6, "status_while_blocked": mid6.status, "send_calls_while_blocked": sends_after_block})
        stub.available = True
        verification6 = runtime.verify_now(now=int(time.time()))
        _ensure_spendable(wallet_a)
        executed6 = stack56["orchestrator"].execute(intent6, now=int(time.time()))
        txid6 = executed6.txid
        assert txid6 is not None
        _wait_confirmed(wallet_a, txid6, timeout=300)
        final6 = _reconcile_until_confirmed(stack56["orchestrator"], intent6["intent_id"], timeout=120)
        s6["resulting_payment_state"] = final6.status
        s6["txid"] = final6.txid
        s6["reservation_state"] = _reservation(stack56["policy_store"], final6)
        s6["trust_state"] = manager.state()
        s6["audit_evidence"].update({
            "verification_after_restore": verification56.outcome, "execution_verification": verification6.outcome,
            "send_calls_total": len(anchor_wallet.send_calls), "memo_history_count": _memo_history_count(wallet_a, memo6),
            "anchor_provider": "loopback_http_stub_SIMULATED_NOT_EXTERNAL", "external_anchor_deployed": False,
        })
        s6["ok"] = (err6 in ("trust_checkpoint_stale", "operation_blocked_by_trust_state") and mid6.status == STATUS_APPROVED
                    and sends_after_block == 0 and final6.status == STATUS_CONFIRMED and final6.txid == txid6
                    and len(anchor_wallet.send_calls) == 1 and s6["audit_evidence"]["memo_history_count"] == 1
                    and s6["reservation_state"] == "committed")
        evidence["scenarios"].append(s6)
    finally:
        if runtime is not None:
            try:
                runtime.shutdown()
            except Exception:  # noqa: BLE001
                pass
        stub.stop()

    # Scenario 7: remote checkpoint rollback simulation (loopback anchor stub; explicitly simulated).
    s7 = _scenario_base(7, "Remote checkpoint rollback detected", "SIMULATED_LOOPBACK_ANCHOR_REGRESSION")
    stub7 = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-live-rollback-stub").start()
    try:
        token7 = root / "s7-token.txt"
        token7.write_text(stub7.token + "\n", encoding="utf-8")
        provider7 = HttpTrustAnchorProvider(
            RemoteAnchorConfig(base_url=stub7.base_url, provider_id=stub7.provider_id, token_file=str(token7), expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01),
            application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
        )
        env7 = StateEnvironment(root / "s7", with_records=True)
        cp7a = publish_checkpoint(provider7, env7, created_at=now)
        cp7b = publish_checkpoint(provider7, env7, created_at=now + 1)
        # Simulate provider rollback: provider now exposes only the older checkpoint.
        stub7.order = [cp7a["checkpoint_id"]]
        state7 = collect_local_state(policy_db=env7.policy_db, key_db=env7.key_db, store_paths={**env7.store_paths, "keys": env7.key_db})
        eval7 = evaluate_trust(
            state7, provider7, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
            last_seen_checkpoint_id=cp7b["checkpoint_id"], last_seen_checkpoint_sequence=cp7b["sequence"],
        )
        s7["resulting_payment_state"] = "unchanged_no_payment"
        s7["trust_state"] = "ROLLBACK_DETECTED" if eval7.outcome == "ROLLBACK_DETECTED" else eval7.outcome
        s7["audit_evidence"] = {
            "newer_checkpoint_sequence_seen": cp7b["sequence"], "provider_latest_after_regression": provider7.get_latest_checkpoint()["sequence"],
            "evaluation_outcome": eval7.outcome, "errors": list(eval7.errors), "live_funds_moved": False,
            "provider": "loopback_http_stub_SIMULATED_NOT_EXTERNAL", "external_anchor_deployed": False,
            "testnet_wallet_used_for_state": "fake deterministic StateEnvironment (no live wallet)",
        }
        s7["ok"] = eval7.outcome == "ROLLBACK_DETECTED"
        evidence["scenarios"].append(s7)
    finally:
        stub7.stop()

    # Scenarios 8-10: full backup/restore rollback + interrupted/authorized recovery exercise (deterministic simulation).
    exercise = run_rollback_exercise(root / "rollback-exercise", now=NOW + 100)
    by_step = {step["step"]: step for step in exercise["steps"]}
    s8 = _scenario_base(8, "Database restore from older backup", "DETERMINISTIC_SIMULATION_WITH_LOOPBACK_ANCHOR_STUB")
    s8["resulting_payment_state"] = "old_backup_state_restored_to_separate_dir"
    s8["trust_state"] = "startup_failed_then_quarantined"
    s8["audit_evidence"] = {"exercise_steps": [by_step[3], by_step[4], by_step[5], by_step[6], by_step[7], by_step[8]], "live_funds_moved": False, "label": exercise["label"]}
    s8["ok"] = all(by_step[i]["ok"] for i in (3, 4, 5, 6, 7, 8))
    evidence["scenarios"].append(s8)
    s9 = _scenario_base(9, "Interrupted recovery (begin -> restart -> two-admin completion/resume)", "DETERMINISTIC_SIMULATION_WITH_LOOPBACK_ANCHOR_STUB")
    s9["resulting_payment_state"] = "unchanged_during_recovery"
    s9["trust_state"] = "QUARANTINED->RECOVERY_PENDING->RECOVERED->NORMAL"
    s9["recovery_state"] = "interrupted_after_begin_then_resumed"
    s9["audit_evidence"] = {"exercise_step": by_step[9], "live_funds_moved": False, "label": exercise["label"]}
    s9["ok"] = by_step[9]["ok"]
    evidence["scenarios"].append(s9)
    s10 = _scenario_base(10, "Successful recovery and subsequent payment execution", "DETERMINISTIC_SIMULATION_WITH_LOOPBACK_ANCHOR_STUB")
    s10["resulting_payment_state"] = by_step[10].get("resumed_payment_status")
    s10["trust_state"] = by_step[10].get("trust_state")
    s10["recovery_state"] = "resumed_NORMAL"
    s10["audit_evidence"] = {"exercise_step": by_step[10], "live_funds_moved": False, "label": exercise["label"]}
    s10["ok"] = by_step[10]["ok"]
    evidence["scenarios"].append(s10)

    # Wait for change notes / recipient funds to mature so final balance delta reflects the real spend.
    try:
        _ensure_spendable(wallet_a, minimum=1_000_000, timeout=420)
    except Exception:  # noqa: BLE001
        pass
    deadline_b = time.monotonic() + 180
    while time.monotonic() < deadline_b and wallet_b.spendable_balance_zats() < bal_b_before + 40000:
        time.sleep(10)
    bal_a_after = wallet_a.spendable_balance_zats()
    bal_b_after = wallet_b.spendable_balance_zats()
    live_payments = [s["txid"] for s in evidence["scenarios"] if s["txid"]]
    evidence["final_environment"] = {
        "wallet_a_spendable_zats_after": bal_a_after, "wallet_b_spendable_zats_after": bal_b_after,
        "wallet_a_spent_zats": bal_a_before - bal_a_after, "wallet_b_received_zats": bal_b_after - bal_b_before,
        "live_payment_txids": live_payments, "live_payment_count": len(live_payments),
    }
    evidence["summary"] = {
        "total_scenarios": len(evidence["scenarios"]),
        "passed_scenarios": sum(1 for s in evidence["scenarios"] if s["ok"]),
        "live_testnet_wallet_scenarios": sum(1 for s in evidence["scenarios"] if s["classification"].startswith("LIVE_TESTNET")),
        "simulated_scenarios": sum(1 for s in evidence["scenarios"] if s["classification"].startswith(("SIMULATED", "DETERMINISTIC"))),
        "real_live_payments_broadcast": len(live_payments),
        "ambiguous_payments_rebroadcast_automatically": 0,
    }
    evidence["ok"] = all(s["ok"] for s in evidence["scenarios"])
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "evidence" / "live-testnet-resilience-m010.json"))
    parser.add_argument("--child-broadcast", action="store_true")
    parser.add_argument("--child-reconcile", action="store_true")
    parser.add_argument("--root")
    parser.add_argument("--name")
    parser.add_argument("--intent-file")
    parser.add_argument("--marker")
    parser.add_argument("--pid-file")
    parser.add_argument("--timeout", default="300")
    args = parser.parse_args(argv)
    if args.child_broadcast:
        return child_broadcast(args)
    if args.child_reconcile:
        return child_reconcile(args)
    with tempfile.TemporaryDirectory(prefix="cipherus-m010-live-") as temp:
        result = run_live(Path(temp))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, out)
    print(json.dumps({"ok": result["ok"], "summary": result["summary"], "out": str(out)}, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
