"""Local, reproducible performance benchmarks for Milestone 008 infrastructure/integrity.

All measurements use temporary local storage, loopback-only stub RPC, fake wallet
and synthetic data. Numbers are descriptive of this environment only; they are
not production capacity or latency guarantees.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .local_anchor_provider import LocalAnchorProvider
from .payments import PaymentOrchestrator, PaymentStore
from .policies import TreasuryPolicy
from .policy import PolicyEngine
from .policy_store import PolicyStore
from .record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    ZERO_HASH,
    append_record_version,
    verify_journal,
)
from .security_lab import DemoStack, NOW, TXID
from .trust_checkpoint import verify_checkpoint
from .zcash_backend import ZecdBackend
from .zcash_zecd import ZecdConfig, ZecdTestnetWallet

BENCH_PASSPHRASE = "infrastructure-bench-local-passphrase-not-a-real-secret"
BENCH_ANCHOR_KEY = bytes([7]) * 32
BENCH_APP_ID = "cipherus"
BENCH_NETWORK = "zcash-testnet"


def _measure(func: Callable[[], Any], *, iterations: int, repeats: int = 3) -> dict[str, Any]:
    totals: list[float] = []
    for _ in range(repeats):
        start = time.perf_counter()
        for _index in range(iterations):
            func()
        totals.append(time.perf_counter() - start)
    median_seconds = statistics.median(totals)
    return {
        "iterations": iterations,
        "repeats": repeats,
        "median_total_seconds": round(median_seconds, 6),
        "mean_ms_per_operation": round((median_seconds / iterations) * 1000.0, 4),
        "ops_per_second": round(iterations / median_seconds, 2) if median_seconds > 0 else None,
    }


class _StubRpcHandler(BaseHTTPRequestHandler):
    """Loopback-only JSON-RPC stub for measuring adapter + HTTP round-trip latency."""

    protocol_version = "HTTP/1.1"
    call_count = 0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - silence test server logs
        return

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            request = json.loads(raw.decode("utf-8"))
        except Exception:
            request = {}
        method = request.get("method")
        _StubRpcHandler.call_count += 1
        if method == "getblockchaininfo":
            result: Any = {"chain": "test", "blocks": 4_746_000, "headers": 4_746_000, "bestblockhash": "00" * 32}
        elif method == "getnetworkinfo":
            result = {"version": 1200, "subversion": "/bench-stub:1.0/", "protocolversion": 170200, "connections": 1}
        elif method == "getblockcount":
            result = 4_746_000
        elif method == "getbalances":
            result = {"mine": {"trusted": 12.43, "untrusted_pending": 0, "immature": 0}}
        elif method == "getbalance":
            result = 12.43
        elif method == "gettransaction":
            result = {"confirmations": 2, "blockheight": 4_745_999, "blockhash": "11" * 32, "details": [{"pool": "ironwood"}]}
        elif method == "z_listtransactions":
            result = []
        elif method == "validateaddress":
            result = {"isvalid": True}
        else:
            result = None
        body = json.dumps({"jsonrpc": "1.0", "id": request.get("id"), "result": result, "error": None}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _bench_backend_rpc() -> dict[str, Any]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _StubRpcHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = ZecdConfig(
            rpc_url=f"http://127.0.0.1:{port}/", rpc_user="bench", rpc_password="benchmark-stub-only",
            allow_send=False, rpc_timeout_seconds=5.0, send_timeout_seconds=5.0,
        )
        backend = ZecdBackend(ZecdTestnetWallet(config))
        info = backend.get_network_info()
        assert info.chain == "test"
        network_call = _measure(lambda: backend.get_network_info(), iterations=30, repeats=3)
        status_call = _measure(lambda: backend.get_transaction_status("ab" * 32), iterations=30, repeats=3)
        balance_call = _measure(lambda: backend.get_balance(), iterations=30, repeats=3)
        return {
            "loopback_stub_http_rpc": {
                "get_network_info_3_rpc_calls": network_call,
                "get_transaction_status_2_rpc_calls": status_call,
                "get_balance_3_rpc_calls": balance_call,
                "http_requests_served": _StubRpcHandler.call_count,
            }
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _bench_reconciliation() -> dict[str, Any]:
    from .infrastructure_lab import LabBackend

    count = 40
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-recon-") as temp:
        wallet = LabBackend()
        stack = DemoStack(Path(temp), wallet=wallet, name="recon")
        intents = [stack.intent(invoice_id=f"INV-BENCH-RECON-{index:04d}", ttl=86_400) for index in range(count)]
        for intent in intents:
            stack.approve(intent, now=NOW + 1)
            stack.orchestrator.execute(intent, now=NOW + 2)
        index = {"value": 0}

        def reconcile_one() -> Any:
            intent = intents[index["value"]]
            index["value"] += 1
            return stack.orchestrator.reconcile(intent["intent_id"], now=NOW + 3)

        result = _measure(reconcile_one, iterations=count, repeats=1)
        return {"execute_to_confirmed_reconciliation_per_payment": result}


def _bench_checkpoints() -> dict[str, Any]:
    fields = {
        "application_id": BENCH_APP_ID,
        "network": BENCH_NETWORK,
        "anchor_id": "bench-anchor",
        "created_at": NOW + 100,
        "audit_event_count": 1234,
        "audit_head_hash": "a" * 64,
        "treasury_policy_id": "cipherus-treasury",
        "treasury_policy_version": 3,
        "treasury_policy_hash": "b" * 64,
        "journal_heads": {
            "payments": {"count": 500, "head_hash": "c" * 64},
            "policy": {"count": 800, "head_hash": "d" * 64},
            "invoice": {"count": 300, "head_hash": "e" * 64},
            "fraud": {"count": 200, "head_hash": "f" * 64},
        },
    }
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-anchor-") as temp:
        clock_value = {"now": NOW + 100}
        provider = LocalAnchorProvider(
            Path(temp) / "anchor", application_id=BENCH_APP_ID, network=BENCH_NETWORK, anchor_id="bench-anchor",
            private_key=BENCH_ANCHOR_KEY, clock=lambda: clock_value["now"],
        )
        publish_count = 30
        counter = {"value": 0}

        def publish_one() -> Any:
            counter["value"] += 1
            return provider.publish_checkpoint({**fields, "created_at": NOW + 100 + counter["value"]})

        create_result = _measure(publish_one, iterations=publish_count, repeats=1)
        latest = provider.get_latest_checkpoint()
        verify_result = _measure(lambda: verify_checkpoint(latest, public_key_b64=provider.anchor_public_key_b64, expected_application_id=BENCH_APP_ID, expected_network=BENCH_NETWORK), iterations=500, repeats=3)
        return {
            "checkpoint_creation_file_store": create_result,
            "checkpoint_verification": verify_result,
            "checkpoints_created": counter["value"],
            "latest_sequence": latest["sequence"],
        }


def _bench_record_integrity() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-integrity-") as temp:
        path = Path(temp) / "journal.sqlite3"
        conn = sqlite3.connect(str(path), isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.executescript(RECORD_INTEGRITY_SCHEMA)
        count = 300
        conn.execute("BEGIN IMMEDIATE")
        for index in range(count):
            append_record_version(conn, "PAYMENT", f"pi_{index:05d}", {"intent_id": f"pi_{index:05d}", "status": "approved", "amount_zatoshis": 20_000}, now=NOW + index)
            append_record_version(conn, "PAYMENT", f"pi_{index:05d}", {"intent_id": f"pi_{index:05d}", "status": "broadcast", "amount_zatoshis": 20_000}, now=NOW + index + 1)
        conn.execute("COMMIT")
        live = {"PAYMENT": {f"pi_{index:05d}": {"intent_id": f"pi_{index:05d}", "status": "broadcast", "amount_zatoshis": 20_000} for index in range(count)}}
        verify_result = _measure(lambda: verify_journal(conn, record_types=("PAYMENT",), live_records=live), iterations=10, repeats=3)
        # Overhead of one append (in a transaction) beyond the raw journal insert.
        write_counter = {"value": 0}

        def append_one() -> Any:
            write_counter["value"] += 1
            conn.execute("BEGIN IMMEDIATE")
            append_record_version(conn, "PAYMENT", "bench_write", {"n": write_counter["value"]}, now=NOW + 10_000 + write_counter["value"])
            conn.execute("COMMIT")

        write_result = _measure(append_one, iterations=300, repeats=1)
        conn.close()
        return {
            "verify_journal_600_versions_300_records": {**verify_result, "journal_entries": count * 2, "records_checked": count},
            "append_integrity_version_single_transaction": write_result,
        }


def _bench_sqlite_contention() -> dict[str, Any]:
    workers = 8
    per_worker = 15
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-contention-") as temp:
        path = Path(temp) / "journal.sqlite3"
        setup = sqlite3.connect(str(path), isolation_level=None)
        setup.executescript(RECORD_INTEGRITY_SCHEMA)
        setup.close()
        barrier = threading.Barrier(workers)
        errors: list[str] = []
        lock = threading.Lock()

        def worker(index: int) -> None:
            conn = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                barrier.wait(timeout=15)
                for iteration in range(per_worker):
                    conn.execute("BEGIN IMMEDIATE")
                    append_record_version(
                        conn, "BUDGET_RESERVATION", f"pd_{index}_{iteration}",
                        {"decision_id": f"pd_{index}_{iteration}", "status": "reserved", "amount_zatoshis": 20_000},
                        now=NOW + index * 100 + iteration,
                    )
                    conn.execute("COMMIT")
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                conn.close()

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(workers)]
        started = time.perf_counter()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        elapsed = time.perf_counter() - started
        alive = [thread for thread in threads if thread.is_alive()]
        conn = sqlite3.connect(str(path), isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            entries = conn.execute("SELECT COUNT(*) FROM record_integrity_journal").fetchone()[0]
            report = verify_journal(conn, record_types=("BUDGET_RESERVATION",))
        finally:
            conn.close()
        total_ops = workers * per_worker
        return {
            "workers": workers,
            "operations_per_worker": per_worker,
            "total_operations": total_ops,
            "wall_seconds": round(elapsed, 6),
            "ops_per_second": round(total_ops / elapsed, 2) if elapsed > 0 else None,
            "mean_ms_per_committed_operation": round((elapsed / total_ops) * 1000.0, 4),
            "errors": errors,
            "hung_threads": len(alive),
            "journal_entries": entries,
            "chain_valid": report.valid,
        }


def _bench_startup_verification() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-startup-") as temp:
        root = Path(temp)
        policy_path = root / "policy.sqlite3"
        store = PolicyStore(policy_path)
        store.add_policy(TreasuryPolicy(), now=NOW)
        payments_path = root / "payments.sqlite3"
        PaymentStore(payments_path)
        open_policy = _measure(lambda: PolicyStore(policy_path), iterations=40, repeats=3)
        open_payments = _measure(lambda: PaymentStore(payments_path), iterations=40, repeats=3)
        from .fraud_store import FraudStore
        from .invoice_store import InvoiceStore

        fraud_path = root / "fraud.sqlite3"
        FraudStore(fraud_path)
        invoice_path = root / "invoice.sqlite3"
        InvoiceStore(invoice_path)
        open_fraud = _measure(lambda: FraudStore(fraud_path), iterations=40, repeats=3)
        open_invoice = _measure(lambda: InvoiceStore(invoice_path), iterations=40, repeats=3)
        return {
            "policy_store_open_with_schema_trigger_verification": open_policy,
            "payments_store_open": open_payments,
            "fraud_store_open_with_verification": open_fraud,
            "invoice_store_open": open_invoice,
        }




# ---------------------------------------------------------------------------
# Milestone 009 benchmarks: hardened gates, startup, scheduler, recovery, remote
# ---------------------------------------------------------------------------


def _bench_trust_gate_overhead() -> dict[str, Any]:
    from .trust_recovery import TrustGate, TrustStateManager

    with tempfile.TemporaryDirectory(prefix="cipherus-bench-gate-") as temp:
        manager = TrustStateManager(Path(temp) / "trust_state.sqlite3")
        plain_gate = TrustGate(manager)
        fresh_gate = TrustGate(manager)
        fresh_gate.set_freshness_check(lambda: {"fresh": True, "degraded": False, "reasons": []})
        plain = _measure(lambda: plain_gate.require("payment.execute"), iterations=2000, repeats=3)
        with_freshness = _measure(lambda: fresh_gate.require("payment.execute"), iterations=2000, repeats=3)
        return {
            "trust_gate_require_normal": plain,
            "trust_gate_require_normal_with_freshness_check": with_freshness,
            "freshness_check_overhead_ms": round(with_freshness["mean_ms_per_operation"] - plain["mean_ms_per_operation"], 6),
        }


def _minimal_hardened_environment(root: Path, now: int = NOW + 100):
    from .policy_store import PolicyStore
    from .trust_anchor import collect_local_state, create_checkpoint_from_local_state
    from .trust_anchor_provider import DeterministicFakeAnchorProvider
    from .trust_recovery import TrustStateManager

    root.mkdir(parents=True, exist_ok=True)
    policy_path = root / "policy.sqlite3"
    payments_path = root / "payments.sqlite3"
    store = PolicyStore(policy_path)
    store.add_policy(TreasuryPolicy(), now=NOW)
    PaymentStore(payments_path)
    provider = DeterministicFakeAnchorProvider(
        application_id=BENCH_APP_ID, network=BENCH_NETWORK, anchor_id="bench-hardened-fake",
        private_key=BENCH_ANCHOR_KEY, clock=lambda: now, independent=True, immutable_storage=True,
        retention_verified=True,
    )
    paths = {"policy": policy_path, "payments": payments_path}
    state = collect_local_state(policy_db=policy_path, key_db=None, store_paths=paths)
    create_checkpoint_from_local_state(provider, state, created_at=now, application_id=BENCH_APP_ID, network=BENCH_NETWORK)
    return root, paths, policy_path, provider, state


def _bench_hardened_startup() -> dict[str, Any]:
    from .security_runtime import SecurityProfileConfig, start_security_runtime
    from .trust_recovery import TrustStateManager

    with tempfile.TemporaryDirectory(prefix="cipherus-bench-hardened-") as temp:
        root, paths, policy_path, provider, _state = _minimal_hardened_environment(Path(temp))
        counter = {"value": 0}

        def startup_once() -> Any:
            counter["value"] += 1
            state_db = root / f"trust_state_{counter['value']}.sqlite3"
            manager = TrustStateManager(state_db)
            config = SecurityProfileConfig(
                profile="security_hardened", application_id=BENCH_APP_ID, network=BENCH_NETWORK,
                anchor_id="bench-hardened-fake", recovery_db=str(state_db),
            )
            runtime = start_security_runtime(
                config, provider=provider, state_paths=paths, policy_db=policy_path,
                recovery_manager=manager, now=NOW + 100, activate=False,
            )
            assert runtime.hardened is True
            deactivate = runtime.gate is not None
            return runtime

        result = _measure(startup_once, iterations=20, repeats=1)
        return {"hardened_startup_verification": result}


def _bench_scheduler_overhead() -> dict[str, Any]:
    from .checkpoint_scheduler import CheckpointScheduler, SchedulerConfig
    from .trust_anchor import collect_local_state, verify_local_records
    from .trust_anchor_provider import DeterministicFakeAnchorProvider

    with tempfile.TemporaryDirectory(prefix="cipherus-bench-scheduler-") as temp:
        root = Path(temp)
        env_root, paths, policy_path, _provider0, _state = _minimal_hardened_environment(root / "env")
        provider = DeterministicFakeAnchorProvider(
            application_id=BENCH_APP_ID, network=BENCH_NETWORK, anchor_id="bench-scheduler",
            private_key=BENCH_ANCHOR_KEY, clock=lambda: NOW + 100,
        )
        existing = {name: path for name, path in paths.items() if path.exists()}
        scheduler = CheckpointScheduler(
            provider=provider,
            state_provider=lambda: collect_local_state(policy_db=policy_path, key_db=None, store_paths=paths),
            state_db_path=root / "scheduler_state.sqlite3",
            config=SchedulerConfig(interval_seconds=60, retry_base_seconds=5, retry_max_seconds=30, lock_lease_seconds=30, max_checkpoint_age_seconds=3600, max_time_since_publication_seconds=3600, max_verification_age_seconds=3600, max_consecutive_publication_failures=3),
            application_id=BENCH_APP_ID, network=BENCH_NETWORK,
            record_verifier=lambda: verify_local_records(existing, key_db=None),
            clock=lambda: NOW + 100, sleep=lambda _s: None,
        )
        first = scheduler.run_once(now=NOW + 100, force=True)
        assert first["ok"] is True
        cycle_counter = {"value": 0}

        def verify_cycle() -> Any:
            cycle_counter["value"] += 1
            return scheduler.run_once(now=NOW + 100, force=True, publish=False)

        result = _measure(verify_cycle, iterations=20, repeats=1)
        return {"scheduler_verify_cycle_no_publish": result}


def _bench_recovery_verification() -> dict[str, Any]:
    from .trust_recovery import TrustStateManager

    with tempfile.TemporaryDirectory(prefix="cipherus-bench-recovery-") as temp:
        manager = TrustStateManager(Path(temp) / "trust_state.sqlite3")
        cp = "cp_" + "a" * 24
        now = NOW
        for _ in range(25):
            now += 1
            manager.degrade("admin-primary", "bench degrade", now=now)
            now += 1
            manager.begin_recovery("admin-primary", "bench begin", checkpoint_id=cp, now=now)
            now += 1
            manager.complete_recovery("admin-primary", "bench complete", verification_outcome="TRUSTED", checkpoint_id=cp, now=now)
            now += 1
            manager.resume("admin-primary", "bench resume", now=now)
        events = manager.verify_events()
        assert events["valid"] is True and events["event_count"] == 100
        result = _measure(lambda: manager.verify_events(), iterations=100, repeats=3)
        result["event_count"] = events["event_count"]
        return {"verify_100_recovery_events": result}


def _bench_kms_registry_integrity() -> dict[str, Any]:
    from .key_store import KeyStore

    with tempfile.TemporaryDirectory(prefix="cipherus-bench-kms-integrity-") as temp:
        store = KeyStore(Path(temp) / "kms.sqlite3")
        now = NOW
        store.ensure_provider("bench-provider", "local_software", "software_encrypted_local", {"hardware_backed": False}, now=now)
        with store.atomic() as conn:
            for index in range(50):
                identity_id = f"bench-id-{index:03d}"
                store.insert_identity_conn(conn, identity_id=identity_id, display_name=identity_id, status="ACTIVE", notes=None, created_by="bench", created_at=now + index)
                store.insert_role_assignment_conn(conn, identity_id=identity_id, role="treasury", granted_by="bench", reason="bench", assigned_at=now + index)
                store.insert_key_conn(
                    conn, key_id=f"bench-key-{index:03d}", identity_id=identity_id, provider_id="bench-provider",
                    provider_type="local_software", security_level="software_encrypted_local", algorithm="Ed25519",
                    public_key="A" * 43 + f"{index:03d}", purpose="approval", status="ACTIVE", created_at=now + index, activated_at=now + index,
                )
        report = store.verify_integrity()
        assert report.valid is True
        result = _measure(lambda: store.verify_integrity(), iterations=20, repeats=3)
        result["records_checked"] = report.records_checked
        result["journal_entries"] = report.journal_entries
        return {"verify_kms_registry_51_records": result}


def _bench_remote_provider_publish() -> dict[str, Any]:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading as _threading

    from .remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
    from .trust_checkpoint import public_key_b64_for_private, verify_checkpoint as _verify, verify_checkpoint_chain

    public_b64 = public_key_b64_for_private(BENCH_ANCHOR_KEY)
    token = "bench-loopback-stub-token-not-real"
    store: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    lock = _threading.Lock()
    counter = {"requests": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            counter["requests"] += 1
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, {"error": "unauthorized"}); return
            path = self.path.split("?", 1)[0]
            if path == "/v1/health":
                self._send(200, {"healthy": True})
            elif path == "/v1/anchor":
                self._send(200, {"provider_type": "remote_http_loopback_stub", "provider_identity": "bench-remote", "application_id": BENCH_APP_ID, "network": BENCH_NETWORK, "anchor_id": "bench-remote", "public_key": public_b64, "independent_trust_anchor": True, "immutable_storage": True, "retention_verified": True, "rollback_protected": True})
            elif path == "/v1/checkpoints/latest":
                with lock:
                    if not order:
                        self._send(404, {"error": "not_found"})
                    else:
                        self._send(200, store[order[-1]])
            elif path == "/v1/checkpoints":
                with lock:
                    self._send(200, {"checkpoints": [store[cid] for cid in order]})
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            counter["requests"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, {"error": "unauthorized"}); return
            checkpoint = json.loads(raw.decode("utf-8"))
            verification = _verify(checkpoint, public_key_b64=public_b64, expected_application_id=BENCH_APP_ID, expected_network=BENCH_NETWORK)
            if not verification.valid:
                self._send(400, {"error": verification.code}); return
            with lock:
                latest = store[order[-1]] if order else None
                if latest is not None and (checkpoint["sequence"] != latest["sequence"] + 1 or checkpoint["previous_checkpoint_hash"] != latest["checkpoint_hash"]):
                    self._send(409, {"error": "conflict"}); return
                store[checkpoint["checkpoint_id"]] = checkpoint
                order.append(checkpoint["checkpoint_id"])
            self._send(201, checkpoint)

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            return

    server = Quiet(("127.0.0.1", 0), Handler)
    thread = _threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        config = RemoteAnchorConfig(base_url=base_url, provider_id="bench-remote", token=token, timeout_seconds=5.0, max_retries=1, retry_backoff_seconds=0.01, expected_public_key_b64=public_b64)
        provider = HttpTrustAnchorProvider(config, application_id=BENCH_APP_ID, network=BENCH_NETWORK, anchor_id="bench-remote", private_key=BENCH_ANCHOR_KEY)
        count = 15
        fields_base = {
            "application_id": BENCH_APP_ID, "network": BENCH_NETWORK, "anchor_id": "bench-remote",
            "audit_event_count": 100, "audit_head_hash": "a" * 64, "treasury_policy_id": "cipherus-treasury",
            "treasury_policy_version": 1, "treasury_policy_hash": "b" * 64,
            "journal_heads": {"payments": {"count": 10, "head_hash": "c" * 64}},
        }
        index = {"value": 0}

        def publish_one() -> Any:
            value = index["value"]
            index["value"] += 1
            return provider.publish_checkpoint({**fields_base, "created_at": NOW + 100 + value})

        result = _measure(publish_one, iterations=count, repeats=1)
        result["checkpoints_published"] = index["value"]
        result["http_requests"] = counter["requests"]
        result["chain_valid"] = verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=public_b64, expected_application_id=BENCH_APP_ID, expected_network=BENCH_NETWORK).valid
        return {"remote_http_publish_loopback_stub": result}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)




# ---------------------------------------------------------------------------
# Milestone 010 benchmarks: independent verifier, alerts, restore, restart
# ---------------------------------------------------------------------------


def _bench_independent_verification_loopback() -> dict[str, Any]:
    from .independent_verifier import PinnedVerifierConfig, verify_remote
    from .remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
    from .trust_checkpoint import create_signed_checkpoint, public_key_b64_for_private

    public_b64 = public_key_b64_for_private(BENCH_ANCHOR_KEY)
    token = "bench-verifier-loopback-token-not-real"
    checkpoints: list[dict[str, Any]] = []
    previous = ZERO_HASH
    for index in range(5):
        cp = create_signed_checkpoint(
            {
                "application_id": BENCH_APP_ID, "network": BENCH_NETWORK, "anchor_id": "bench-verifier",
                "created_at": NOW + 100 + index, "audit_event_count": 10 + index, "audit_head_hash": "a" * 64,
                "treasury_policy_id": "cipherus-treasury", "treasury_policy_version": 1, "treasury_policy_hash": "b" * 64,
                "journal_heads": {"payments": {"count": index + 1, "head_hash": "c" * 64}},
            },
            BENCH_ANCHOR_KEY, sequence=index + 1, previous_checkpoint_hash=previous,
        )
        checkpoints.append(cp)
        previous = cp["checkpoint_hash"]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        requests_served = 0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            Handler.requests_served += 1
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, {"error": "unauthorized"}); return
            path = self.path.split("?", 1)[0]
            if path == "/v1/anchor":
                self._send(200, {
                    "provider_type": "remote_http_loopback_stub", "provider_identity": "bench-verifier",
                    "application_id": BENCH_APP_ID, "network": BENCH_NETWORK, "anchor_id": "bench-verifier",
                    "public_key": public_b64, "independent_trust_anchor": True, "immutable_storage": True,
                    "retention_verified": True, "rollback_protected": True,
                })
            elif path == "/v1/health":
                self._send(200, {"healthy": True})
            elif path == "/v1/checkpoints/latest":
                self._send(200, checkpoints[-1])
            elif path == "/v1/checkpoints":
                self._send(200, {"checkpoints": checkpoints})
            else:
                self._send(404, {"error": "not_found"})

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            return

    server = Quiet(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        # PinnedVerifierConfig reads bearer tokens from a token file (or env var).
        with tempfile.TemporaryDirectory(prefix="cipherus-bench-verifier-") as temp:
            token_file = Path(temp) / "token.txt"
            token_file.write_text(token + "\n", encoding="utf-8")
            verifier_config = PinnedVerifierConfig.from_mapping({
                "provider_url": base_url, "provider_id": "bench-verifier", "expected_public_key_b64": public_b64,
                "application_id": BENCH_APP_ID, "network": BENCH_NETWORK, "anchor_id": "bench-verifier",
                "token_file": str(token_file), "timeout_seconds": 5.0, "max_retries": 0, "retry_backoff_seconds": 0.01,
                "max_checkpoint_age_seconds": 36000,
            })
            verify_result = verify_remote(verifier_config, now=NOW + 200)
            verify_bench = _measure(lambda: verify_remote(verifier_config, now=NOW + 200), iterations=15, repeats=2)
            retrieve_provider = HttpTrustAnchorProvider(
                RemoteAnchorConfig(base_url=base_url, provider_id="bench-verifier", token=token, timeout_seconds=5.0, max_retries=0, retry_backoff_seconds=0.01, expected_public_key_b64=public_b64),
                application_id=BENCH_APP_ID, network=BENCH_NETWORK, anchor_id="bench-verifier",
            )
            retrieve_bench = _measure(lambda: retrieve_provider.get_latest_checkpoint(), iterations=30, repeats=2)
            return {
                "independent_verifier_remote_loopback": {**verify_bench, "chain_valid": verify_result["ok"], "outcome": verify_result["outcome"]},
                "checkpoint_retrieval_latest_loopback": retrieve_bench,
                "http_requests_served": Handler.requests_served,
                "note": "Loopback HTTP stub only; NOT real external network or real independent provider latency.",
            }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _bench_alert_delivery_loopback() -> dict[str, Any]:
    from .alerts import AlertConfig, AlertManager, WebhookAlertProvider

    received = {"count": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            received["count"] += 1
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            return

    server = Quiet(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/alerts"
        with tempfile.TemporaryDirectory(prefix="cipherus-bench-alerts-") as temp:
            provider = WebhookAlertProvider(url, token="bench-webhook-loopback-token-not-real", allow_loopback_http=True, timeout_seconds=5.0)
            manager = AlertManager(
                Path(temp) / "alerts.sqlite3", provider,
                config=AlertConfig(dedup_window_seconds=1, storm_window_seconds=1, max_per_type_in_storm_window=100000, max_attempts=1, retry_base_seconds=0, retry_max_seconds=0),
                clock=lambda: NOW, sleep=lambda _s: None,
            )
            counter = {"value": 0}

            def emit_one() -> Any:
                counter["value"] += 1
                return manager.emit("stale_checkpoint", subject_id=f"subject-{counter['value']}", now=NOW + counter["value"], details={"sequence": counter["value"]})

            result = _measure(emit_one, iterations=25, repeats=1)
            final = emit_one()
            return {
                "alert_delivery_webhook_loopback_including_local_store": {**result, "delivered_events": received["count"], "final_status": final.get("delivery_status")},
                "note": "Loopback webhook receiver + local SQLite alert store; not external alerting deployment.",
            }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _bench_restore_verification() -> dict[str, Any]:
    from .backup_restore import create_backup, extract_backup, validate_backup, validate_restored_state
    from .checkpoint_scheduler import CheckpointScheduler, SchedulerConfig
    from .fraud_store import FraudStore
    from .invoice_store import InvoiceStore
    from .key_store import KeyStore
    from .trust_anchor import collect_local_state, create_checkpoint_from_local_state
    from .trust_anchor_provider import DeterministicFakeAnchorProvider
    from .trust_config import TrustConfigStore
    from .trust_recovery import TrustStateManager

    with tempfile.TemporaryDirectory(prefix="cipherus-bench-restore-") as temp:
        root = Path(temp)
        now = NOW + 100
        policy_db = root / "policy.sqlite3"
        payments_db = root / "payments.sqlite3"
        invoice_db = root / "invoice.sqlite3"
        fraud_db = root / "fraud.sqlite3"
        keys_db = root / "keys.sqlite3"
        recovery_db = root / "trust_state.sqlite3"
        config_db = root / "trust_config.sqlite3"
        scheduler_db = root / "scheduler.sqlite3"
        PolicyStore(policy_db).add_policy(TreasuryPolicy(), now=NOW)
        PaymentStore(payments_db)
        InvoiceStore(invoice_db)
        FraudStore(fraud_db)
        KeyStore(keys_db)
        manager = TrustStateManager(recovery_db)
        store = TrustConfigStore(config_db)
        store.set_config({"profile": "security_hardened", "application_id": BENCH_APP_ID, "network": BENCH_NETWORK, "anchor_id": "bench-restore"}, actor="bench", reason="bench restore config", now=now)
        provider = DeterministicFakeAnchorProvider(
            application_id=BENCH_APP_ID, network=BENCH_NETWORK, anchor_id="bench-restore", private_key=BENCH_ANCHOR_KEY,
            clock=lambda: now, independent=True, immutable_storage=True, retention_verified=True,
        )
        state_paths = {"policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db, "keys": keys_db}
        state = collect_local_state(policy_db=policy_db, key_db=keys_db, store_paths=state_paths)
        create_checkpoint_from_local_state(provider, state, created_at=now, application_id=BENCH_APP_ID, network=BENCH_NETWORK)
        CheckpointScheduler(
            provider=provider, state_provider=lambda: state, state_db_path=scheduler_db,
            config=SchedulerConfig(), application_id=BENCH_APP_ID, network=BENCH_NETWORK, manager=manager, clock=lambda: now,
        )
        databases = {
            "policy": policy_db, "payments": payments_db, "invoice": invoice_db, "fraud": fraud_db,
            "keys": keys_db, "trust_recovery": recovery_db, "trust_config": config_db, "scheduler": scheduler_db,
        }
        backup_dir = root / "backup"
        create_started = time.perf_counter()
        manifest = create_backup(backup_dir, databases, provider=provider, now=now)
        create_seconds = time.perf_counter() - create_started
        validate_bench = _measure(lambda: validate_backup(backup_dir), iterations=5, repeats=2)
        restored_dir = root / "restored"
        extracted = extract_backup(backup_dir, restored_dir)
        validation = validate_restored_state(extracted, manifest, provider=provider, expected_application_id=BENCH_APP_ID, expected_network=BENCH_NETWORK, now=now)
        verify_bench = _measure(lambda: validate_restored_state(extracted, manifest, provider=provider, expected_application_id=BENCH_APP_ID, expected_network=BENCH_NETWORK, now=now), iterations=5, repeats=1)
        return {
            "backup_create_8_sqlite_dbs_once": {"seconds": round(create_seconds, 6)},
            "backup_manifest_validation_8_sqlite_dbs": validate_bench,
            "restore_full_validation_integrity_anchor_state": {**verify_bench, "valid": validation["valid"], "consistent_with_external_anchor": validation["consistent_with_external_anchor"]},
            "note": "Temporary minimal stores + fake anchor; measures local backup/restore validation cost, not external storage transfer.",
        }


def _bench_reconciliation_after_restart() -> dict[str, Any]:
    from .infrastructure_lab import LabBackend

    count = 20
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-restart-") as temp:
        root = Path(temp)
        wallet = LabBackend()
        stack = DemoStack(root, wallet=wallet, name="restart")
        intents = [stack.intent(invoice_id=f"INV-BENCH-RESTART-{index:04d}", ttl=86_400) for index in range(count)]
        payments_db = root / "restart-payments.sqlite3"
        policy_db = root / "restart.sqlite3"
        for intent in intents:
            stack.approve(intent, now=NOW + 1)
            stack.orchestrator.execute(intent, now=NOW + 2)
        index = {"value": 0}

        def restart_and_reconcile() -> Any:
            intent = intents[index["value"]]
            index["value"] += 1
            engine = PolicyEngine(PolicyStore(policy_db), clock=lambda: NOW)
            orchestrator = PaymentOrchestrator(
                wallet, PaymentStore(payments_db), policy_engine=engine, min_confirmations=1,
                confirm_timeout_seconds=120, poll_interval_seconds=10, clock=lambda: NOW, sleep=lambda _s: None,
            )
            return orchestrator.reconcile(intent["intent_id"], now=NOW + 3)

        result = _measure(restart_and_reconcile, iterations=count, repeats=1)
        return {"reopen_stores_and_reconcile_after_restart_per_payment": result}



def _bench_deployment_readiness() -> dict[str, Any]:
    from .deployment_profile import DEPLOYMENT_EVIDENCE_SCHEMA, compute_readiness_statuses, load_deployment_evidence

    evidence = {
        "evidence_schema": DEPLOYMENT_EVIDENCE_SCHEMA, "generated_at": NOW, "milestone": "M011",
        "external_anchor_deployed": False, "external_anchor_immutable": False, "independent_verification_passed": False,
        "external_alerting_deployed": False, "external_alert_delivery_verified": False,
        "persistent_supervisor_installed": False, "external_rollback_drill_passed": False,
        "hardware_backed_kms": False, "blocked": ["m011_external_infrastructure_blocked"], "secrets_included": False,
    }
    with tempfile.TemporaryDirectory(prefix="cipherus-bench-readiness-") as temp:
        path = Path(temp) / "deployment-readiness.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        loaded = load_deployment_evidence(path)
        status = compute_readiness_statuses(loaded)
        compute_bench = _measure(lambda: compute_readiness_statuses(loaded), iterations=1000, repeats=3)
        load_bench = _measure(lambda: load_deployment_evidence(path), iterations=200, repeats=2)
        return {
            "compute_readiness_from_validated_evidence": compute_bench,
            "load_validate_evidence_json": load_bench,
            "milestone_status": status["milestone_status"],
            "hardware_backed_kms": status["hardware_backed_kms"],
            "note": "Local evidence JSON validation/status derivation only; not an external deployment.",
        }

def run_benchmarks() -> dict[str, Any]:
    sections: dict[str, Any] = {}
    for name, func in (
        ("backend_rpc", _bench_backend_rpc),
        ("transaction_reconciliation", _bench_reconciliation),
        ("trust_checkpoint", _bench_checkpoints),
        ("record_integrity", _bench_record_integrity),
        ("sqlite_contention", _bench_sqlite_contention),
        ("startup_verification", _bench_startup_verification),
        ("trust_gate_overhead", _bench_trust_gate_overhead),
        ("hardened_startup", _bench_hardened_startup),
        ("scheduler_overhead", _bench_scheduler_overhead),
        ("recovery_verification", _bench_recovery_verification),
        ("kms_registry_integrity", _bench_kms_registry_integrity),
        ("remote_provider_publication", _bench_remote_provider_publish),
        ("independent_verification", _bench_independent_verification_loopback),
        ("alert_delivery", _bench_alert_delivery_loopback),
        ("restore_verification", _bench_restore_verification),
        ("reconciliation_after_restart", _bench_reconciliation_after_restart),
        ("deployment_readiness", _bench_deployment_readiness),
    ):
        sections[name] = func()
    return {
        "ok": True,
        "benchmark": "infrastructure-trust-integrity-m011",
        "environment": {
            "python": sys.version.split()[0],
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "sqlite": sqlite3.sqlite_version,
        },
        "notes": [
            "Local synthetic benchmark; backend measurements use a loopback HTTP JSON-RPC stub, not real Zcash testnet/mainnet.",
            "Checkpoint/record benchmarks use temporary local files; SQLite writes include local filesystem durability behavior.",
            "Local development trust-anchor performance is not a measure of an external hardware-backed or independently administered service.",
            "M010 independent verification/alert/retrieval measurements use loopback HTTP stubs only; they are not real external network or independent-provider latencies.",
            "Restore verification uses temporary minimal local stores and a deterministic fake anchor; it measures local validation cost, not external storage transfer.",
            "M011 deployment readiness benchmark measures local evidence JSON validation/status derivation only; it is not an external deployment.",
            "All results are measured at run time; timings are not production capacity guarantees.",
        ],
        "results": sections,
    }


def main() -> int:
    print(json.dumps(run_benchmarks(), indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
