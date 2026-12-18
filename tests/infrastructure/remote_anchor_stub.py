"""Loopback HTTP stub implementing the remote trust-anchor protocol for deterministic tests.

This is a test double only; it does NOT make a remote provider an independently
administered external anchor.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cipherus.trust_checkpoint import verify_checkpoint


class RemoteAnchorStub:
    def __init__(
        self,
        *,
        public_key_b64: str,
        token: str = "stub-bearer-token-not-a-real-secret",
        provider_id: str = "remote-stub",
        application_id: str = "cipherus",
        network: str = "zcash-testnet",
        anchor_id: str = "remote-anchor",
        independent: bool = True,
        immutable: bool = True,
        retention_verified: bool = True,
        rollback_protected: bool = True,
    ):
        self.public_key_b64 = public_key_b64
        self.token = token
        self.provider_id = provider_id
        self.application_id = application_id
        self.network = network
        self.anchor_id = anchor_id
        self.independent = independent
        self.immutable = immutable
        self.retention_verified = retention_verified
        self.rollback_protected = rollback_protected
        self.checkpoints: dict[str, dict[str, Any]] = {}
        self.order: list[str] = []
        self.lock = threading.RLock()
        self.available = True
        self.healthy = True
        self.delay_seconds = 0.0
        self.delay_post_seconds = 0.0
        self.post_barrier: threading.Barrier | None = None
        self.fail_next_get = False
        self.post_count = 0
        self.request_log: list[tuple[str, str, int]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://127.0.0.1:{port}"

    def metadata(self) -> dict[str, Any]:
        return {
            "provider_type": "remote_http_immutable_stub",
            "provider_identity": self.provider_id,
            "application_id": self.application_id,
            "network": self.network,
            "anchor_id": self.anchor_id,
            "public_key": self.public_key_b64,
            "independent_trust_anchor": self.independent,
            "immutable_storage": self.immutable,
            "retention_mode": "object-lock-compliance-mode" if self.immutable else "none",
            "retention_verified": self.retention_verified,
            "rollback_protected": self.rollback_protected,
            "supports_remote_attestation": False,
            "notes": ["Loopback test stub. Not a deployed external service."],
        }

    def latest(self) -> dict[str, Any] | None:
        with self.lock:
            return self.checkpoints[self.order[-1]] if self.order else None

    def insert_checkpoint(self, checkpoint: dict[str, Any], *, enforce_monotonic: bool = True) -> tuple[int, Any]:
        with self.lock:
            if checkpoint["checkpoint_id"] in self.checkpoints:
                existing = self.checkpoints[checkpoint["checkpoint_id"]]
                if existing.get("checkpoint_hash") == checkpoint.get("checkpoint_hash"):
                    return 409, {"error": "checkpoint_already_exists"}
                return 409, {"error": "conflicting_checkpoint_id"}
            if enforce_monotonic:
                latest = self.checkpoints[self.order[-1]] if self.order else None
                if latest is None:
                    if checkpoint.get("sequence") != 1 or checkpoint.get("previous_checkpoint_hash") != "0" * 64:
                        return 409, {"error": "non_initial_sequence"}
                else:
                    if checkpoint.get("sequence") != int(latest["sequence"]) + 1 or checkpoint.get("previous_checkpoint_hash") != latest["checkpoint_hash"]:
                        return 409, {"error": "sequence_or_previous_hash_conflict"}
            self.checkpoints[checkpoint["checkpoint_id"]] = checkpoint
            self.order.append(checkpoint["checkpoint_id"])
            self.post_count += 1
            return 201, checkpoint

    def start(self) -> "RemoteAnchorStub":
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, payload: Any) -> None:
                body = json.dumps(payload).encode("utf-8") if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    try:
                        self.wfile.write(body)
                    except (ConnectionError, OSError):
                        pass

            def _auth_ok(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {stub.token}"

            def _pre(self) -> bool:
                if stub.delay_seconds:
                    time.sleep(stub.delay_seconds)
                if not stub.available:
                    self._send(503, {"error": "unavailable"})
                    return False
                if not self._auth_ok():
                    self._send(401, {"error": "unauthorized"})
                    return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                if not self._pre():
                    return
                if stub.fail_next_get:
                    stub.fail_next_get = False
                    self._send(503, {"error": "transient"})
                    return
                path = self.path.split("?", 1)[0]
                if path == "/v1/anchor":
                    self._send(200, stub.metadata())
                    return
                if path == "/v1/health":
                    self._send(200 if stub.healthy else 503, {"healthy": stub.healthy})
                    return
                if path == "/v1/checkpoints/latest":
                    latest = stub.latest()
                    if latest is None:
                        self._send(404, {"error": "not_found"})
                    else:
                        self._send(200, latest)
                    return
                if path == "/v1/checkpoints":
                    with stub.lock:
                        items = [stub.checkpoints[cid] for cid in stub.order]
                    self._send(200, {"checkpoints": items})
                    return
                if path.startswith("/v1/checkpoints/"):
                    cid = path.rsplit("/", 1)[-1]
                    checkpoint = stub.checkpoints.get(cid)
                    if checkpoint is None:
                        self._send(404, {"error": "not_found"})
                    else:
                        self._send(200, checkpoint)
                    return
                self._send(404, {"error": "unknown_path"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if stub.delay_post_seconds:
                    time.sleep(stub.delay_post_seconds)
                if not self._pre():
                    return
                if self.path.split("?", 1)[0] != "/v1/checkpoints":
                    self._send(404, {"error": "unknown_path"})
                    return
                try:
                    checkpoint = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._send(400, {"error": "invalid_json"})
                    return
                verification = verify_checkpoint(
                    checkpoint, public_key_b64=stub.public_key_b64,
                    expected_application_id=stub.application_id, expected_network=stub.network,
                )
                if not verification.valid:
                    self._send(400, {"error": verification.code})
                    return
                if stub.post_barrier is not None:
                    try:
                        stub.post_barrier.wait(timeout=10)
                    except threading.BrokenBarrierError:
                        pass
                status, payload = stub.insert_checkpoint(checkpoint)
                self._send(status, payload)

        class QuietServer(ThreadingHTTPServer):
            def handle_error(self, request: Any, client_address: Any) -> None:
                return

        self._server = QuietServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
