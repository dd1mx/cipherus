"""Local development trust-anchor provider (Milestone 008).

WARNING: this provider stores checkpoints and its development signing key in a
local directory on the same host as the databases. It is useful for
deterministic tests, demos and establishing the checkpoint format/chain logic,
but it is **not an independent trust anchor**: an attacker who can write both
the database and this directory can roll back or replace both. Production
rollback protection requires an independently administered external provider
implementing ``TrustAnchorProvider``.
"""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .trust_anchor_provider import AnchorCapabilities, TrustAnchorError, TrustAnchorProvider
from .trust_checkpoint import (
    CheckpointVerification,
    TrustCheckpointError,
    ZERO_HASH,
    create_signed_checkpoint,
    public_key_b64_for_private,
    verify_checkpoint as verify_checkpoint_document,
)

LOCAL_PROVIDER_TYPE = "local_development_file_store"
LOCAL_PROVIDER_WARNING = (
    "LOCAL DEVELOPMENT PROVIDER: checkpoints and the development signing key are stored on the same host "
    "as the database. NOT an independent trust anchor and NOT rollback-protected against an attacker "
    "who can rewrite both the database and this directory."
)
_CHECKPOINT_ID_RE = re.compile(r"^cp_[0-9a-f]{24}$")
_locks_guard = threading.Lock()
_path_locks: dict[str, threading.Lock] = {}


def _lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _locks_guard:
        lock = _path_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _path_locks[key] = lock
        return lock


def _atomic_write(path: Path, data: bytes, *, exclusive: bool = False) -> None:
    if exclusive:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return
    temp = path.with_name(path.name + f".tmp-{os.getpid()}-{threading.get_ident()}")
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    deadline = time.monotonic() + 5.0
    while True:
        try:
            os.replace(temp, path)
            return
        except PermissionError:
            # Windows can transiently deny replacement while a reader has the target open.
            if time.monotonic() >= deadline:
                try:
                    temp.unlink()
                except OSError:
                    pass
                raise
            time.sleep(0.01)


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise TrustAnchorError("anchor_corrupted", "development anchor key is malformed")
    try:
        raw = base64.urlsafe_b64decode((value + "=" * (-len(value) % 4)).encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise TrustAnchorError("anchor_corrupted", "development anchor key is malformed") from exc
    if len(raw) != 32:
        raise TrustAnchorError("anchor_corrupted", "development anchor key has the wrong length")
    return raw


class LocalAnchorProvider(TrustAnchorProvider):
    """Deterministic local file-based checkpoint store for development/testing."""

    def __init__(
        self,
        directory: str | Path,
        *,
        application_id: str = "cipherus",
        network: str = "zcash-testnet",
        anchor_id: str = "local-dev-anchor",
        private_key: Any = None,
        clock: Any = None,
    ):
        if not isinstance(application_id, str) or not application_id or len(application_id) > 128:
            raise TrustAnchorError("invalid_config", "application_id must be a non-empty string")
        if not isinstance(network, str) or not network or len(network) > 128:
            raise TrustAnchorError("invalid_config", "network must be a non-empty string")
        if not isinstance(anchor_id, str) or not anchor_id or len(anchor_id) > 128:
            raise TrustAnchorError("invalid_config", "anchor_id must be a non-empty string")
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self._checkpoints_dir = self.directory / "checkpoints"
        self._checkpoints_dir.mkdir(parents=True, exist_ok=True)
        self.application_id = application_id
        self.network = network
        self.anchor_id = anchor_id
        self._clock = clock or time.time
        self._lock = _lock_for(self.directory)
        self._meta_path = self.directory / "anchor.json"
        self._key_path = self.directory / "dev_anchor_key.json"
        self._latest_path = self.directory / "latest.json"
        self._file_lock_path = self.directory / "publish.lock"
        self._init_lock_path = self.directory / "init.lock"
        self._private_key: Ed25519PrivateKey | None = None
        self._public_key_b64: str | None = None
        self._load_or_create_metadata(private_key)

    # -- setup / identity -------------------------------------------------

    def _load_or_create_metadata(self, private_key: Any) -> None:
        with self._lock:
            # Serialize first-time initialization across processes as well as threads.
            deadline = time.monotonic() + 15.0
            lock_fd = None
            while lock_fd is None:
                try:
                    lock_fd = os.open(str(self._init_lock_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    if time.monotonic() >= deadline:
                        raise TrustAnchorError("anchor_busy", "timed out waiting for local anchor initialization lock")
                    time.sleep(0.01)
            try:
                self._load_or_create_metadata_locked(private_key)
            finally:
                try:
                    os.close(lock_fd)
                finally:
                    try:
                        self._init_lock_path.unlink()
                    except FileNotFoundError:
                        pass

    def _load_or_create_metadata_locked(self, private_key: Any) -> None:
            if self._meta_path.exists():
                try:
                    meta = json.loads(self._meta_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise TrustAnchorError("anchor_corrupted", "local anchor metadata is unreadable") from exc
                if not isinstance(meta, dict) or meta.get("provider_type") != LOCAL_PROVIDER_TYPE:
                    raise TrustAnchorError("anchor_corrupted", "local anchor metadata is invalid")
                if (
                    meta.get("application_id") != self.application_id
                    or meta.get("network") != self.network
                    or meta.get("anchor_id") != self.anchor_id
                ):
                    raise TrustAnchorError("anchor_config_mismatch", "existing anchor directory belongs to a different application/network/anchor id")
                stored_public = meta.get("public_key")
                if not isinstance(stored_public, str):
                    raise TrustAnchorError("anchor_corrupted", "anchor metadata is missing its public key")
                if private_key is not None:
                    key = self._coerce_key(private_key)
                    if public_key_b64_for_private(key) != stored_public:
                        raise TrustAnchorError("anchor_key_mismatch", "provided signing key does not match the existing anchor public key")
                else:
                    key = self._load_dev_key()
                    if public_key_b64_for_private(key) != stored_public:
                        raise TrustAnchorError("anchor_key_mismatch", "development anchor key does not match metadata public key")
                self._private_key = key
                self._public_key_b64 = stored_public
                return
            # New directory: create the development signing key and metadata.
            if private_key is not None:
                key = self._coerce_key(private_key)
            else:
                key = Ed25519PrivateKey.generate()
                seed = key.private_bytes_raw() if hasattr(key, "private_bytes_raw") else self._raw_private(key)
                payload = {
                    "warning": LOCAL_PROVIDER_WARNING,
                    "provider_type": LOCAL_PROVIDER_TYPE,
                    "algorithm": "Ed25519",
                    "private_key_b64": _b64e(seed),
                }
                _atomic_write(self._key_path, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"), exclusive=True)
            public_b64 = public_key_b64_for_private(key)
            meta = {
                "provider_type": LOCAL_PROVIDER_TYPE,
                "description": LOCAL_PROVIDER_WARNING,
                "application_id": self.application_id,
                "network": self.network,
                "anchor_id": self.anchor_id,
                "public_key": public_b64,
                "security_level": "local_development_only",
                "independent_trust_anchor": False,
                "rollback_protected": False,
                "created_at": int(self._clock()),
            }
            _atomic_write(self._meta_path, (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"), exclusive=True)
            self._private_key = key
            self._public_key_b64 = public_b64

    @staticmethod
    def _raw_private(key: Ed25519PrivateKey) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    @classmethod
    def _coerce_key(cls, private_key: Any) -> Ed25519PrivateKey:
        if isinstance(private_key, Ed25519PrivateKey):
            return private_key
        if isinstance(private_key, (bytes, bytearray)) and len(private_key) == 32:
            return Ed25519PrivateKey.from_private_bytes(bytes(private_key))
        raise TrustAnchorError("invalid_signing_key", "signing key must be Ed25519PrivateKey or 32-byte seed")

    def _load_dev_key(self) -> Ed25519PrivateKey:
        try:
            data = json.loads(self._key_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TrustAnchorError("anchor_corrupted", "development anchor key file is missing or unreadable") from exc
        if not isinstance(data, dict) or data.get("provider_type") != LOCAL_PROVIDER_TYPE:
            raise TrustAnchorError("anchor_corrupted", "development anchor key file is invalid")
        return Ed25519PrivateKey.from_private_bytes(_b64d(data.get("private_key_b64")))

    @property
    def anchor_public_key_b64(self) -> str:
        assert self._public_key_b64 is not None
        return self._public_key_b64

    def get_capabilities(self) -> AnchorCapabilities:
        return AnchorCapabilities(
            provider_type=LOCAL_PROVIDER_TYPE,
            description=LOCAL_PROVIDER_WARNING,
            independent_trust_anchor=False,
            immutable_storage=False,
            rollback_protected=False,
            supports_remote_attestation=False,
            supports_append_only_chain=True,
            notes=(
                "NOT an independent trust anchor: stores signed checkpoints as local files; append-only is enforced by file creation and chain checks, not by an independent system.",
                "Development Ed25519 signing key is stored locally in dev_anchor_key.json (owner-only where supported).",
                "Not suitable as the sole protection against rollback of both the database and this directory.",
            ),
        )

    def metadata(self) -> dict[str, Any]:
        try:
            return json.loads(self._meta_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TrustAnchorError("anchor_corrupted", "anchor metadata is unreadable") from exc

    # -- storage ----------------------------------------------------------

    def _checkpoint_path(self, checkpoint_id: str) -> Path:
        if not isinstance(checkpoint_id, str) or not _CHECKPOINT_ID_RE.fullmatch(checkpoint_id):
            raise TrustAnchorError("invalid_checkpoint_id", "checkpoint_id must look like cp_<24 lowercase hex>")
        return self._checkpoints_dir / f"{checkpoint_id}.json"

    def _read_json_with_retry(self, path: Path) -> Any:
        deadline = time.monotonic() + 5.0
        while True:
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

    def _read_checkpoint_file(self, path: Path) -> dict[str, Any]:
        try:
            data = self._read_json_with_retry(path)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TrustAnchorError("anchor_corrupted", f"checkpoint file {path.name} is unreadable") from exc
        if not isinstance(data, dict):
            raise TrustAnchorError("anchor_corrupted", f"checkpoint file {path.name} is not an object")
        return data

    def _read_latest_pointer(self) -> dict[str, Any] | None:
        if not self._latest_path.exists():
            return None
        try:
            pointer = self._read_json_with_retry(self._latest_path)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TrustAnchorError("anchor_corrupted", "latest checkpoint pointer is unreadable") from exc
        if not isinstance(pointer, dict) or not isinstance(pointer.get("checkpoint_id"), str):
            raise TrustAnchorError("anchor_corrupted", "latest checkpoint pointer is invalid")
        return pointer

    def retrieve_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        path = self._checkpoint_path(checkpoint_id)
        if not path.exists():
            return None
        return self._read_checkpoint_file(path)

    def get_latest_checkpoint(self) -> dict[str, Any] | None:
        pointer = self._read_latest_pointer()
        if pointer is None:
            return None
        checkpoint = self.retrieve_checkpoint(pointer["checkpoint_id"])
        if checkpoint is None:
            raise TrustAnchorError("anchor_corrupted", "latest checkpoint pointer references a missing checkpoint")
        return checkpoint

    def list_checkpoints(self) -> list[dict[str, Any]]:
        items = [self._read_checkpoint_file(path) for path in sorted(self._checkpoints_dir.glob("cp_*.json"))]
        def sort_key(item: Mapping[str, Any]) -> tuple[int, str]:
            seq = item.get("sequence")
            return (seq if type(seq) is int else -1, str(item.get("checkpoint_id", "")))
        return sorted(items, key=sort_key)

    def verify_checkpoint(
        self,
        checkpoint: Mapping[str, Any],
        *,
        public_key_b64: str | None = None,
        expected_application_id: str | None = None,
        expected_network: str | None = None,
    ) -> CheckpointVerification:
        return verify_checkpoint_document(
            checkpoint,
            public_key_b64=public_key_b64 if public_key_b64 is not None else self.anchor_public_key_b64,
            expected_application_id=expected_application_id if expected_application_id is not None else self.application_id,
            expected_network=expected_network if expected_network is not None else self.network,
        )

    # -- publish ----------------------------------------------------------

    def _acquire_file_lock(self, timeout_seconds: float = 15.0) -> int:
        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                return os.open(str(self._file_lock_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise TrustAnchorError("anchor_busy", "timed out waiting for the local anchor publish lock")
                time.sleep(0.01)

    def _release_file_lock(self, fd: int) -> None:
        try:
            os.close(fd)
        finally:
            try:
                self._file_lock_path.unlink()
            except FileNotFoundError:
                pass

    def publish_checkpoint(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(fields, Mapping):
            raise TrustAnchorError("invalid_checkpoint_fields", "checkpoint fields must be a mapping")
        for reserved in ("sequence", "previous_checkpoint_hash", "checkpoint_hash", "checkpoint_id", "authentication", "schema_version"):
            if reserved in fields:
                raise TrustAnchorError("invalid_checkpoint_fields", f"field {reserved!r} is assigned by the provider")
        for name, expected in (("application_id", self.application_id), ("network", self.network), ("anchor_id", self.anchor_id)):
            if name in fields and fields[name] != expected:
                raise TrustAnchorError("anchor_config_mismatch", f"{name} does not match this anchor provider")
        payload_fields = dict(fields)
        payload_fields.setdefault("application_id", self.application_id)
        payload_fields.setdefault("network", self.network)
        payload_fields.setdefault("anchor_id", self.anchor_id)
        payload_fields.setdefault("created_at", int(self._clock()))
        with self._lock:
            lock_fd = self._acquire_file_lock()
            try:
                latest = self.get_latest_checkpoint()
                if latest is None:
                    sequence = 1
                    previous_hash = ZERO_HASH
                else:
                    verification = self.verify_checkpoint(latest)
                    if not verification.valid:
                        raise TrustAnchorError("anchor_corrupted", f"latest checkpoint failed verification: {verification.message}")
                    sequence = int(latest["sequence"]) + 1
                    previous_hash = latest["checkpoint_hash"]
                    if int(payload_fields["created_at"]) < int(latest["created_at"]):
                        raise TrustAnchorError("timestamp_regression", "new checkpoint timestamp is older than the latest checkpoint")
                try:
                    checkpoint = create_signed_checkpoint(
                        payload_fields, self._private_key, sequence=sequence, previous_checkpoint_hash=previous_hash
                    )
                except TrustCheckpointError as exc:
                    raise TrustAnchorError(exc.code, exc.message) from exc
                verification = self.verify_checkpoint(checkpoint)
                if not verification.valid:
                    raise TrustAnchorError("verification_failed", f"new checkpoint failed self-verification: {verification.message}")
                path = self._checkpoint_path(checkpoint["checkpoint_id"])
                data = (json.dumps(checkpoint, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
                try:
                    _atomic_write(path, data, exclusive=True)
                except FileExistsError as exc:
                    raise TrustAnchorError("checkpoint_exists", "checkpoint id already exists") from exc
                pointer = {
                    "checkpoint_id": checkpoint["checkpoint_id"],
                    "sequence": checkpoint["sequence"],
                    "checkpoint_hash": checkpoint["checkpoint_hash"],
                }
                _atomic_write(self._latest_path, (json.dumps(pointer, indent=2, sort_keys=True) + "\n").encode("utf-8"))
                return checkpoint
            finally:
                self._release_file_lock(lock_fd)
