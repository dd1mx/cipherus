"""Provider interface for external trust anchor checkpoints (Milestones 008-009).

The interface is independent of concrete storage. Implementations in this
repository:

* ``LocalAnchorProvider`` — local development file store (same trust domain as
  the database; NOT an independent trust anchor);
* ``DeterministicFakeAnchorProvider`` — deterministic in-memory fake for tests
  and demos (NOT an external trust anchor);
* ``HttpTrustAnchorProvider`` — generic authenticated HTTP remote provider
  suitable for wrapping independently administered immutable storage. It is
  implemented and tested against a loopback stub only; no real independent
  remote service is deployed by this milestone.

External trust providers must implement real monotonic publication, conflict
detection, authenticated requests and (where applicable) retention/immutability
controls. The provider abstraction never treats a fake or local provider as an
independent anchor unless its verified capabilities explicitly say so.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping

from .trust_checkpoint import CheckpointVerification, ZERO_HASH, verify_checkpoint as verify_checkpoint_document


class TrustAnchorError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AnchorCapabilities:
    provider_type: str
    description: str
    independent_trust_anchor: bool
    immutable_storage: bool
    rollback_protected: bool
    supports_remote_attestation: bool
    supports_append_only_chain: bool
    notes: tuple[str, ...] = ()
    retention_verified: bool = False
    provider_identity: str | None = None
    remote: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["notes"] = list(self.notes)
        return data


@dataclass(frozen=True)
class ProviderHealth:
    provider_type: str
    provider_identity: str | None
    available: bool
    independent_trust_anchor: bool
    immutable_storage: bool
    rollback_protected: bool
    latest_sequence: int | None = None
    latest_checkpoint_id: str | None = None
    detail: str | None = None
    checked_at: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TrustAnchorProvider(ABC):
    """Provider-independent external checkpoint contract."""

    @property
    @abstractmethod
    def anchor_public_key_b64(self) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_capabilities(self) -> AnchorCapabilities:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def publish_checkpoint(self, fields: Mapping[str, Any]) -> dict[str, Any]:  # pragma: no cover - interface
        """Create, sign and publish the next monotonic checkpoint."""
        raise NotImplementedError

    @abstractmethod
    def retrieve_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def get_latest_checkpoint(self) -> dict[str, Any] | None:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def list_checkpoints(self) -> list[dict[str, Any]]:  # pragma: no cover - interface
        raise NotImplementedError

    @abstractmethod
    def verify_checkpoint(
        self,
        checkpoint: Mapping[str, Any],
        *,
        public_key_b64: str | None = None,
        expected_application_id: str | None = None,
        expected_network: str | None = None,
    ) -> CheckpointVerification:  # pragma: no cover - interface
        raise NotImplementedError

    # -- M009 extensions (safe defaults preserve M008 provider compatibility) ---

    def get_latest_sequence(self) -> int:
        latest = self.get_latest_checkpoint()
        return int(latest["sequence"]) if latest is not None else 0

    def verify_monotonic_progression(
        self,
        candidate: Mapping[str, Any],
        *,
        reference: Mapping[str, Any] | None = None,
    ) -> CheckpointVerification:
        """Verify that ``candidate`` is exactly the next checkpoint after ``reference`` (or latest)."""
        from .trust_checkpoint import CheckpointVerification as _CV

        if reference is None:
            reference = self.get_latest_checkpoint()
        verification = self.verify_checkpoint(candidate)
        if not verification.valid:
            return verification
        if reference is None:
            if candidate.get("sequence") != 1 or candidate.get("previous_checkpoint_hash") != ZERO_HASH:
                return _CV(False, "broken_chain", "first checkpoint must have sequence 1 and zero previous hash", candidate.get("checkpoint_id"))
            return _CV(True, "ok", "first checkpoint is monotonic", candidate.get("checkpoint_id"))
        reference_verification = self.verify_checkpoint(reference)
        if not reference_verification.valid:
            return _CV(False, reference_verification.code, f"reference checkpoint invalid: {reference_verification.message}", candidate.get("checkpoint_id"))
        if candidate.get("sequence") != int(reference["sequence"]) + 1:
            return _CV(False, "sequence_regression" if int(candidate.get("sequence", 0)) <= int(reference["sequence"]) else "sequence_gap", "candidate sequence is not reference+1", candidate.get("checkpoint_id"))
        if candidate.get("previous_checkpoint_hash") != reference.get("checkpoint_hash"):
            return _CV(False, "broken_chain", "candidate does not link to reference checkpoint hash", candidate.get("checkpoint_id"))
        if candidate.get("application_id") != reference.get("application_id") or candidate.get("network") != reference.get("network"):
            return _CV(False, "wrong_application_id" if candidate.get("application_id") != reference.get("application_id") else "wrong_network", "candidate identity differs from reference", candidate.get("checkpoint_id"))
        if candidate.get("created_at", 0) < reference.get("created_at", 0):
            return _CV(False, "timestamp_regression", "candidate timestamp is older than reference", candidate.get("checkpoint_id"))
        return _CV(True, "ok", "candidate is the monotonic successor of reference", candidate.get("checkpoint_id"))

    def detect_conflicts(self, checkpoints: list[Mapping[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Return sequence/id conflicts found in the stored checkpoint list."""
        items = list(self.list_checkpoints()) if checkpoints is None else list(checkpoints)
        by_sequence: dict[int, set[str]] = {}
        by_id: dict[str, set[str]] = {}
        conflicts: list[dict[str, Any]] = []
        for item in items:
            seq = item.get("sequence")
            cid = item.get("checkpoint_id")
            chash = item.get("checkpoint_hash")
            if type(seq) is not int:
                conflicts.append({"code": "malformed_sequence", "checkpoint_id": cid})
                continue
            by_sequence.setdefault(seq, set()).add(str(chash))
            if isinstance(cid, str):
                by_id.setdefault(cid, set()).add(str(chash))
        for seq, hashes in sorted(by_sequence.items()):
            if len(hashes) > 1:
                conflicts.append({"code": "conflicting_checkpoint_sequence", "sequence": seq, "hashes": sorted(hashes)})
        for cid, hashes in sorted(by_id.items()):
            if len(hashes) > 1:
                conflicts.append({"code": "conflicting_checkpoint_id", "checkpoint_id": cid, "hashes": sorted(hashes)})
        return conflicts

    def health(self) -> ProviderHealth:
        caps = self.get_capabilities()
        try:
            latest = self.get_latest_checkpoint()
            return ProviderHealth(
                provider_type=caps.provider_type,
                provider_identity=caps.provider_identity,
                available=True,
                independent_trust_anchor=caps.independent_trust_anchor,
                immutable_storage=caps.immutable_storage,
                rollback_protected=caps.rollback_protected,
                latest_sequence=int(latest["sequence"]) if latest is not None else None,
                latest_checkpoint_id=latest.get("checkpoint_id") if latest is not None else None,
            )
        except Exception as exc:  # noqa: BLE001 - health must not raise
            return ProviderHealth(
                provider_type=caps.provider_type,
                provider_identity=caps.provider_identity,
                available=False,
                independent_trust_anchor=caps.independent_trust_anchor,
                immutable_storage=caps.immutable_storage,
                rollback_protected=caps.rollback_protected,
                detail=f"{type(exc).__name__}: {getattr(exc, 'code', '')}",
            )

    def provider_identity(self) -> dict[str, Any]:
        caps = self.get_capabilities()
        return {
            "provider_type": caps.provider_type,
            "provider_identity": caps.provider_identity,
            "independent_trust_anchor": caps.independent_trust_anchor,
            "immutable_storage": caps.immutable_storage,
            "rollback_protected": caps.rollback_protected,
            "anchor_public_key": self.anchor_public_key_b64,
        }


class DeterministicFakeAnchorProvider(TrustAnchorProvider):
    """Deterministic in-memory fake anchor provider for tests/demos.

    Explicitly NOT a trust anchor: capabilities report fake_test_only and
    independent_trust_anchor=False. Supports fault injection (unavailable,
    fail_next_publish, conflicting checkpoint injection) and sequence checks.
    """

    def __init__(
        self,
        *,
        application_id: str = "cipherus",
        network: str = "zcash-testnet",
        anchor_id: str = "fake-anchor",
        private_key: Any = None,
        clock: Any = None,
        available: bool = True,
        immutable_storage: bool = False,
        independent: bool = False,
        retention_verified: bool = False,
        conflicting_checkpoints: bool = False,
    ):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from .trust_checkpoint import create_signed_checkpoint, public_key_b64_for_private

        self.application_id = application_id
        self.network = network
        self.anchor_id = anchor_id
        self._private_key = private_key if private_key is not None else Ed25519PrivateKey.generate()
        self._public_key_b64 = public_key_b64_for_private(self._private_key)
        self._clock = clock or (lambda: 0)
        self.available = available
        self.immutable_storage = immutable_storage
        self.independent = independent
        self.retention_verified = retention_verified
        self.fail_next_publish = False
        self.publish_error: Exception | None = None
        self.store: dict[str, dict[str, Any]] = {}
        self.sequence_order: list[str] = []
        self.conflicting: list[dict[str, Any]] = []
        self.publish_count = 0
        self._lock = __import__("threading").Lock()

    @property
    def anchor_public_key_b64(self) -> str:
        return self._public_key_b64

    def get_capabilities(self) -> AnchorCapabilities:
        return AnchorCapabilities(
            provider_type="deterministic_fake_test_only",
            description="Deterministic fake anchor provider for tests/demos. NOT an external trust anchor.",
            independent_trust_anchor=self.independent,
            immutable_storage=self.immutable_storage,
            rollback_protected=False,
            supports_remote_attestation=False,
            supports_append_only_chain=True,
            notes=("Test/demo double only; in-memory storage; not independently administered.",),
            retention_verified=self.retention_verified,
            provider_identity="fake-anchor",
            remote=False,
        )

    def set_available(self, available: bool) -> None:
        self.available = available

    def inject_conflict(self, checkpoint: Mapping[str, Any]) -> None:
        self.conflicting.append(dict(checkpoint))

    def publish_checkpoint(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        from .trust_checkpoint import TrustCheckpointError, create_signed_checkpoint, ZERO_HASH

        with self._lock:
            if not self.available:
                raise TrustAnchorError("provider_unavailable", "deterministic fake provider is unavailable")
            if self.publish_error is not None:
                raise self.publish_error
            if self.fail_next_publish:
                self.fail_next_publish = False
                raise TrustAnchorError("publish_failed", "injected one-shot publish failure")
            latest = self._latest_unlocked()
            sequence = int(latest["sequence"]) + 1 if latest is not None else 1
            previous = latest["checkpoint_hash"] if latest is not None else ZERO_HASH
            payload = dict(fields)
            payload.setdefault("application_id", self.application_id)
            payload.setdefault("network", self.network)
            payload.setdefault("anchor_id", self.anchor_id)
            payload.setdefault("created_at", int(self._clock()))
            if payload["application_id"] != self.application_id or payload["network"] != self.network or payload["anchor_id"] != self.anchor_id:
                raise TrustAnchorError("anchor_config_mismatch", "fields do not match fake provider identity")
            if latest is not None and int(payload["created_at"]) < int(latest["created_at"]):
                raise TrustAnchorError("timestamp_regression", "checkpoint timestamp regressed")
            try:
                checkpoint = create_signed_checkpoint(payload, self._private_key, sequence=sequence, previous_checkpoint_hash=previous)
            except TrustCheckpointError as exc:
                raise TrustAnchorError(exc.code, exc.message) from exc
            if checkpoint["checkpoint_id"] in self.store:
                raise TrustAnchorError("checkpoint_exists", "checkpoint id already exists")
            self.store[checkpoint["checkpoint_id"]] = checkpoint
            self.sequence_order.append(checkpoint["checkpoint_id"])
            self.publish_count += 1
            return checkpoint

    def _latest_unlocked(self) -> dict[str, Any] | None:
        if not self.sequence_order:
            return None
        return self.store[self.sequence_order[-1]]

    def _require_available(self) -> None:
        if not self.available:
            raise TrustAnchorError("provider_unavailable", "deterministic fake provider is unavailable")

    def retrieve_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        self._require_available()
        return self.store.get(checkpoint_id)

    def get_latest_checkpoint(self) -> dict[str, Any] | None:
        self._require_available()
        return self._latest_unlocked()

    def list_checkpoints(self) -> list[dict[str, Any]]:
        self._require_available()
        items = [self.store[cid] for cid in self.sequence_order]
        if self.conflicting:
            items = items + list(self.conflicting)
            return sorted(items, key=lambda c: (c.get("sequence") if type(c.get("sequence")) is int else -1, str(c.get("checkpoint_id"))))
        return list(items)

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
            public_key_b64=public_key_b64 if public_key_b64 is not None else self._public_key_b64,
            expected_application_id=expected_application_id if expected_application_id is not None else self.application_id,
            expected_network=expected_network if expected_network is not None else self.network,
        )

    def publish_checkpoint_for_tests(self, checkpoint: Mapping[str, Any]) -> None:
        """Test helper to insert an externally constructed checkpoint (conflict/fault injection)."""
        self.store[checkpoint["checkpoint_id"]] = dict(checkpoint)
        self.sequence_order.append(checkpoint["checkpoint_id"])
