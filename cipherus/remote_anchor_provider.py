"""Authenticated HTTP remote trust-anchor provider (Milestone 009).

This module implements the provider protocol for an independently administered
remote checkpoint service (for example, a thin authenticated API in front of
object storage with retention locks/versioning, a transparency log, or a remote
signing service). The HTTP provider is tested against local loopback stubs and
deterministic tests only. **No real remote service is configured or deployed in
this repository**, so external anchor deployment status is reported as false
unless an operator deploys and verifies an independent service.

Protocol (JSON over HTTPS; HTTP only allowed for loopback tests):

* ``GET  /v1/anchor``                 provider metadata / identity / capabilities
* ``GET  /v1/health``                 availability health (optional)
* ``GET  /v1/checkpoints/latest``     latest signed checkpoint (404 if none)
* ``GET  /v1/checkpoints/{id}``       immutable checkpoint by id (404 if absent)
* ``GET  /v1/checkpoints``            list of checkpoints (for chain verification)
* ``POST /v1/checkpoints``            publish next monotonic signed checkpoint
                                      (201 created; 409 conflict/sequence race)

Authentication uses a bearer token supplied from an environment variable or
owner-only token file; tokens are never logged, included in errors or stored in
checkpoint data. Requests have explicit timeouts and bounded safe retries for
idempotent GETs; publication is never blindly retried after an ambiguous
timeout (the client re-reads the latest state instead).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .trust_anchor_provider import AnchorCapabilities, ProviderHealth, TrustAnchorError, TrustAnchorProvider
from .trust_checkpoint import (
    CHECKPOINT_HASH_DOMAIN,
    CHECKPOINT_SIGNATURE_DOMAIN,
    CHECKPOINT_SCHEMA_VERSION,
    CheckpointVerification,
    TrustCheckpointError,
    ZERO_HASH,
    _b64url_decode,
    _b64url_encode,
    _is_hash,
    checkpoint_body_without_proof,
    checkpoint_id_for_hash,
    compute_checkpoint_hash,
    create_signed_checkpoint,
    public_key_b64_for_private,
    validate_checkpoint_structure,
    verify_checkpoint as verify_checkpoint_document,
)

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass(frozen=True)
class RemoteAnchorConfig:
    base_url: str
    provider_id: str
    token: str = field(default="", repr=False)
    token_file: str | None = None
    timeout_seconds: float = 10.0
    max_retries: int = 2
    retry_backoff_seconds: float = 0.2
    expected_public_key_b64: str | None = None
    require_https: bool = True

    def resolve_token(self) -> str:
        token = self.token
        if self.token_file:
            try:
                token = Path(self.token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise TrustAnchorError("provider_auth_config", "cannot read remote anchor token file") from exc
        if not token:
            raise TrustAnchorError("provider_auth_config", "remote anchor bearer token is not configured")
        return token

    def validate(self) -> None:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise TrustAnchorError("invalid_provider_config", "base_url must be an http(s) URL")
        if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS and self.require_https:
            raise TrustAnchorError("invalid_provider_config", "remote anchor base_url must use HTTPS outside loopback tests")
        if not isinstance(self.provider_id, str) or not self.provider_id:
            raise TrustAnchorError("invalid_provider_config", "provider_id is required")
        if type(self.timeout_seconds) not in (int, float) or not (0 < float(self.timeout_seconds) <= 120):
            raise TrustAnchorError("invalid_provider_config", "timeout_seconds must be in (0, 120]")
        if type(self.max_retries) is not int or not (0 <= self.max_retries <= 5):
            raise TrustAnchorError("invalid_provider_config", "max_retries must be an integer in 0..5")


class HttpTrustAnchorProvider(TrustAnchorProvider):
    """Generic authenticated remote anchor client.

    The deployment is only considered an independent external anchor when the
    remote metadata confirms matching provider identity/application/network,
    a pinned public key, independent administration and immutable storage (with
    retention verified). Those are policy checks performed by the hardened
    profile/runtime; this client reports what the authenticated provider says
    and never labels a local/fake/test stub as independent.
    """

    def __init__(
        self,
        config: RemoteAnchorConfig,
        *,
        application_id: str = "cipherus",
        network: str = "zcash-testnet",
        anchor_id: str = "remote-anchor",
        private_key: Any = None,
        signer: Any = None,
        clock: Any = None,
        session: Any = None,
    ):
        config.validate()
        self.config = config
        self.application_id = application_id
        self.network = network
        self.anchor_id = anchor_id
        self._clock = clock or time.time
        self._private_key = private_key
        self._signer = signer
        self._session = session or requests.Session()
        self._metadata_cache: dict[str, Any] | None = None
        self._token = config.resolve_token()
        self._public_key_b64 = self._derive_public_key()
        if config.expected_public_key_b64 is not None and self._public_key_b64 is not None:
            if config.expected_public_key_b64 != self._public_key_b64:
                raise TrustAnchorError("anchor_key_mismatch", "configured signing key does not match pinned expected public key")

    def _derive_public_key(self) -> str | None:
        if self._signer is not None:
            key = getattr(self._signer, "public_key_b64", None)
            return key if isinstance(key, str) else None
        if self._private_key is not None:
            return public_key_b64_for_private(self._private_key)
        return self.config.expected_public_key_b64

    @property
    def anchor_public_key_b64(self) -> str:
        key = self._public_key_b64
        if key is None:
            # Read from verified remote metadata (public key is not a secret).
            metadata = self._metadata()
            key = metadata["public_key"]
            self._public_key_b64 = key
        return key

    # -- HTTP plumbing ----------------------------------------------------

    def _url(self, path: str) -> str:
        return self.config.base_url.rstrip("/") + path

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        allow_status: tuple[int, ...] = (200,),
        retry_idempotent: bool | None = None,
    ) -> tuple[int, Any]:
        idempotent = method.upper() in ("GET", "HEAD") if retry_idempotent is None else retry_idempotent
        attempts = (self.config.max_retries + 1) if idempotent else 1
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        last_error: str | None = None
        for attempt in range(attempts):
            try:
                response = self._session.request(
                    method.upper(), self._url(path), json=json_body, headers=headers,
                    timeout=float(self.config.timeout_seconds),
                )
            except requests.Timeout as exc:
                last_error = "timeout"
                if method.upper() == "POST":
                    raise TrustAnchorError("provider_publish_ambiguous", "remote anchor publish timed out; outcome is unknown and will not be blindly retried") from exc
                if attempt + 1 < attempts:
                    time.sleep(min(self.config.retry_backoff_seconds * (2 ** attempt), 2.0))
                    continue
                raise TrustAnchorError("provider_timeout", "remote anchor request timed out") from exc
            except requests.RequestException as exc:
                last_error = type(exc).__name__
                if attempt + 1 < attempts and idempotent:
                    time.sleep(min(self.config.retry_backoff_seconds * (2 ** attempt), 2.0))
                    continue
                raise TrustAnchorError("provider_unavailable", f"remote anchor unreachable: {type(exc).__name__}") from exc
            status = int(response.status_code)
            if status in (401, 403):
                raise TrustAnchorError("provider_auth_failed", f"remote anchor rejected authentication (HTTP {status})")
            if status in (429, 500, 502, 503, 504) and idempotent and attempt + 1 < attempts:
                time.sleep(min(self.config.retry_backoff_seconds * (2 ** attempt), 2.0))
                continue
            if status not in allow_status:
                if status == 409 and method.upper() == "POST":
                    raise TrustAnchorError("conflicting_checkpoint", "remote anchor rejected publication with a sequence/previous-hash conflict")
                raise TrustAnchorError("provider_http_error", f"remote anchor returned HTTP {status}")
            if status in (204,) or not response.content:
                return status, None
            try:
                payload = response.json()
            except ValueError as exc:
                raise TrustAnchorError("provider_invalid_response", "remote anchor returned non-JSON response") from exc
            return status, payload
        raise TrustAnchorError("provider_unavailable", f"remote anchor unavailable: {last_error or 'unknown error'}")

    def _metadata(self, *, refresh: bool = False) -> dict[str, Any]:
        if self._metadata_cache is not None and not refresh:
            return self._metadata_cache
        _, meta = self._request("GET", "/v1/anchor", allow_status=(200,))
        if not isinstance(meta, dict):
            raise TrustAnchorError("provider_invalid_response", "remote anchor metadata is not an object")
        required = ("provider_type", "provider_identity", "application_id", "network", "anchor_id", "public_key")
        for key in required:
            if not isinstance(meta.get(key), str) or not meta[key]:
                raise TrustAnchorError("provider_invalid_response", f"remote anchor metadata is missing {key}")
        if meta["provider_identity"] != self.config.provider_id:
            raise TrustAnchorError("provider_identity_mismatch", "remote anchor provider_identity does not match configured provider_id")
        if meta["application_id"] != self.application_id:
            raise TrustAnchorError("provider_identity_mismatch", "remote anchor application_id does not match configuration")
        if meta["network"] != self.network:
            raise TrustAnchorError("provider_identity_mismatch", "remote anchor network does not match configuration")
        if meta["anchor_id"] != self.anchor_id:
            raise TrustAnchorError("provider_identity_mismatch", "remote anchor anchor_id does not match configuration")
        _b64url_decode(meta["public_key"], 32, field_name="metadata.public_key")
        if self.config.expected_public_key_b64 is not None and meta["public_key"] != self.config.expected_public_key_b64:
            raise TrustAnchorError("provider_identity_mismatch", "remote anchor public key does not match pinned expected key")
        if self._public_key_b64 is not None and meta["public_key"] != self._public_key_b64:
            raise TrustAnchorError("provider_identity_mismatch", "remote anchor public key does not match local signing key")
        self._metadata_cache = meta
        return meta

    def get_capabilities(self) -> AnchorCapabilities:
        meta = self._metadata()
        return AnchorCapabilities(
            provider_type=str(meta.get("provider_type", "remote_http")),
            description=str(meta.get("description", "Authenticated remote HTTP trust anchor provider")),
            independent_trust_anchor=bool(meta.get("independent_trust_anchor", False)),
            immutable_storage=bool(meta.get("immutable_storage", False)),
            rollback_protected=bool(meta.get("rollback_protected", False)),
            supports_remote_attestation=bool(meta.get("supports_remote_attestation", False)),
            supports_append_only_chain=True,
            notes=tuple(str(note) for note in meta.get("notes", []) if isinstance(note, str)),
            retention_verified=bool(meta.get("retention_verified", False)),
            provider_identity=str(meta.get("provider_identity")),
            remote=True,
        )

    def provider_identity(self) -> dict[str, Any]:
        meta = self._metadata()
        return {
            "provider_type": meta.get("provider_type"),
            "provider_identity": meta.get("provider_identity"),
            "application_id": meta.get("application_id"),
            "network": meta.get("network"),
            "anchor_id": meta.get("anchor_id"),
            "anchor_public_key": meta.get("public_key"),
            "independent_trust_anchor": bool(meta.get("independent_trust_anchor", False)),
            "immutable_storage": bool(meta.get("immutable_storage", False)),
            "retention_mode": meta.get("retention_mode"),
            "retention_verified": bool(meta.get("retention_verified", False)),
            "rollback_protected": bool(meta.get("rollback_protected", False)),
        }

    # -- checkpoint operations -------------------------------------------

    def _validate_remote_checkpoint(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise TrustAnchorError("provider_invalid_response", "remote checkpoint is not an object")
        verification = self.verify_checkpoint(payload)
        if not verification.valid:
            raise TrustAnchorError("provider_invalid_checkpoint", f"remote checkpoint failed verification: {verification.code}")
        return payload

    def retrieve_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        from .local_anchor_provider import _CHECKPOINT_ID_RE

        if not isinstance(checkpoint_id, str) or not _CHECKPOINT_ID_RE.fullmatch(checkpoint_id):
            raise TrustAnchorError("invalid_checkpoint_id", "checkpoint_id must look like cp_<24 lowercase hex>")
        status, payload = self._request("GET", f"/v1/checkpoints/{checkpoint_id}", allow_status=(200, 404))
        if status == 404:
            return None
        checkpoint = self._validate_remote_checkpoint(payload)
        if checkpoint["checkpoint_id"] != checkpoint_id:
            raise TrustAnchorError("provider_invalid_checkpoint", "remote checkpoint id does not match requested id")
        return checkpoint

    def get_latest_checkpoint(self) -> dict[str, Any] | None:
        status, payload = self._request("GET", "/v1/checkpoints/latest", allow_status=(200, 404))
        if status == 404 or payload is None:
            return None
        return self._validate_remote_checkpoint(payload)

    def list_checkpoints(self) -> list[dict[str, Any]]:
        _, payload = self._request("GET", "/v1/checkpoints", allow_status=(200,))
        if isinstance(payload, dict):
            items = payload.get("checkpoints")
        else:
            items = payload
        if not isinstance(items, list):
            raise TrustAnchorError("provider_invalid_response", "remote checkpoint list is not a list")
        return [self._validate_remote_checkpoint(item) for item in items]

    def verify_checkpoint(
        self,
        checkpoint: Mapping[str, Any],
        *,
        public_key_b64: str | None = None,
        expected_application_id: str | None = None,
        expected_network: str | None = None,
    ) -> CheckpointVerification:
        expected_key = public_key_b64
        if expected_key is None:
            expected_key = self.config.expected_public_key_b64 or self._public_key_b64
        if expected_key is None:
            try:
                expected_key = self._metadata().get("public_key")
            except Exception:  # noqa: BLE001
                expected_key = None
        return verify_checkpoint_document(
            checkpoint,
            public_key_b64=expected_key,
            expected_application_id=expected_application_id if expected_application_id is not None else self.application_id,
            expected_network=expected_network if expected_network is not None else self.network,
        )

    def _sign_checkpoint_fields(self, fields: Mapping[str, Any], *, sequence: int, previous_hash: str) -> dict[str, Any]:
        if self._signer is not None:
            draft = {
                "schema_version": CHECKPOINT_SCHEMA_VERSION, "sequence": sequence,
                "application_id": fields["application_id"], "network": fields["network"],
                "anchor_id": fields["anchor_id"], "created_at": fields["created_at"],
                "audit_event_count": fields["audit_event_count"], "audit_head_hash": fields["audit_head_hash"],
                "treasury_policy_id": fields.get("treasury_policy_id"),
                "treasury_policy_version": fields.get("treasury_policy_version"),
                "treasury_policy_hash": fields.get("treasury_policy_hash"),
                "journal_heads": fields.get("journal_heads") or {},
                "previous_checkpoint_hash": previous_hash,
            }
            chash = compute_checkpoint_hash(draft)
            signature = self._signer.sign((CHECKPOINT_SIGNATURE_DOMAIN + chash).encode("utf-8"))
            public = getattr(self._signer, "public_key_b64", None) or self.anchor_public_key_b64
            checkpoint = dict(draft)
            checkpoint["checkpoint_id"] = checkpoint_id_for_hash(chash)
            checkpoint["checkpoint_hash"] = chash
            checkpoint["authentication"] = {
                "algorithm": "Ed25519", "public_key": public, "signature": _b64url_encode(bytes(signature)),
            }
            validate_checkpoint_structure(checkpoint)
            return checkpoint
        if self._private_key is None:
            raise TrustAnchorError("not_configured", "remote provider has no signing key/signer configured")
        return create_signed_checkpoint(fields, self._private_key, sequence=sequence, previous_checkpoint_hash=previous_hash)

    def publish_checkpoint(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(fields, Mapping):
            raise TrustAnchorError("invalid_checkpoint_fields", "checkpoint fields must be a mapping")
        for reserved in ("sequence", "previous_checkpoint_hash", "checkpoint_hash", "checkpoint_id", "authentication", "schema_version"):
            if reserved in fields:
                raise TrustAnchorError("invalid_checkpoint_fields", f"field {reserved!r} is assigned by the provider")
        for name, expected in (("application_id", self.application_id), ("network", self.network), ("anchor_id", self.anchor_id)):
            if name in fields and fields[name] != expected:
                raise TrustAnchorError("anchor_config_mismatch", f"{name} does not match remote provider configuration")
        self._metadata()
        payload_fields = dict(fields)
        payload_fields.setdefault("application_id", self.application_id)
        payload_fields.setdefault("network", self.network)
        payload_fields.setdefault("anchor_id", self.anchor_id)
        payload_fields.setdefault("created_at", int(self._clock()))
        latest = self.get_latest_checkpoint()
        if latest is None:
            if int(payload_fields["created_at"]) < 0:
                raise TrustAnchorError("invalid_checkpoint_fields", "created_at must be non-negative")
            sequence = 1
            previous = ZERO_HASH
        else:
            sequence = int(latest["sequence"]) + 1
            previous = latest["checkpoint_hash"]
            if int(payload_fields["created_at"]) < int(latest["created_at"]):
                raise TrustAnchorError("timestamp_regression", "checkpoint timestamp is older than the remote latest checkpoint")
        try:
            checkpoint = self._sign_checkpoint_fields(payload_fields, sequence=sequence, previous_hash=previous)
        except TrustCheckpointError as exc:
            raise TrustAnchorError(exc.code, exc.message) from exc
        verification = self.verify_checkpoint(checkpoint)
        if not verification.valid:
            raise TrustAnchorError("verification_failed", f"new checkpoint failed verification: {verification.message}")
        status, payload = self._request("POST", "/v1/checkpoints", json_body=checkpoint, allow_status=(200, 201, 409))
        if status == 409:
            # Conflict may be an idempotent retry where our exact checkpoint already exists.
            existing = self.retrieve_checkpoint(checkpoint["checkpoint_id"])
            if existing is not None and existing.get("checkpoint_hash") == checkpoint["checkpoint_hash"]:
                return existing
            raise TrustAnchorError("conflicting_checkpoint", "remote anchor reported a conflicting checkpoint at this sequence/previous hash")
        stored = self._validate_remote_checkpoint(payload)
        if stored.get("checkpoint_id") != checkpoint["checkpoint_id"] or stored.get("checkpoint_hash") != checkpoint["checkpoint_hash"]:
            raise TrustAnchorError("provider_invalid_response", "remote anchor stored a different checkpoint than was published")
        return stored

    def health(self) -> ProviderHealth:
        try:
            caps = self.get_capabilities()
        except Exception as exc:  # noqa: BLE001
            return ProviderHealth(
                provider_type="remote_http", provider_identity=self.config.provider_id, available=False,
                independent_trust_anchor=False, immutable_storage=False, rollback_protected=False,
                detail=f"{type(exc).__name__}: {getattr(exc, 'code', '')}",
            )
        try:
            status, payload = self._request("GET", "/v1/health", allow_status=(200, 503))
            healthy = status == 200 and (not isinstance(payload, dict) or payload.get("healthy", True) is not False)
            latest = self.get_latest_checkpoint() if healthy else None
            return ProviderHealth(
                provider_type=caps.provider_type, provider_identity=caps.provider_identity,
                available=healthy, independent_trust_anchor=caps.independent_trust_anchor,
                immutable_storage=caps.immutable_storage, rollback_protected=caps.rollback_protected,
                latest_sequence=int(latest["sequence"]) if latest is not None else None,
                latest_checkpoint_id=latest.get("checkpoint_id") if latest is not None else None,
                detail=None if healthy else "remote health endpoint reported unhealthy",
            )
        except Exception as exc:  # noqa: BLE001
            return ProviderHealth(
                provider_type=caps.provider_type, provider_identity=caps.provider_identity,
                available=False, independent_trust_anchor=caps.independent_trust_anchor,
                immutable_storage=caps.immutable_storage, rollback_protected=caps.rollback_protected,
                detail=f"{type(exc).__name__}: {getattr(exc, 'code', '')}",
            )
