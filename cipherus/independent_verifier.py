"""Independent, read-only trust checkpoint verifier (Milestone 010).

This module is intentionally small and does not start the hardened CIPHERUS
runtime, open any application database, or require write access to the trust
anchor. It verifies exported checkpoint bundles or retrieves checkpoints from an
authenticated remote anchor using *pinned* trust configuration (public key,
provider identity, application, network, anchor id). Values returned by the
remote provider are never used as trust roots.

Outcomes distinguish a verified independently retrieved chain from an offline
bundle, unavailable provider, incomplete history, rollback, conflicts, invalid
signatures and identity/network mismatches. An unavailable provider is never
reported as successful verification.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import requests

from .trust_checkpoint import ZERO_HASH, checkpoint_summary, verify_checkpoint

OUTCOME_VALID_REMOTE = "VALID_INDEPENDENTLY_RETRIEVED_CHAIN"
OUTCOME_VALID_OFFLINE = "VALID_OFFLINE_BUNDLE_CHAIN_LOCAL_TRUST_ONLY"
OUTCOME_UNAVAILABLE = "REMOTE_PROVIDER_UNAVAILABLE"
OUTCOME_INCOMPLETE = "INCOMPLETE_HISTORY"
OUTCOME_ROLLBACK = "ROLLBACK_DETECTED"
OUTCOME_INVALID_SIGNATURE = "INVALID_SIGNATURE"
OUTCOME_IDENTITY_MISMATCH = "PROVIDER_IDENTITY_MISMATCH"
OUTCOME_WRONG_NETWORK = "WRONG_NETWORK_OR_APPLICATION"
OUTCOME_CONFLICT = "CHECKPOINT_CONFLICT"
OUTCOME_BROKEN_CHAIN = "BROKEN_CHAIN"
OUTCOME_STALE = "STALE_CHECKPOINT"
OUTCOME_INVALID_BUNDLE = "INVALID_BUNDLE"
OUTCOME_INVALID_CONFIG = "INVALID_VERIFIER_CONFIG"

EXIT_CODES: dict[str, int] = {
    OUTCOME_VALID_REMOTE: 0,
    OUTCOME_VALID_OFFLINE: 0,
    OUTCOME_UNAVAILABLE: 2,
    OUTCOME_INCOMPLETE: 3,
    OUTCOME_ROLLBACK: 4,
    OUTCOME_INVALID_SIGNATURE: 5,
    OUTCOME_BROKEN_CHAIN: 5,
    OUTCOME_CONFLICT: 5,
    OUTCOME_IDENTITY_MISMATCH: 6,
    OUTCOME_WRONG_NETWORK: 6,
    OUTCOME_STALE: 7,
    OUTCOME_INVALID_BUNDLE: 8,
    OUTCOME_INVALID_CONFIG: 8,
}

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_CONFIG_FIELDS = {
    "provider_url", "provider_id", "expected_public_key_b64", "application_id", "network", "anchor_id",
    "token_file", "token_env", "timeout_seconds", "max_retries", "retry_backoff_seconds", "require_https",
    "max_checkpoint_age_seconds", "max_clock_skew_seconds", "expected_min_sequence", "pinned_state_file",
}


class VerifierConfigError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class PinnedVerifierConfig:
    provider_url: str
    provider_id: str
    expected_public_key_b64: str
    application_id: str
    network: str
    anchor_id: str
    token_file: str | None = field(default=None, repr=False)
    token_env: str | None = None
    timeout_seconds: float = 10.0
    max_retries: int = 2
    retry_backoff_seconds: float = 0.2
    require_https: bool = True
    max_checkpoint_age_seconds: int | None = None
    max_clock_skew_seconds: int = 300
    expected_min_sequence: int | None = None
    pinned_state_file: str | None = None

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "PinnedVerifierConfig":
        if not isinstance(data, Mapping):
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "verifier config must be an object")
        unknown = set(data) - _CONFIG_FIELDS
        if unknown:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, f"unknown verifier config field(s): {sorted(unknown)}")
        required = ("provider_url", "provider_id", "expected_public_key_b64", "application_id", "network", "anchor_id")
        missing = [name for name in required if not isinstance(data.get(name), str) or not data.get(name)]
        if missing:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, f"missing required pinned config field(s): {missing}")
        config = cls(**{key: data[key] for key in _CONFIG_FIELDS if key in data})
        config.validate()
        return config

    @classmethod
    def from_file(cls, path: str | Path) -> "PinnedVerifierConfig":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, f"cannot read verifier config: {type(exc).__name__}") from exc
        return cls.from_mapping(data)

    def validate(self) -> None:
        from urllib.parse import urlparse

        parsed = urlparse(self.provider_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "provider_url must be an http(s) URL")
        if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS and self.require_https:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "provider_url must use HTTPS outside loopback tests")
        if not isinstance(self.provider_id, str) or not self.provider_id:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "provider_id is required")
        if not isinstance(self.expected_public_key_b64, str) or not self.expected_public_key_b64:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "expected_public_key_b64 must be pinned in config")
        if type(self.timeout_seconds) not in (int, float) or not (0 < float(self.timeout_seconds) <= 120):
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "timeout_seconds must be in (0, 120]")
        if type(self.max_retries) is not int or not (0 <= self.max_retries <= 5):
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "max_retries must be an integer in 0..5")
        if type(self.require_https) is not bool:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "require_https must be boolean")
        for name in ("max_checkpoint_age_seconds", "expected_min_sequence"):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or value < 0):
                raise VerifierConfigError(OUTCOME_INVALID_CONFIG, f"{name} must be a non-negative integer or null")
        if type(self.max_clock_skew_seconds) is not int or self.max_clock_skew_seconds < 0:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "max_clock_skew_seconds must be a non-negative integer")

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_url": self.provider_url, "provider_id": self.provider_id,
            "expected_public_key_b64": self.expected_public_key_b64,
            "application_id": self.application_id, "network": self.network, "anchor_id": self.anchor_id,
            "token_configured": bool(self.token_file or self.token_env),
            "timeout_seconds": self.timeout_seconds, "max_retries": self.max_retries,
            "require_https": self.require_https,
            "max_checkpoint_age_seconds": self.max_checkpoint_age_seconds,
            "max_clock_skew_seconds": self.max_clock_skew_seconds,
            "expected_min_sequence": self.expected_min_sequence,
        }

    def resolve_token(self, environ: Mapping[str, str] | None = None) -> str:
        import os

        env = os.environ if environ is None else environ
        token = ""
        if self.token_file:
            try:
                token = Path(self.token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "cannot read verifier token file") from exc
        elif self.token_env:
            token = str(env.get(self.token_env, "")).strip()
        if not token:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "verifier bearer token is not configured")
        return token


def _result(
    outcome: str, *, mode: str, message: str, config: PinnedVerifierConfig | None = None,
    checkpoints: list[dict[str, Any]] | None = None, errors: list[dict[str, Any]] | None = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    chain: list[dict[str, Any]] = []
    head = None
    for cp in checkpoints or []:
        try:
            chain.append(checkpoint_summary(cp))
        except Exception:  # noqa: BLE001
            chain.append({"invalid_checkpoint": True})
    if checkpoints:
        valid = [cp for cp in checkpoints if isinstance(cp, Mapping) and type(cp.get("sequence")) is int]
        if valid:
            top = max(valid, key=lambda c: c["sequence"])
            head = {"checkpoint_id": top.get("checkpoint_id"), "sequence": top.get("sequence"), "checkpoint_hash": top.get("checkpoint_hash"), "created_at": top.get("created_at")}
    return {
        "ok": outcome in (OUTCOME_VALID_REMOTE, OUTCOME_VALID_OFFLINE),
        "outcome": outcome,
        "exit_code": EXIT_CODES.get(outcome, 1),
        "mode": mode,
        "message": message,
        "valid_local_chain": outcome == OUTCOME_VALID_OFFLINE,
        "valid_independently_retrieved_chain": outcome == OUTCOME_VALID_REMOTE,
        "pinned_config": config.to_dict() if config is not None else None,
        "checkpoint_count": len(checkpoints or []),
        "latest_confirmed_checkpoint": head,
        "checkpoints": chain,
        "errors": errors or [],
        "details": dict(details or {}),
        "secrets_included": False,
    }


def _load_pinned_state(config: PinnedVerifierConfig, pinned_state: Mapping[str, Any] | None, pinned_state_path: str | None) -> dict[str, Any]:
    state: dict[str, Any] = {}
    path = pinned_state_path or config.pinned_state_file
    if pinned_state is not None:
        state.update(dict(pinned_state))
    elif path:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, f"cannot read pinned high-water state: {type(exc).__name__}") from exc
        if not isinstance(data, dict):
            raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "pinned high-water state must be a JSON object")
        state.update(data)
    allowed = {"last_verified_sequence", "last_verified_checkpoint_id", "last_verified_checkpoint_hash"}
    unknown = set(state) - allowed
    if unknown:
        raise VerifierConfigError(OUTCOME_INVALID_CONFIG, f"unknown pinned high-water field(s): {sorted(unknown)}")
    if "last_verified_sequence" in state and (type(state["last_verified_sequence"]) is not int or state["last_verified_sequence"] < 0):
        raise VerifierConfigError(OUTCOME_INVALID_CONFIG, "last_verified_sequence must be a non-negative integer")
    return state


def _verify_checkpoints(
    config: PinnedVerifierConfig,
    checkpoints: Any,
    latest: Any,
    *,
    now: int | None,
    pinned_state: Mapping[str, Any] | None = None,
    pinned_state_path: str | None = None,
    mode: str,
) -> dict[str, Any]:
    high_water = _load_pinned_state(config, pinned_state, pinned_state_path)
    current = int(time.time()) if now is None else int(now)
    blank_details = {"independently_retrieved": mode == "remote", "remote_provider_unavailable": False, "offline_bundle": mode == "offline"}
    if not isinstance(checkpoints, list) or not checkpoints:
        return _result(OUTCOME_INCOMPLETE, mode=mode, message="checkpoint history is missing or empty", config=config, details=blank_details)
    if any(not isinstance(cp, Mapping) for cp in checkpoints):
        return _result(OUTCOME_INVALID_BUNDLE, mode=mode, message="checkpoint history contains a non-object entry", config=config, details=blank_details)
    items = [dict(cp) for cp in checkpoints]

    # Check every checkpoint with the PINNED key/application/network (not remote metadata).
    invalid_signatures: list[dict[str, Any]] = []
    wrong_network: list[dict[str, Any]] = []
    identity_errors: list[dict[str, Any]] = []
    other: list[dict[str, Any]] = []
    for cp in items:
        if cp.get("anchor_id") != config.anchor_id:
            identity_errors.append({"code": OUTCOME_IDENTITY_MISMATCH, "checkpoint_id": cp.get("checkpoint_id"), "message": "checkpoint anchor_id does not match pinned anchor id"})
        verification = verify_checkpoint(
            cp, public_key_b64=config.expected_public_key_b64,
            expected_application_id=config.application_id, expected_network=config.network,
        )
        if not verification.valid:
            code = verification.code
            if code == "invalid_signature":
                invalid_signatures.append({"code": code, "checkpoint_id": verification.checkpoint_id, "message": verification.message})
            elif code in ("wrong_network", "wrong_application_id", "wrong_application", "application_mismatch", "network_mismatch"):
                wrong_network.append({"code": code, "checkpoint_id": verification.checkpoint_id, "message": verification.message})
            elif code in ("wrong_anchor", "anchor_mismatch", "anchor_id_mismatch"):
                identity_errors.append({"code": OUTCOME_IDENTITY_MISMATCH, "checkpoint_id": verification.checkpoint_id, "message": verification.message})
            else:
                # Structure/hash errors can be classified below; keep the raw code.
                if "signature" in code or "public_key" in code:
                    invalid_signatures.append({"code": code, "checkpoint_id": verification.checkpoint_id, "message": verification.message})
                else:
                    other.append({"code": code, "checkpoint_id": verification.checkpoint_id, "message": verification.message})
    if identity_errors:
        return _result(OUTCOME_IDENTITY_MISMATCH, mode=mode, message="checkpoint/anchor identity does not match pinned verifier configuration", config=config, checkpoints=items, errors=identity_errors + wrong_network + invalid_signatures + other, details=blank_details)
    if invalid_signatures:
        return _result(OUTCOME_INVALID_SIGNATURE, mode=mode, message="one or more checkpoints have an invalid signature/public key", config=config, checkpoints=items, errors=invalid_signatures + wrong_network + other, details=blank_details)
    if wrong_network:
        return _result(OUTCOME_WRONG_NETWORK, mode=mode, message="one or more checkpoints do not match the pinned application/network", config=config, checkpoints=items, errors=wrong_network + other, details=blank_details)
    if other:
        # Hash/checkpoint id mismatch is a broken/invalid chain.
        return _result(OUTCOME_BROKEN_CHAIN, mode=mode, message="checkpoint structure/hash verification failed", config=config, checkpoints=items, errors=other, details=blank_details)

    # Sequence/conflict/gap/link checks in sequence order.
    ordered = sorted(items, key=lambda c: int(c["sequence"]))
    seen: dict[int, dict[str, Any]] = {}
    conflict_errors: list[dict[str, Any]] = []
    for cp in ordered:
        seq = cp["sequence"]
        if seq in seen:
            if seen[seq]["checkpoint_id"] != cp["checkpoint_id"] or seen[seq]["checkpoint_hash"] != cp["checkpoint_hash"]:
                conflict_errors.append({"code": OUTCOME_CONFLICT, "sequence": seq, "message": "conflicting checkpoints at the same sequence"})
            else:
                conflict_errors.append({"code": "duplicate_checkpoint", "sequence": seq, "message": "duplicate checkpoint in history"})
            continue
        seen[seq] = cp
    if conflict_errors:
        return _result(OUTCOME_CONFLICT, mode=mode, message="conflicting or duplicate checkpoints at the same sequence", config=config, checkpoints=items, errors=conflict_errors, details=blank_details)
    sequences = sorted(seen)
    if sequences[0] != 1:
        return _result(OUTCOME_INCOMPLETE, mode=mode, message=f"checkpoint history starts at sequence {sequences[0]} instead of 1 (missing history)", config=config, checkpoints=items, details={**blank_details, "first_sequence": sequences[0]})
    gap_errors: list[dict[str, Any]] = []
    for expected, seq in enumerate(sequences, start=1):
        if seq != expected:
            gap_errors.append({"code": "sequence_gap", "expected": expected, "found": seq})
            break
    if gap_errors:
        return _result(OUTCOME_INCOMPLETE, mode=mode, message="checkpoint history has a sequence gap (missing history)", config=config, checkpoints=items, errors=gap_errors, details=blank_details)
    previous: dict[str, Any] | None = None
    broken: list[dict[str, Any]] = []
    for seq in sequences:
        cp = seen[seq]
        if previous is None:
            if cp["previous_checkpoint_hash"] != ZERO_HASH:
                broken.append({"code": "broken_chain", "sequence": seq, "message": "first checkpoint does not link to the zero hash"})
        else:
            if cp["previous_checkpoint_hash"] != previous["checkpoint_hash"]:
                broken.append({"code": "broken_chain", "sequence": seq, "message": "previous_checkpoint_hash does not link to the previous checkpoint"})
            if int(cp["created_at"]) < int(previous["created_at"]):
                broken.append({"code": "timestamp_regression", "sequence": seq, "message": "checkpoint timestamp went backwards"})
        previous = cp
    if broken:
        return _result(OUTCOME_BROKEN_CHAIN, mode=mode, message="checkpoint chain links/timestamps are invalid or broken", config=config, checkpoints=items, errors=broken, details=blank_details)

    head = previous
    assert head is not None
    # Latest must be present in history and be the verified head.
    latest_errors: list[dict[str, Any]] = []
    if latest is None:
        latest_errors.append({"code": OUTCOME_INCOMPLETE, "message": "latest checkpoint is missing"})
    elif not isinstance(latest, Mapping):
        latest_errors.append({"code": OUTCOME_INVALID_BUNDLE, "message": "latest checkpoint is not an object"})
    else:
        if latest.get("checkpoint_id") != head["checkpoint_id"] or latest.get("checkpoint_hash") != head["checkpoint_hash"]:
            latest_errors.append({"code": "latest_not_head", "message": "provider latest checkpoint is not the verified chain head"})
    if latest_errors:
        return _result(OUTCOME_INCOMPLETE if latest_errors[0]["code"] == OUTCOME_INCOMPLETE else OUTCOME_BROKEN_CHAIN, mode=mode, message=latest_errors[0]["message"], config=config, checkpoints=items, errors=latest_errors, details=blank_details)

    # Pinned high-water / rollback / replacement detection.
    rollback_errors: list[dict[str, Any]] = []
    minimum = max(int(config.expected_min_sequence or 0), int(high_water.get("last_verified_sequence") or 0))
    if int(head["sequence"]) < minimum:
        rollback_errors.append({"code": OUTCOME_ROLLBACK, "message": f"latest sequence {head['sequence']} is below pinned high-water/minimum {minimum}"})
    pinned_seq = high_water.get("last_verified_sequence")
    pinned_id = high_water.get("last_verified_checkpoint_id")
    pinned_hash = high_water.get("last_verified_checkpoint_hash")
    if type(pinned_seq) is int and pinned_seq >= 1:
        anchor_cp = seen.get(pinned_seq)
        if anchor_cp is None:
            rollback_errors.append({"code": OUTCOME_ROLLBACK, "message": f"previously verified checkpoint sequence {pinned_seq} is missing from history"})
        else:
            if pinned_id and anchor_cp["checkpoint_id"] != pinned_id:
                rollback_errors.append({"code": OUTCOME_CONFLICT, "sequence": pinned_seq, "message": "previously verified checkpoint id was replaced"})
            if pinned_hash and anchor_cp["checkpoint_hash"] != pinned_hash:
                rollback_errors.append({"code": OUTCOME_CONFLICT, "sequence": pinned_seq, "message": "previously verified checkpoint hash was replaced"})
    if rollback_errors:
        outcome = OUTCOME_ROLLBACK if rollback_errors[0]["code"] == OUTCOME_ROLLBACK else OUTCOME_CONFLICT
        return _result(outcome, mode=mode, message=rollback_errors[0]["message"], config=config, checkpoints=items, errors=rollback_errors, details=blank_details)

    # Freshness (optional policy / pinned high-water).
    stale_errors: list[dict[str, Any]] = []
    if config.max_checkpoint_age_seconds is not None:
        age = current - int(head["created_at"])
        if age > config.max_checkpoint_age_seconds:
            stale_errors.append({"code": OUTCOME_STALE, "age_seconds": age, "maximum": config.max_checkpoint_age_seconds, "message": "latest checkpoint is stale"})
        if int(head["created_at"]) > current + config.max_clock_skew_seconds:
            stale_errors.append({"code": OUTCOME_STALE, "message": "latest checkpoint timestamp is in the future beyond allowed clock skew"})
    if stale_errors:
        return _result(OUTCOME_STALE, mode=mode, message="latest checkpoint is stale relative to verifier policy", config=config, checkpoints=items, errors=stale_errors, details=blank_details)

    outcome = OUTCOME_VALID_REMOTE if mode == "remote" else OUTCOME_VALID_OFFLINE
    message = (
        "checkpoint chain is valid and was retrieved from the pinned remote provider"
        if mode == "remote" else
        "offline checkpoint bundle chain is valid against pinned key/identity (local trust only; no remote retrieval)"
    )
    return _result(
        outcome, mode=mode, message=message, config=config, checkpoints=items,
        details={**blank_details, "first_sequence": sequences[0], "head_sequence": head["sequence"], "head_checkpoint_id": head["checkpoint_id"], "head_checkpoint_hash": head["checkpoint_hash"], "checked_at": current},
    )


def verify_offline_bundle(
    config: PinnedVerifierConfig,
    bundle: Mapping[str, Any] | list[Any],
    *,
    now: int | None = None,
    pinned_state: Mapping[str, Any] | None = None,
    pinned_state_path: str | None = None,
) -> dict[str, Any]:
    """Verify an exported checkpoint bundle without any network access."""
    if isinstance(bundle, list):
        checkpoints = bundle
        latest = max((cp for cp in checkpoints if isinstance(cp, Mapping) and type(cp.get("sequence")) is int), key=lambda c: c["sequence"], default=None)
    elif isinstance(bundle, Mapping):
        checkpoints = bundle.get("checkpoints")
        latest = bundle.get("latest")
        if latest is None and isinstance(checkpoints, list) and checkpoints:
            valid = [cp for cp in checkpoints if isinstance(cp, Mapping) and type(cp.get("sequence")) is int]
            latest = max(valid, key=lambda c: c["sequence"], default=None) if valid else None
    else:
        return _result(OUTCOME_INVALID_BUNDLE, mode="offline", message="checkpoint bundle must be a list or an object with a checkpoints list", config=config)
    if not isinstance(checkpoints, list):
        return _result(OUTCOME_INVALID_BUNDLE, mode="offline", message="bundle.checkpoints must be a list", config=config)
    try:
        return _verify_checkpoints(config, checkpoints, latest, now=now, pinned_state=pinned_state, pinned_state_path=pinned_state_path, mode="offline")
    except VerifierConfigError as exc:
        return _result(exc.code, mode="offline", message=exc.message, config=config)


class _RemoteReadError(RuntimeError):
    def __init__(self, outcome: str, message: str):
        super().__init__(message)
        self.outcome = outcome
        self.message = message


def _remote_get(config: PinnedVerifierConfig, token: str, session: Any, path: str, *, allow_404: bool = False) -> tuple[int, Any]:
    url = config.provider_url.rstrip("/") + path
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    attempts = config.max_retries + 1
    last_detail = "unknown"
    for attempt in range(attempts):
        try:
            response = session.get(url, headers=headers, timeout=float(config.timeout_seconds))
        except requests.Timeout:
            last_detail = "timeout"
            if attempt + 1 < attempts:
                time.sleep(min(config.retry_backoff_seconds * (2 ** attempt), 2.0))
                continue
            raise _RemoteReadError(OUTCOME_UNAVAILABLE, "remote provider request timed out") from None
        except requests.RequestException as exc:
            last_detail = type(exc).__name__
            if attempt + 1 < attempts:
                time.sleep(min(config.retry_backoff_seconds * (2 ** attempt), 2.0))
                continue
            raise _RemoteReadError(OUTCOME_UNAVAILABLE, f"remote provider unreachable: {type(exc).__name__}") from None
        status = int(response.status_code)
        if status in (401, 403):
            raise _RemoteReadError(OUTCOME_UNAVAILABLE, f"remote provider rejected verifier credentials (HTTP {status})")
        if allow_404 and status == 404:
            return status, None
        if status in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
            time.sleep(min(config.retry_backoff_seconds * (2 ** attempt), 2.0))
            continue
        if status != 200:
            raise _RemoteReadError(OUTCOME_UNAVAILABLE, f"remote provider returned HTTP {status}")
        try:
            return status, response.json()
        except ValueError:
            raise _RemoteReadError(OUTCOME_UNAVAILABLE, "remote provider returned non-JSON response") from None
    raise _RemoteReadError(OUTCOME_UNAVAILABLE, f"remote provider unavailable: {last_detail}")


def verify_remote(
    config: PinnedVerifierConfig,
    *,
    now: int | None = None,
    pinned_state: Mapping[str, Any] | None = None,
    pinned_state_path: str | None = None,
    session: Any = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Read-only verification against the pinned remote provider. Never publishes/mutates."""
    try:
        token = config.resolve_token(environ)
    except VerifierConfigError as exc:
        return _result(exc.code, mode="remote", message=exc.message, config=config)
    client = session or requests.Session()
    try:
        _, health = _remote_get(config, token, client, "/v1/health")
        if isinstance(health, Mapping) and health.get("healthy") is False:
            raise _RemoteReadError(OUTCOME_UNAVAILABLE, "remote provider health endpoint reported unhealthy")
        _, metadata = _remote_get(config, token, client, "/v1/anchor")
        if not isinstance(metadata, Mapping):
            raise _RemoteReadError(OUTCOME_INVALID_BUNDLE, "remote provider metadata is not an object")
        identity_errors: list[dict[str, Any]] = []
        for field_name, expected in (
            ("provider_identity", config.provider_id), ("application_id", config.application_id),
            ("network", config.network), ("anchor_id", config.anchor_id),
            ("public_key", config.expected_public_key_b64),
        ):
            if metadata.get(field_name) != expected:
                identity_errors.append({"code": OUTCOME_IDENTITY_MISMATCH, "field": field_name, "message": f"remote metadata {field_name} does not match pinned configuration"})
        if identity_errors:
            return _result(OUTCOME_IDENTITY_MISMATCH, mode="remote", message="remote provider identity/public key does not match pinned configuration", config=config, errors=identity_errors, details={"remote_provider_unavailable": False, "independently_retrieved": False})
        _, listing = _remote_get(config, token, client, "/v1/checkpoints")
        if isinstance(listing, Mapping):
            checkpoints = listing.get("checkpoints")
        else:
            checkpoints = listing
        if not isinstance(checkpoints, list):
            return _result(OUTCOME_INVALID_BUNDLE, mode="remote", message="remote checkpoint listing is not a list", config=config, details={"remote_provider_unavailable": False, "independently_retrieved": True})
        # latest may be 404 when no checkpoint exists: that is incomplete history, not success.
        status, latest = _remote_get(config, token, client, "/v1/checkpoints/latest", allow_404=True)
        if status == 404:
            latest = None
        return _verify_checkpoints(config, checkpoints, latest, now=now, pinned_state=pinned_state, pinned_state_path=pinned_state_path, mode="remote")
    except _RemoteReadError as exc:
        return _result(exc.outcome, mode="remote", message=exc.message, config=config, details={"independently_retrieved": False, "remote_provider_unavailable": exc.outcome == OUTCOME_UNAVAILABLE})
    except VerifierConfigError as exc:
        return _result(exc.code, mode="remote", message=exc.message, config=config)
    except Exception as exc:  # noqa: BLE001 - never report an unexpected failure as valid
        return _result(OUTCOME_UNAVAILABLE, mode="remote", message=f"remote verification failed: {type(exc).__name__}", config=config, details={"independently_retrieved": False, "remote_provider_unavailable": True})


def export_bundle(checkpoints: list[Mapping[str, Any]], *, latest: Mapping[str, Any] | None = None, metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Create a portable offline bundle (no secrets)."""
    items = [dict(cp) for cp in checkpoints]
    if latest is None and items:
        valid = [cp for cp in items if type(cp.get("sequence")) is int]
        latest = max(valid, key=lambda c: c["sequence"]) if valid else None
    return {"bundle_version": "cipherus-checkpoint-bundle-v1", "checkpoints": items, "latest": dict(latest) if isinstance(latest, Mapping) else None, "metadata": dict(metadata or {})}
