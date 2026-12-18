"""Authenticated, replay-protected administrative recovery authorization (Milestone 009).

Recovery transitions are no longer authorized by an arbitrary Python method call
or an unauthenticated actor string. Each recovery operation is described by a
canonical signed request statement:

* operation (RECOVERY_BEGIN / RECOVERY_COMPLETE / RECOVERY_RESUME / RECOVERY_DEGRADE)
* unique request_id, nonce, incident reference, reason
* target trusted checkpoint id + expected sequence
* requested affected records
* actor identity, creation/expiry timestamps

Administrators sign the request statement with their registered KMS Ed25519
key. Verification checks that the key belongs to an ACTIVE administrator
identity, the key is currently ACTIVE/not revoked/expired/retired, the
administrator role is active now and at signing time, and the delegation ledger
matches the signing key. High-risk RECOVERY_COMPLETE requires distinct
administrator approvals (quorum 2 by default). Requests and approvals are
append-only; a request id with different content is a conflict; duplicate
signatures/approvals are rejected; a request can be executed at most once.
Selected checkpoint validity/signature/application/network/sequence is verified
against the trust-anchor provider before execution.

Signing keys/private material never enter this module; callers provide a
signing function or an already-signed statement.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .identity import effective_key_status, role_assignments_at
from .key_provider import STATUS_ACTIVE
from .key_store import KeyStore
from .record_integrity import canonical_json
from .trust_anchor import evaluate_trust
from .trust_recovery import TrustError, TrustStateManager

RECOVERY_AUTH_SCHEMA_VERSION = "cipherus-recovery-auth-v1"
RECOVERY_AUTH_DOMAIN = "CIPHERUS-RECOVERY-AUTH-V1\n"
RECOVERY_EXEC_DOMAIN = "CIPHERUS-RECOVERY-AUTH-EXEC-V1\n"
ALLOWED_OPERATIONS = ("RECOVERY_BEGIN", "RECOVERY_COMPLETE", "RECOVERY_RESUME", "RECOVERY_DEGRADE")
_CHECKPOINT_ID_RE = re.compile(r"^cp_[0-9a-f]{24}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
ZERO_HASH = "0" * 64

_AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS recovery_auth_requests (
    request_id      TEXT PRIMARY KEY,
    operation       TEXT NOT NULL,
    statement_json  TEXT NOT NULL,
    payload_hash    TEXT NOT NULL,
    incident_ref    TEXT NOT NULL,
    reason          TEXT NOT NULL,
    checkpoint_id   TEXT NOT NULL,
    expected_sequence INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS recovery_auth_requests_no_update
BEFORE UPDATE ON recovery_auth_requests
BEGIN
    SELECT RAISE(ABORT, 'recovery auth requests are append-only');
END;
CREATE TRIGGER IF NOT EXISTS recovery_auth_requests_no_delete
BEFORE DELETE ON recovery_auth_requests
BEGIN
    SELECT RAISE(ABORT, 'recovery auth requests are append-only');
END;
CREATE TABLE IF NOT EXISTS recovery_auth_approvals (
    request_id      TEXT NOT NULL,
    identity_id     TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    statement_hash  TEXT NOT NULL,
    signature_hash  TEXT NOT NULL UNIQUE,
    approved_at     INTEGER NOT NULL,
    signed_json     TEXT NOT NULL,
    PRIMARY KEY (request_id, identity_id)
);
CREATE TRIGGER IF NOT EXISTS recovery_auth_approvals_no_update
BEFORE UPDATE ON recovery_auth_approvals
BEGIN
    SELECT RAISE(ABORT, 'recovery auth approvals are append-only');
END;
CREATE TRIGGER IF NOT EXISTS recovery_auth_approvals_no_delete
BEFORE DELETE ON recovery_auth_approvals
BEGIN
    SELECT RAISE(ABORT, 'recovery auth approvals are append-only');
END;
CREATE TABLE IF NOT EXISTS recovery_auth_executions (
    request_id      TEXT PRIMARY KEY,
    operation       TEXT NOT NULL,
    executed_at     INTEGER NOT NULL,
    result_state    TEXT,
    result_json     TEXT NOT NULL,
    previous_execution_hash TEXT NOT NULL,
    execution_hash  TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS recovery_auth_executions_no_update
BEFORE UPDATE ON recovery_auth_executions
BEGIN
    SELECT RAISE(ABORT, 'recovery auth executions are append-only');
END;
CREATE TRIGGER IF NOT EXISTS recovery_auth_executions_no_delete
BEFORE DELETE ON recovery_auth_executions
BEGIN
    SELECT RAISE(ABORT, 'recovery auth executions are append-only');
END;
"""


class RecoveryAuthError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, expected_len: int, field: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise RecoveryAuthError("invalid_signature", f"{field} is not canonical base64url")
    try:
        raw = base64.urlsafe_b64decode((value + "=" * (-len(value) % 4)).encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise RecoveryAuthError("invalid_signature", f"{field} is not valid base64url") from exc
    if len(raw) != expected_len or _b64url_encode(raw) != value:
        raise RecoveryAuthError("invalid_signature", f"{field} has an invalid length/encoding")
    return raw


def statement_signing_bytes(statement: Mapping[str, Any]) -> bytes:
    return (RECOVERY_AUTH_DOMAIN + canonical_json(dict(statement))).encode("utf-8")


def statement_payload_hash(statement: Mapping[str, Any]) -> str:
    return hashlib.sha256(statement_signing_bytes(statement)).hexdigest()


def validate_recovery_statement(statement: Any) -> dict[str, Any]:
    if not isinstance(statement, Mapping):
        raise RecoveryAuthError("invalid_statement", "recovery statement must be an object")
    st = dict(statement)
    expected = {
        "schema_version", "request_id", "operation", "actor_identity_id", "incident_ref", "reason",
        "checkpoint_id", "expected_sequence", "affected_records", "created_at", "expires_at", "nonce",
    }
    if set(st) != expected:
        raise RecoveryAuthError("invalid_statement", f"statement fields are invalid: expected {sorted(expected)}")
    if st["schema_version"] != RECOVERY_AUTH_SCHEMA_VERSION:
        raise RecoveryAuthError("invalid_statement", "unsupported recovery statement schema version")
    if not isinstance(st["request_id"], str):
        raise RecoveryAuthError("invalid_statement", "request_id must be a UUID string")
    try:
        uuid.UUID(st["request_id"])
    except (ValueError, AttributeError, TypeError) as exc:
        raise RecoveryAuthError("invalid_request_id", "request_id must be a UUID") from exc
    if st["operation"] not in ALLOWED_OPERATIONS:
        raise RecoveryAuthError("invalid_operation", f"operation must be one of {ALLOWED_OPERATIONS}")
    for name, limit in (("actor_identity_id", 128), ("incident_ref", 256), ("reason", 500)):
        value = st[name]
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise RecoveryAuthError("invalid_statement", f"{name} must be a non-empty string up to {limit} characters")
    if not isinstance(st["checkpoint_id"], str) or not _CHECKPOINT_ID_RE.fullmatch(st["checkpoint_id"]):
        raise RecoveryAuthError("invalid_statement", "checkpoint_id must look like cp_<24 lowercase hex>")
    if type(st["expected_sequence"]) is not int or st["expected_sequence"] < 1:
        raise RecoveryAuthError("invalid_statement", "expected_sequence must be a positive integer")
    records = st["affected_records"]
    if not isinstance(records, list) or len(records) > 64 or any(not isinstance(r, str) or not r or len(r) > 128 for r in records):
        raise RecoveryAuthError("invalid_statement", "affected_records must be a list of up to 64 short strings")
    if type(st["created_at"]) is not int or st["created_at"] < 0:
        raise RecoveryAuthError("invalid_statement", "created_at must be a non-negative integer")
    if type(st["expires_at"]) is not int or st["expires_at"] <= st["created_at"]:
        raise RecoveryAuthError("invalid_statement", "expires_at must be after created_at")
    if st["expires_at"] - st["created_at"] > 24 * 3600:
        raise RecoveryAuthError("invalid_statement", "recovery request validity may not exceed 24 hours")
    nonce_raw = _b64url_decode(st["nonce"], 32, "nonce")
    if len(nonce_raw) != 32:
        raise RecoveryAuthError("invalid_statement", "nonce must be 32 bytes")
    return st


def build_recovery_statement(
    operation: str,
    *,
    actor_identity_id: str,
    incident_ref: str,
    reason: str,
    checkpoint_id: str,
    expected_sequence: int,
    now: int,
    affected_records: list[str] | tuple[str, ...] = (),
    ttl_seconds: int = 1800,
    request_id: str | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    if operation not in ALLOWED_OPERATIONS:
        raise RecoveryAuthError("invalid_operation", f"operation must be one of {ALLOWED_OPERATIONS}")
    statement = {
        "schema_version": RECOVERY_AUTH_SCHEMA_VERSION,
        "request_id": request_id or str(uuid.uuid4()),
        "operation": operation,
        "actor_identity_id": actor_identity_id,
        "incident_ref": incident_ref,
        "reason": reason,
        "checkpoint_id": checkpoint_id,
        "expected_sequence": expected_sequence,
        "affected_records": sorted(set(affected_records)),
        "created_at": now,
        "expires_at": now + ttl_seconds,
        "nonce": nonce or _b64url_encode(secrets.token_bytes(32)),
    }
    return validate_recovery_statement(statement)


def verify_administrator_signature(
    statement: Mapping[str, Any],
    *,
    identity_id: str,
    key_id: str,
    signature_b64: str,
    key_store: KeyStore,
    now: int,
    required_role: str = "administrator",
) -> dict[str, Any]:
    """Verify that ``signature_b64`` is by an active registered administrator key."""
    st = validate_recovery_statement(statement)
    if not isinstance(identity_id, str) or not isinstance(key_id, str) or not isinstance(signature_b64, str):
        raise RecoveryAuthError("invalid_approval", "identity_id, key_id and signature are required")
    signature = _b64url_decode(signature_b64, 64, "signature")
    conn = key_store._connect()
    try:
        key = key_store.get_key_conn(conn, key_id)
        if key is None:
            raise RecoveryAuthError("unknown_approver_key", "recovery signing key is not registered")
        if key["identity_id"] != identity_id:
            raise RecoveryAuthError("key_identity_mismatch", "signing key does not belong to the stated administrator identity")
        identity = key_store.get_identity_conn(conn, identity_id)
        if identity is None:
            raise RecoveryAuthError("identity_not_found", "administrator identity is not registered")
        if identity["status"] != "ACTIVE":
            raise RecoveryAuthError("identity_not_active", f"administrator identity is {identity['status']}")
        if effective_key_status(key, now) != STATUS_ACTIVE:
            raise RecoveryAuthError("key_not_active", "administrator signing key is not currently ACTIVE")
        if key["material_deleted"]:
            raise RecoveryAuthError("key_material_deleted", "administrator signing key material was deleted")
        if key.get("activated_at") is None or key["activated_at"] > st["created_at"]:
            raise RecoveryAuthError("key_not_active_at_signing", "administrator key was not active when the statement was created")
        if st["created_at"] > now + 300:
            raise RecoveryAuthError("invalid_statement_time", "recovery statement creation time is in the future")
        if now > st["expires_at"]:
            raise RecoveryAuthError("request_expired", "recovery request has expired")
        if not role_assignments_at(conn, identity_id, required_role, now):
            raise RecoveryAuthError("role_not_authorized", f"identity is not currently authorized for required role {required_role!r}")
        if not role_assignments_at(conn, identity_id, required_role, st["created_at"]):
            raise RecoveryAuthError("role_not_authorized_at_signing", f"identity did not hold required role {required_role!r} at signing time")
        public_raw = _b64url_decode(key["public_key"], 32, "public_key")
        try:
            Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, statement_signing_bytes(st))
        except InvalidSignature as exc:
            raise RecoveryAuthError("invalid_signature", "recovery statement signature does not verify") from exc
        return {"identity_id": identity_id, "key_id": key_id, "signature": signature_b64, "statement": st}
    finally:
        conn.close()


def sign_recovery_statement(
    statement: Mapping[str, Any],
    *,
    signer: Any,
    key_store: KeyStore,
    identity_id: str,
    key_id: str,
    now: int,
) -> dict[str, Any]:
    """Create a signed approval document (offline/CLI helper; signing key never leaves caller)."""
    st = validate_recovery_statement(statement)
    # Refuse to sign if the identity/key is not currently an authorized administrator.
    probe = "-" * 86  # valid-length placeholder to run registry checks before signing
    try:
        verify_administrator_signature(st, identity_id=identity_id, key_id=key_id, signature_b64=_b64url_encode(b"\x00" * 64), key_store=key_store, now=now)
    except RecoveryAuthError as exc:
        if exc.code not in ("invalid_signature",):
            raise
    signing_bytes = statement_signing_bytes(st)
    if isinstance(signer, (bytes, bytearray)) and len(signer) == 32:
        signer = Ed25519PrivateKey.from_private_bytes(bytes(signer))
    if isinstance(signer, Ed25519PrivateKey):
        signature = signer.sign(signing_bytes)
    elif callable(signer):
        signature = signer(signing_bytes)
    elif hasattr(signer, "sign"):
        signature = signer.sign(signing_bytes)
    else:
        raise RecoveryAuthError("invalid_signer", "signer must be an Ed25519 private key or signing callable")
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise RecoveryAuthError("invalid_signer", "signer must return a 64-byte Ed25519 signature")
    return {
        "statement": st,
        "identity_id": identity_id,
        "key_id": key_id,
        "signature": _b64url_encode(bytes(signature)),
    }


class RecoveryAuthorizationService:
    """Stores signed recovery requests/approvals, enforces quorum/replay and executes manager transitions."""

    DEFAULT_QUORUM = {"RECOVERY_BEGIN": 1, "RECOVERY_COMPLETE": 2, "RECOVERY_RESUME": 1, "RECOVERY_DEGRADE": 1}

    def __init__(
        self,
        manager: TrustStateManager,
        key_store: KeyStore | str | Path,
        *,
        clock: Callable[[], float] = time.time,
        quorum: Mapping[str, int] | None = None,
        auth_db_path: str | Path | None = None,
        provider: Any = None,
        required_role: str = "administrator",
        expected_application_id: str = "cipherus",
        expected_network: str = "zcash-testnet",
    ):
        if not isinstance(manager, TrustStateManager):
            raise TypeError("manager must be a TrustStateManager")
        self.manager = manager
        self.key_store = key_store if isinstance(key_store, KeyStore) else KeyStore(key_store)
        self._clock = clock
        self.auth_db_path = Path(auth_db_path) if auth_db_path is not None else Path(manager.path)
        self.auth_db_path.parent.mkdir(parents=True, exist_ok=True)
        self.provider = provider
        self.alert_manager: Any = None
        self.required_role = required_role
        self.expected_application_id = expected_application_id
        self.expected_network = expected_network
        self._quorum = dict(self.DEFAULT_QUORUM)
        if quorum:
            for op, count in quorum.items():
                if op not in ALLOWED_OPERATIONS or type(count) is not int or count < 1:
                    raise RecoveryAuthError("invalid_config", "quorum mapping is invalid")
                self._quorum[op] = count
        self._authorization_token = manager.authorization_token_if_required()
        conn = self._connect()
        try:
            conn.executescript(_AUTH_SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.auth_db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise RecoveryAuthError("invalid_timestamp", "now must be a non-negative integer")
        return current

    def required_approvals(self, operation: str) -> int:
        if operation not in self._quorum:
            raise RecoveryAuthError("invalid_operation", f"unsupported recovery operation {operation!r}")
        return self._quorum[operation]

    def submit_approval(self, signed: Mapping[str, Any], *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(signed, Mapping):
            raise RecoveryAuthError("invalid_approval", "signed approval must be an object")
        if set(signed) != {"statement", "identity_id", "key_id", "signature"}:
            raise RecoveryAuthError("invalid_approval", "signed approval fields are invalid")
        statement = validate_recovery_statement(signed["statement"])
        verified = verify_administrator_signature(
            statement, identity_id=signed["identity_id"], key_id=signed["key_id"],
            signature_b64=signed["signature"], key_store=self.key_store, now=current,
            required_role=self.required_role,
        )
        payload_hash = statement_payload_hash(statement)
        statement_json = canonical_json(statement)
        signature_hash = hashlib.sha256(bytes.fromhex(payload_hash) + signed["signature"].encode("ascii")).hexdigest()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT * FROM recovery_auth_requests WHERE request_id = ?", (statement["request_id"],)).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash or existing["statement_json"] != statement_json:
                    conn.execute("ROLLBACK")
                    raise RecoveryAuthError("conflicting_recovery_request", "request_id already exists with different content")
            else:
                conn.execute(
                    "INSERT INTO recovery_auth_requests (request_id, operation, statement_json, payload_hash, incident_ref, reason, checkpoint_id, expected_sequence, created_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        statement["request_id"], statement["operation"], statement_json, payload_hash,
                        statement["incident_ref"], statement["reason"], statement["checkpoint_id"],
                        statement["expected_sequence"], statement["created_at"], statement["expires_at"],
                    ),
                )
            replay = conn.execute("SELECT request_id FROM recovery_auth_approvals WHERE signature_hash = ?", (signature_hash,)).fetchone()
            if replay is not None:
                conn.execute("ROLLBACK")
                raise RecoveryAuthError("approval_replayed", "this signed approval has already been submitted")
            existing_identity = conn.execute(
                "SELECT 1 FROM recovery_auth_approvals WHERE request_id = ? AND identity_id = ?",
                (statement["request_id"], verified["identity_id"]),
            ).fetchone()
            if existing_identity is not None:
                conn.execute("ROLLBACK")
                raise RecoveryAuthError("duplicate_approver_identity", "the same administrator identity cannot approve a request twice")
            conn.execute(
                "INSERT INTO recovery_auth_approvals (request_id, identity_id, key_id, statement_hash, signature_hash, approved_at, signed_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    statement["request_id"], verified["identity_id"], verified["key_id"], payload_hash,
                    signature_hash, current, canonical_json(dict(signed)),
                ),
            )
            count = int(conn.execute("SELECT COUNT(*) FROM recovery_auth_approvals WHERE request_id = ?", (statement["request_id"],)).fetchone()[0])
            conn.execute("COMMIT")
        except RecoveryAuthError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        required = self.required_approvals(statement["operation"])
        return {
            "request_id": statement["request_id"],
            "operation": statement["operation"],
            "approvals_count": count,
            "required_approvals": required,
            "ready": count >= required,
            "approver_identity_id": verified["identity_id"],
            "approver_key_id": verified["key_id"],
        }

    def request_status(self, request_id: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        conn = self._connect()
        try:
            req = conn.execute("SELECT * FROM recovery_auth_requests WHERE request_id = ?", (request_id,)).fetchone()
            if req is None:
                raise RecoveryAuthError("request_not_found", f"recovery request {request_id!r} not found")
            approvals = conn.execute("SELECT identity_id, key_id, approved_at, signature_hash FROM recovery_auth_approvals WHERE request_id = ? ORDER BY approved_at, identity_id", (request_id,)).fetchall()
            execution = conn.execute("SELECT * FROM recovery_auth_executions WHERE request_id = ?", (request_id,)).fetchone()
            return {
                "request_id": req["request_id"],
                "operation": req["operation"],
                "incident_ref": req["incident_ref"],
                "checkpoint_id": req["checkpoint_id"],
                "expected_sequence": req["expected_sequence"],
                "created_at": req["created_at"],
                "expires_at": req["expires_at"],
                "expired": current > req["expires_at"],
                "approvals": [dict(row) for row in approvals],
                "approvals_count": len(approvals),
                "required_approvals": self.required_approvals(req["operation"]),
                "executed": execution is not None,
                "execution": dict(execution) if execution is not None else None,
            }
        finally:
            conn.close()

    def pending_requests(self, *, now: int | None = None) -> list[dict[str, Any]]:
        current = self._now(now)
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT request_id FROM recovery_auth_requests r WHERE NOT EXISTS (SELECT 1 FROM recovery_auth_executions e WHERE e.request_id = r.request_id) ORDER BY created_at"
            ).fetchall()
            return [self.request_status(row["request_id"], now=current) for row in rows]
        finally:
            conn.close()

    def _verify_checkpoint_reference(self, statement: Mapping[str, Any], provider: Any) -> dict[str, Any]:
        anchor = provider or self.provider
        if anchor is None:
            raise RecoveryAuthError("trust_anchor_provider_required", "recovery authorization requires a configured trust anchor provider to verify the selected checkpoint")
        try:
            checkpoint = anchor.retrieve_checkpoint(statement["checkpoint_id"])
        except Exception as exc:  # noqa: BLE001
            raise RecoveryAuthError("checkpoint_unavailable", f"cannot retrieve selected checkpoint: {type(exc).__name__}") from exc
        if checkpoint is None:
            raise RecoveryAuthError("checkpoint_not_found", "selected trusted checkpoint was not found at the anchor provider")
        verification = anchor.verify_checkpoint(
            checkpoint, expected_application_id=self.expected_application_id, expected_network=self.expected_network
        )
        if not verification.valid:
            raise RecoveryAuthError("checkpoint_verification_failed", f"selected checkpoint failed verification: {verification.code}")
        if checkpoint["checkpoint_id"] != statement["checkpoint_id"]:
            raise RecoveryAuthError("checkpoint_mismatch", "selected checkpoint id does not match")
        if int(checkpoint["sequence"]) != int(statement["expected_sequence"]):
            raise RecoveryAuthError("checkpoint_sequence_mismatch", "selected checkpoint sequence does not match expected_sequence")
        return checkpoint

    def execute(
        self,
        request_id: str,
        *,
        now: int | None = None,
        verification_outcome: str | None = None,
        provider: Any = None,
        trusted_local_state: Any = None,
    ) -> dict[str, Any]:
        """Verify quorum/authorization/checkpoint and execute the manager transition exactly once."""
        current = self._now(now)
        from .security_runtime import active_runtime
        runtime = active_runtime()
        if runtime is not None and runtime.hardened and getattr(self, "_runtime_owner", None) is not runtime:
            raise RecoveryAuthError("hardened_recovery_service_untrusted", "recovery authorization service is not owned by the active hardened security runtime")
        conn = self._connect()
        try:
            req = conn.execute("SELECT * FROM recovery_auth_requests WHERE request_id = ?", (request_id,)).fetchone()
            if req is None:
                raise RecoveryAuthError("request_not_found", f"recovery request {request_id!r} not found")
            if conn.execute("SELECT 1 FROM recovery_auth_executions WHERE request_id = ?", (request_id,)).fetchone() is not None:
                raise RecoveryAuthError("request_already_executed", "recovery request has already been executed; replay is rejected")
            statement = validate_recovery_statement(json.loads(req["statement_json"]))
            if statement_payload_hash(statement) != req["payload_hash"]:
                raise RecoveryAuthError("request_integrity_error", "stored request payload hash does not match")
            if current > statement["expires_at"]:
                raise RecoveryAuthError("request_expired", "recovery request has expired")
            approvals = [dict(row) for row in conn.execute("SELECT * FROM recovery_auth_approvals WHERE request_id = ? ORDER BY identity_id", (request_id,)).fetchall()]
        finally:
            conn.close()
        required = self.required_approvals(statement["operation"])
        if len(approvals) < required:
            raise RecoveryAuthError("insufficient_approvals", f"recovery request needs {required} administrator approval(s), has {len(approvals)}")
        identities = [a["identity_id"] for a in approvals]
        if len(set(identities)) != len(identities):
            raise RecoveryAuthError("duplicate_approver_identity", "administrator approvals must be from distinct identities")
        if statement["actor_identity_id"] not in identities:
            raise RecoveryAuthError("actor_approval_required", "requesting administrator identity must be one of the approvers")
        # Re-verify current authorization, signature and statement binding at execution time.
        for approval in approvals:
            signed = json.loads(approval["signed_json"])
            if signed.get("identity_id") != approval["identity_id"] or signed.get("key_id") != approval["key_id"]:
                raise RecoveryAuthError("approval_integrity_error", "stored approval identity/key mismatch")
            if statement_payload_hash(signed.get("statement", {})) != req["payload_hash"]:
                raise RecoveryAuthError("approval_statement_mismatch", "approval statement does not match request")
            verify_administrator_signature(
                statement, identity_id=approval["identity_id"], key_id=approval["key_id"],
                signature_b64=signed["signature"], key_store=self.key_store, now=current,
                required_role=self.required_role,
            )
        checkpoint = self._verify_checkpoint_reference(statement, provider)
        operation = statement["operation"]
        actor = statement["actor_identity_id"]
        reason = statement["reason"]
        token = self._authorization_token if self._authorization_token is not None else self.manager.authorization_token_if_required()
        try:
            if operation == "RECOVERY_BEGIN":
                transition = self.manager.begin_recovery(
                    actor, reason, checkpoint_id=statement["checkpoint_id"],
                    checkpoint_sequence=statement["expected_sequence"],
                    affected_records=statement["affected_records"], now=current,
                    authorization_token=token,
                )
            elif operation == "RECOVERY_COMPLETE":
                if verification_outcome != "TRUSTED":
                    raise RecoveryAuthError("recovery_verification_required", "recovery completion requires verification_outcome='TRUSTED'")
                # Optional independent recomputation of local trust state at completion time.
                if trusted_local_state is not None:
                    anchor = provider or self.provider
                    evaluation = evaluate_trust(
                        trusted_local_state, anchor,
                        expected_application_id=checkpoint["application_id"], expected_network=checkpoint["network"],
                        public_key_b64=getattr(anchor, "anchor_public_key_b64", None),
                        last_seen_checkpoint_id=checkpoint["checkpoint_id"],
                        last_seen_checkpoint_sequence=checkpoint["sequence"],
                    )
                    if evaluation.outcome != "TRUSTED":
                        raise RecoveryAuthError("recovery_verification_required", f"local trust evaluation is {evaluation.outcome}, not TRUSTED")
                transition = self.manager.complete_recovery(
                    actor, reason, verification_outcome=verification_outcome,
                    checkpoint_id=statement["checkpoint_id"], checkpoint_sequence=statement["expected_sequence"],
                    affected_records=statement["affected_records"], now=current, authorization_token=token,
                )
            elif operation == "RECOVERY_RESUME":
                transition = self.manager.resume(actor, reason, now=current, authorization_token=token)
            elif operation == "RECOVERY_DEGRADE":
                transition = self.manager.degrade(actor, reason, affected_records=statement["affected_records"], now=current, authorization_token=token)
            else:  # pragma: no cover - validated
                raise RecoveryAuthError("invalid_operation", "unsupported recovery operation")
        except TrustError as exc:
            raise RecoveryAuthError(exc.code, exc.message) from exc
        result_state = transition.get("new_state") or (transition.get("state") or {}).get("state")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute("SELECT execution_hash FROM recovery_auth_executions ORDER BY rowid DESC LIMIT 1").fetchone()
            previous = last["execution_hash"] if last is not None else ZERO_HASH
            result_json = canonical_json({"request_id": request_id, "operation": operation, "new_state": result_state})
            execution_hash = hashlib.sha256((RECOVERY_EXEC_DOMAIN + canonical_json({
                "request_id": request_id, "operation": operation, "executed_at": current,
                "result_state": result_state, "result_json": result_json, "previous_execution_hash": previous,
            })).encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO recovery_auth_executions (request_id, operation, executed_at, result_state, result_json, previous_execution_hash, execution_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (request_id, operation, current, result_state, result_json, previous, execution_hash),
            )
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        alert_event = None
        if operation in ("RECOVERY_BEGIN", "RECOVERY_DEGRADE"):
            alert_event = "recovery_initiated"
        elif operation in ("RECOVERY_COMPLETE", "RECOVERY_RESUME"):
            alert_event = "recovery_completed"
        if alert_event and self.alert_manager is not None:
            try:
                self.alert_manager.emit(
                    alert_event, subject_id=request_id,
                    details={"operation": operation, "new_state": result_state, "checkpoint_id": statement["checkpoint_id"]},
                    now=current,
                )
            except Exception:  # noqa: BLE001 - alerting must not roll back a committed recovery transition
                pass
        return {
            "request_id": request_id,
            "operation": operation,
            "new_state": result_state,
            "trust_state": self.manager.current(),
            "checkpoint_id": statement["checkpoint_id"],
            "approvals_count": len(approvals),
            "required_approvals": required,
            "authorization": "authenticated_signed_quorum",
        }

    def verify_execution_log(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            rows = [dict(row) for row in conn.execute("SELECT * FROM recovery_auth_executions ORDER BY rowid ASC").fetchall()]
            conflicts = []
            if len({row["request_id"] for row in rows}) != len(rows):
                conflicts.append({"code": "duplicate_execution_request"})
            previous = ZERO_HASH
            errors: list[dict[str, Any]] = []
            for row in rows:
                if row["previous_execution_hash"] != previous:
                    errors.append({"code": "execution_link_mismatch", "request_id": row["request_id"]})
                computed = hashlib.sha256((RECOVERY_EXEC_DOMAIN + canonical_json({
                    "request_id": row["request_id"], "operation": row["operation"], "executed_at": row["executed_at"],
                    "result_state": row["result_state"], "result_json": row["result_json"],
                    "previous_execution_hash": row["previous_execution_hash"],
                })).encode("utf-8")).hexdigest()
                if computed != row["execution_hash"]:
                    errors.append({"code": "execution_hash_mismatch", "request_id": row["request_id"]})
                previous = row["execution_hash"]
            # Duplicate identities per request are prevented by PK; signature replay by UNIQUE.
            return {"valid": not errors and not conflicts, "executions": len(rows), "head_hash": previous, "errors": errors + conflicts}
        finally:
            conn.close()
