"""Local-development authentication adapter for CIPHERUS M014.

This is an explicit, opt-in local-development adapter, NOT a production identity
provider. It separates authentication (operator identity + password/session) from
authorization (role -> permission checks enforced by the API server).

Security properties:
- passwords stored only as PBKDF2-HMAC-SHA256 hashes with per-operator random salt;
- session tokens generated with 256-bit randomness and stored only as SHA-256 hashes;
- session TTL, explicit revocation and inactive-operator checks fail closed;
- persistent failed-login counters + lockout rate limiting (per operator and source);
- generic invalid-credential errors, no password/token values in audit events/logs.

Production identity-provider integration (OIDC/SAML/mTLS) is a documented blocker;
no fake production authentication is implemented here.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

AUTH_MODE_LOCAL_DEV = "local_dev_sessions"
AUTH_MODE_LEGACY = "legacy_token_or_loopback"
ROLES = ("viewer", "operator", "approver", "admin")

# Authorization is separate from authentication: roles map to explicit permissions.
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({
        "system.read", "operations.read", "session.read", "session.revoke",
    }),
    "operator": frozenset({
        "system.read", "operations.read", "session.read", "session.revoke", "copilot.use",
    }),
    "approver": frozenset({
        "system.read", "operations.read", "session.read", "session.revoke", "copilot.use",
    }),
    "admin": frozenset({
        "system.read", "operations.read", "session.read", "session.revoke", "copilot.use",
    }),
}
# Reserved future permissions are deliberately NOT granted to any HTTP endpoint in M014.
RESERVED_FUTURE_PERMISSIONS = frozenset({"workflow.prepare", "workflow.approve", "workflow.execute", "auth.manage"})

_OPERATOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")


class AuthError(RuntimeError):
    def __init__(self, code: str, message: str, *, status: int = 401, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = int(status)
        self.retry_after = retry_after


@dataclass(frozen=True)
class AuthConfig:
    mode: str = AUTH_MODE_LOCAL_DEV
    db_path: str = ".state/ui_auth.sqlite3"
    session_ttl_seconds: int = 3600
    max_failed_attempts: int = 5
    attempt_window_seconds: int = 300
    lockout_seconds: int = 300
    pbkdf2_iterations: int = 200_000

    def validate(self) -> None:
        if self.mode != AUTH_MODE_LOCAL_DEV:
            raise AuthError("invalid_auth_config", f"unsupported local auth mode {self.mode!r}", status=500)
        if not isinstance(self.db_path, str) or not self.db_path:
            raise AuthError("invalid_auth_config", "auth.db_path must be a non-empty path", status=500)
        for name, low, high in (
            ("session_ttl_seconds", 60, 86400), ("max_failed_attempts", 2, 20),
            ("attempt_window_seconds", 10, 86400), ("lockout_seconds", 1, 86400),
            ("pbkdf2_iterations", 50_000, 2_000_000),
        ):
            value = getattr(self, name)
            if type(value) is not int or not (low <= value <= high):
                raise AuthError("invalid_auth_config", f"auth.{name} must be an integer in {low}..{high}", status=500)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> "AuthConfig":
        data = dict(data or {})
        allowed = set(cls.__dataclass_fields__)
        unknown = set(data) - allowed
        if unknown:
            raise AuthError("invalid_auth_config", f"unknown auth config field(s): {sorted(unknown)}", status=500)
        config = cls(**data)
        config.validate()
        return config


_AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS operators (
    operator_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    pbkdf2_iterations INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    operator_id TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    revoked_at INTEGER,
    source TEXT
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_operator ON auth_sessions(operator_id, expires_at);
CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_key TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL,
    first_failed_at INTEGER NOT NULL,
    locked_until INTEGER
);
CREATE TABLE IF NOT EXISTS auth_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    operator_id TEXT,
    source TEXT,
    detail_json TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS auth_events_no_update BEFORE UPDATE ON auth_events
BEGIN SELECT RAISE(ABORT, 'auth events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_events_no_delete BEFORE DELETE ON auth_events
BEGIN SELECT RAISE(ABORT, 'auth events are append-only'); END;
"""


def _hash_password(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))


def _hash_token(token: str) -> str:
    return hashlib.sha256(("cipherus-ui-session-v1\n" + token).encode("utf-8")).hexdigest()


def _validate_password(password: Any) -> str:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 256:
        raise AuthError("invalid_password_policy", "password must be a string of 12..256 characters", status=400)
    return password


def permissions_for_role(role: str) -> list[str]:
    return sorted(ROLE_PERMISSIONS.get(role, frozenset()))


def required_permission(method: str, path: str) -> str:
    """Map an API request to a single authorization permission (server-side)."""
    method = method.upper()
    if path == "/v1/auth/session":
        return "session.read"
    if path == "/v1/auth/logout":
        return "session.revoke"
    if path in ("/v1/copilot/status", "/v1/copilot/providers/health", "/v1/copilot/metadata", "/v1/copilot/tools"):
        return "system.read"
    if path.startswith("/v1/copilot/"):
        return "copilot.use"
    if path.startswith("/v1/ui/"):
        return "operations.read"
    # Unknown /v1 routes still require authentication; authorization is fail-closed.
    return "system.read"


class LocalDevAuthService:
    """SQLite-backed local-development operator authentication + session service."""

    def __init__(self, db_path: str | Path, *, config: AuthConfig | None = None, clock: Callable[[], float] = time.time):
        self.config = config or AuthConfig(db_path=str(db_path))
        if str(self.config.db_path) != str(db_path):
            # Explicit path wins for callers building from CLI/tests; keep validated settings.
            self.config = AuthConfig(
                mode=self.config.mode, db_path=str(db_path), session_ttl_seconds=self.config.session_ttl_seconds,
                max_failed_attempts=self.config.max_failed_attempts, attempt_window_seconds=self.config.attempt_window_seconds,
                lockout_seconds=self.config.lockout_seconds, pbkdf2_iterations=self.config.pbkdf2_iterations,
            )
        self.config.validate()
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        conn = self._connect()
        try:
            conn.executescript(_AUTH_SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise AuthError("invalid_timestamp", "now must be a non-negative integer", status=400)
        return current

    @staticmethod
    def _event(conn: sqlite3.Connection, *, now: int, event_type: str, operator_id: str | None, source: str | None, detail: Mapping[str, Any] | None = None) -> None:
        # Event details never include passwords or raw session tokens.
        conn.execute(
            "INSERT INTO auth_events (timestamp, event_type, operator_id, source, detail_json) VALUES (?, ?, ?, ?, ?)",
            (now, event_type, operator_id, (source or "")[:64] or None, json.dumps(dict(detail or {}), sort_keys=True, separators=(",", ":"))[:2000]),
        )

    def create_operator(
        self, *, operator_id: str, display_name: str, role: str, password: str, active: bool = True, now: int | None = None,
    ) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(operator_id, str) or not _OPERATOR_ID_RE.fullmatch(operator_id):
            raise AuthError("invalid_operator_id", "operator_id must match [A-Za-z0-9][A-Za-z0-9._-]{2,63}", status=400)
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
            raise AuthError("invalid_display_name", "display_name must be a non-empty string up to 128 characters", status=400)
        if role not in ROLES:
            raise AuthError("invalid_role", f"role must be one of {ROLES}", status=400)
        password = _validate_password(password)
        salt = secrets.token_bytes(16)
        iterations = self.config.pbkdf2_iterations
        digest = _hash_password(password, salt, iterations)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM operators WHERE operator_id = ?", (operator_id,)).fetchone() is not None:
                conn.execute("ROLLBACK")
                raise AuthError("operator_exists", f"operator {operator_id!r} already exists", status=409)
            conn.execute(
                "INSERT INTO operators (operator_id, display_name, role, password_hash, password_salt, pbkdf2_iterations, active, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (operator_id, display_name.strip(), role, digest.hex(), salt.hex(), iterations, 1 if active else 0, current, current),
            )
            self._event(conn, now=current, event_type="operator_created", operator_id=operator_id, source="cli", detail={"role": role, "active": bool(active)})
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        return {"operator_id": operator_id, "display_name": display_name.strip(), "role": role, "active": bool(active), "created_at": current, "password_stored": "pbkdf2_hmac_sha256"}

    def list_operators(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT operator_id, display_name, role, active, created_at, updated_at FROM operators ORDER BY operator_id").fetchall()
            return [dict(row) | {"active": bool(row["active"])} for row in rows]
        finally:
            conn.close()

    def _check_lockout(self, conn: sqlite3.Connection, key: str, now: int) -> None:
        row = conn.execute("SELECT * FROM login_attempts WHERE attempt_key = ?", (key,)).fetchone()
        if row is None:
            return
        if int(row["locked_until"] or 0) > now:
            raise AuthError("rate_limited", "too many failed login attempts; try again later", status=429, retry_after=max(1, int(row["locked_until"]) - now))
        if now - int(row["first_failed_at"]) > self.config.attempt_window_seconds:
            conn.execute("DELETE FROM login_attempts WHERE attempt_key = ?", (key,))

    def _record_failure(self, conn: sqlite3.Connection, key: str, now: int) -> None:
        row = conn.execute("SELECT * FROM login_attempts WHERE attempt_key = ?", (key,)).fetchone()
        if row is None or now - int(row["first_failed_at"]) > self.config.attempt_window_seconds:
            conn.execute(
                "INSERT OR REPLACE INTO login_attempts (attempt_key, failed_count, first_failed_at, locked_until) VALUES (?, ?, ?, ?)",
                (key, 1, now, None),
            )
            return
        count = int(row["failed_count"]) + 1
        locked_until = now + self.config.lockout_seconds if count >= self.config.max_failed_attempts else None
        conn.execute(
            "UPDATE login_attempts SET failed_count = ?, locked_until = COALESCE(?, locked_until) WHERE attempt_key = ?",
            (count, locked_until, key),
        )

    def authenticate(self, operator_id: Any, password: Any, *, source: str = "loopback", now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(operator_id, str) or not isinstance(password, str) or not operator_id or len(operator_id) > 64 or len(password) > 256:
            raise AuthError("invalid_credentials", "invalid operator credentials", status=401)
        key = f"{operator_id}|{(source or 'unknown')[:64]}"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._check_lockout(conn, key, current)
            row = conn.execute("SELECT * FROM operators WHERE operator_id = ?", (operator_id,)).fetchone()
            # Always perform a PBKDF2 computation to reduce account-existence timing differences.
            iterations = int(row["pbkdf2_iterations"]) if row is not None else self.config.pbkdf2_iterations
            salt = bytes.fromhex(row["password_salt"]) if row is not None else b"\x00" * 16
            expected = bytes.fromhex(row["password_hash"]) if row is not None else b"\x00" * 32
            candidate = _hash_password(password, salt, iterations)
            valid = hmac.compare_digest(candidate, expected) and row is not None and bool(row["active"])
            if not valid:
                self._record_failure(conn, key, current)
                self._event(conn, now=current, event_type="login_failed", operator_id=operator_id if row is not None else None, source=source, detail={"reason": "invalid_credentials"})
                conn.execute("COMMIT")
                raise AuthError("invalid_credentials", "invalid operator credentials", status=401)
            conn.execute("DELETE FROM login_attempts WHERE attempt_key = ?", (key,))
            token = secrets.token_urlsafe(32)
            token_hash = _hash_token(token)
            expires_at = current + self.config.session_ttl_seconds
            conn.execute(
                "INSERT INTO auth_sessions (token_hash, operator_id, role, created_at, expires_at, last_seen_at, revoked_at, source) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (token_hash, operator_id, row["role"], current, expires_at, current, (source or "")[:64] or None),
            )
            self._event(conn, now=current, event_type="login_succeeded", operator_id=operator_id, source=source, detail={"role": row["role"], "expires_at": expires_at})
            conn.execute("COMMIT")
        except AuthError:
            raise
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        return {
            "session_token": token,
            "expires_at": expires_at,
            "operator": {
                "operator_id": row["operator_id"], "display_name": row["display_name"], "role": row["role"],
                "permissions": permissions_for_role(row["role"]),
            },
            "auth_mode": AUTH_MODE_LOCAL_DEV,
            "production_identity_provider": False,
        }

    def resolve_session(self, token: Any, *, now: int | None = None, touch: bool = True) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(token, str) or not token or len(token) > 256:
            raise AuthError("authentication_required", "valid operator session required", status=401)
        token_hash = _hash_token(token)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT s.token_hash, s.operator_id, s.role, s.created_at, s.expires_at, s.revoked_at, s.last_seen_at, o.display_name, o.active, o.role AS current_role "
                "FROM auth_sessions s JOIN operators o ON o.operator_id = s.operator_id WHERE s.token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None or row["revoked_at"] is not None or not bool(row["active"]) or int(row["expires_at"]) <= current:
                # Fail closed: expired/revoked/inactive/unknown sessions are indistinguishable to callers.
                raise AuthError("authentication_required", "operator session is missing, expired or revoked", status=401)
            if touch:
                conn.execute("UPDATE auth_sessions SET last_seen_at = ? WHERE token_hash = ?", (current, token_hash))
            return {
                "operator_id": row["operator_id"], "display_name": row["display_name"], "role": row["current_role"],
                "permissions": permissions_for_role(row["current_role"]),
                "session_created_at": int(row["created_at"]), "expires_at": int(row["expires_at"]),
                "auth_mode": AUTH_MODE_LOCAL_DEV, "production_identity_provider": False,
            }
        finally:
            conn.close()

    def revoke_session(self, token: Any, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(token, str) or not token:
            raise AuthError("authentication_required", "valid operator session required", status=401)
        token_hash = _hash_token(token)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT operator_id, revoked_at, expires_at FROM auth_sessions WHERE token_hash = ?", (token_hash,)).fetchone()
            if row is None or row["revoked_at"] is not None or int(row["expires_at"]) <= current:
                conn.execute("ROLLBACK")
                raise AuthError("authentication_required", "operator session is missing, expired or revoked", status=401)
            conn.execute("UPDATE auth_sessions SET revoked_at = ? WHERE token_hash = ?", (current, token_hash))
            self._event(conn, now=current, event_type="logout", operator_id=row["operator_id"], source=None, detail={})
            conn.execute("COMMIT")
            return {"revoked": True}
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def authorize(self, operator: Mapping[str, Any], permission: str) -> None:
        role = operator.get("role") if isinstance(operator, Mapping) else None
        if role not in ROLE_PERMISSIONS:
            raise AuthError("forbidden_role", "operator role is not authorized for this operation", status=403)
        if permission not in ROLE_PERMISSIONS[role]:
            raise AuthError("forbidden_role", f"role {role!r} lacks permission {permission!r}", status=403)

    def session_status(self, token: Any, *, now: int | None = None) -> dict[str, Any]:
        operator = self.resolve_session(token, now=now)
        return {"authenticated": True, "operator": operator, "auth_mode": AUTH_MODE_LOCAL_DEV, "production_identity_provider": False, "role_permissions": permissions_for_role(operator["role"])}

    def auth_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or not (1 <= limit <= 500):
            raise AuthError("invalid_limit", "limit must be 1..500", status=400)
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM auth_events ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
            return [dict(row) for row in reversed(rows)]
        finally:
            conn.close()


def build_auth_from_config(config: Mapping[str, Any] | None, *, clock: Callable[[], float] = time.time) -> LocalDevAuthService | None:
    """Build optional local-dev auth service from top-level config['auth'] (None = legacy mode)."""
    if not isinstance(config, Mapping) or "auth" not in config or config.get("auth") is None:
        return None
    raw = config.get("auth")
    if not isinstance(raw, Mapping):
        raise AuthError("invalid_auth_config", "auth config must be an object", status=500)
    if raw.get("enabled") is False:
        return None
    spec = dict(raw)
    spec.pop("enabled", None)
    auth_config = AuthConfig.from_mapping(spec)
    return LocalDevAuthService(auth_config.db_path, config=auth_config, clock=clock)
