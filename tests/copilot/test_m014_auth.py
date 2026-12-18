"""M014 local-development auth/RBAC/session/rate-limit and API security tests."""
from __future__ import annotations

import json
import sqlite3
import time

import requests
import pytest

from cipherus import cli
from cipherus.copilot.api import CopilotAPI, CopilotHttpServer
from cipherus.copilot.auth import (
    AUTH_MODE_LOCAL_DEV, AuthConfig, AuthError, LocalDevAuthService, permissions_for_role,
)
from cipherus.copilot.core import build_copilot_from_config


def _auth_service(tmp_path, *, now_ref=None, max_attempts=3, lockout=30, ttl=120):
    def clock():
        return now_ref[0] if now_ref is not None else 1800000000
    config = AuthConfig(
        db_path=str(tmp_path / "ui_auth.sqlite3"), session_ttl_seconds=ttl,
        max_failed_attempts=max_attempts, attempt_window_seconds=300, lockout_seconds=lockout, pbkdf2_iterations=50_000,
    )
    service = LocalDevAuthService(tmp_path / "ui_auth.sqlite3", config=config, clock=clock)
    service.create_operator(operator_id="viewer1", display_name="Read Only", role="viewer", password="viewer-password-123", now=clock())
    service.create_operator(operator_id="operator1", display_name="Ops Operator", role="operator", password="operator-password-123", now=clock())
    return service


def test_auth_service_password_hashing_sessions_expiry_revocation_and_role_permissions(tmp_path):
    now = [1800000000]
    service = _auth_service(tmp_path, now_ref=now)
    # Metadata listing never exposes password hash/salt and password is never stored in plaintext.
    listed = service.list_operators()
    assert {item["operator_id"] for item in listed} == {"viewer1", "operator1"}
    assert all("password_hash" not in item and "password_salt" not in item for item in listed)
    raw_db = (tmp_path / "ui_auth.sqlite3").read_bytes()
    assert b"viewer-password-123" not in raw_db and b"operator-password-123" not in raw_db
    # Duplicate and invalid inputs fail closed.
    try:
        service.create_operator(operator_id="viewer1", display_name="Dup", role="viewer", password="another-password-123")
        raise AssertionError("duplicate should fail")
    except AuthError as exc:
        assert exc.code == "operator_exists"
    for bad in ({"operator_id": "x", "role": "viewer", "password": "long-enough-password"}, {"operator_id": "valid_id", "role": "superadmin", "password": "long-enough-password"}, {"operator_id": "valid_id", "role": "viewer", "password": "short"}):
        try:
            service.create_operator(display_name="Bad", **bad)
            raise AssertionError(bad)
        except AuthError:
            pass
    # Successful login creates an opaque session token; raw token is not persisted.
    login = service.authenticate("operator1", "operator-password-123", source="127.0.0.1", now=now[0])
    token = login["session_token"]
    assert login["auth_mode"] == AUTH_MODE_LOCAL_DEV and login["production_identity_provider"] is False
    assert login["operator"]["role"] == "operator" and "copilot.use" in login["operator"]["permissions"]
    assert token not in (tmp_path / "ui_auth.sqlite3").read_bytes().decode("latin-1")
    resolved = service.resolve_session(token, now=now[0] + 1)
    assert resolved["operator_id"] == "operator1" and resolved["role"] == "operator"
    # Authorization is server-side role->permission mapping, independent from authentication.
    service.authorize(resolved, "operations.read")
    service.authorize(resolved, "copilot.use")
    viewer_login = service.authenticate("viewer1", "viewer-password-123", source="127.0.0.1", now=now[0])
    viewer = service.resolve_session(viewer_login["session_token"], now=now[0] + 1)
    service.authorize(viewer, "operations.read")
    try:
        service.authorize(viewer, "copilot.use")
        raise AssertionError("viewer must not use copilot")
    except AuthError as exc:
        assert exc.code == "forbidden_role" and exc.status == 403
    assert "workflow.execute" not in permissions_for_role("admin")
    # Session expiry and revocation fail closed.
    now[0] += 121
    try:
        service.resolve_session(token)
        raise AssertionError("expired session accepted")
    except AuthError as exc:
        assert exc.code == "authentication_required" and exc.status == 401
    now[0] = 1800000000 + 300
    fresh = service.authenticate("operator1", "operator-password-123", source="127.0.0.1", now=now[0])
    assert service.revoke_session(fresh["session_token"], now=now[0] + 1)["revoked"] is True
    try:
        service.resolve_session(fresh["session_token"], now=now[0] + 2)
        raise AssertionError("revoked session accepted")
    except AuthError as exc:
        assert exc.code == "authentication_required"
    # Auth events contain no passwords/tokens.
    events = json.dumps(service.auth_events(limit=100))
    assert "operator-password-123" not in events and token not in events and fresh["session_token"] not in events
    assert "login_succeeded" in events and "logout" in events and "operator_created" in events


def test_auth_rate_limiting_lockout_and_generic_failures(tmp_path):
    now = [1800000000]
    service = _auth_service(tmp_path, now_ref=now, max_attempts=3, lockout=30)
    for index in range(3):
        try:
            service.authenticate("operator1", "wrong-password", source="127.0.0.1", now=now[0] + index)
            raise AssertionError("bad credentials accepted")
        except AuthError as exc:
            assert exc.code == "invalid_credentials" and exc.status == 401
    # Fourth attempt is locked even with the correct password, and reports Retry-After.
    try:
        service.authenticate("operator1", "operator-password-123", source="127.0.0.1", now=now[0] + 3)
        raise AssertionError("locked account accepted")
    except AuthError as exc:
        assert exc.code == "rate_limited" and exc.status == 429 and exc.retry_after and exc.retry_after >= 1
    # Different source/operator is independent; after lockout expires, login succeeds.
    assert service.authenticate("operator1", "operator-password-123", source="127.0.0.2", now=now[0] + 4)["session_token"]
    now[0] += 35
    assert service.authenticate("operator1", "operator-password-123", source="127.0.0.1", now=now[0])["session_token"]
    # Unknown operator returns the same generic error shape as bad password.
    try:
        service.authenticate("nobody", "whatever-password", source="127.0.0.1", now=now[0])
        raise AssertionError("unknown operator accepted")
    except AuthError as exc:
        assert exc.code == "invalid_credentials" and exc.status == 401


def test_http_auth_login_session_rbac_logout_rate_limit_content_type_and_size(tmp_path, monkeypatch):
    now = [1800000000]
    clock = lambda: now[0]
    auth_db = tmp_path / "http_auth.sqlite3"
    config = {
        "audit": {"db_path": str(tmp_path / "http-audit.sqlite3"), "retention_days": 90},
        "providers": [{"type": "mock", "provider_id": "mock-auth-test"}],
        "auth": {"enabled": True, "mode": "local_dev_sessions", "db_path": str(auth_db), "session_ttl_seconds": 120,
                 "max_failed_attempts": 3, "attempt_window_seconds": 300, "lockout_seconds": 30, "pbkdf2_iterations": 50000},
    }
    core = build_copilot_from_config(config, clock=clock)
    assert core.auth_service is not None
    core.auth_service.create_operator(operator_id="viewer1", display_name="Viewer", role="viewer", password="viewer-password-123", now=now[0])
    core.auth_service.create_operator(operator_id="operator1", display_name="Operator", role="operator", password="operator-password-123", now=now[0])
    server = CopilotHttpServer(CopilotAPI(core), port=0).start()
    base = server.base_url
    try:
        # /ui-config.js announces local_dev_sessions auth mode without secrets.
        cfg_js = requests.get(base + "/ui-config.js", timeout=5).text
        assert '"authMode": "local_dev_sessions"' in cfg_js
        # Missing/invalid credentials are fail-closed for all API endpoints.
        for path in ("/v1/ui/overview", "/v1/ui/wallet", "/v1/ui/operations", "/v1/copilot/status", "/v1/copilot/metadata"):
            r = requests.get(base + path, timeout=5)
            assert r.status_code == 401 and r.json()["error"]["code"] == "authentication_required", path
        assert requests.post(base + "/v1/copilot/sessions", json={}, timeout=5).status_code == 401
        assert requests.get(base + "/v1/auth/session", timeout=5).status_code == 401
        # Invalid content types / malformed / extra-field / oversized login bodies.
        assert requests.post(base + "/v1/auth/login", data="operator_id=operator1&password=x", headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=5).status_code == 415
        bad_json = requests.post(base + "/v1/auth/login", data=b"{not-json", headers={"Content-Type": "application/json"}, timeout=5)
        assert bad_json.status_code == 400 and bad_json.json()["error"]["code"] == "invalid_json"
        extra = requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "x", "extra": True}, timeout=5)
        assert extra.status_code == 400 and extra.json()["error"]["code"] == "invalid_request"
        oversized = requests.post(base + "/v1/auth/login", data=b"{" + b" " * 70000 + b"}", headers={"Content-Type": "application/json"}, timeout=10)
        assert oversized.status_code == 413 and oversized.json()["error"]["code"] == "request_too_large"
        # Wrong credentials (generic, no token/password echo) then rate limit with Retry-After.
        wrong = requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "wrong-password"}, timeout=10)
        assert wrong.status_code == 401 and wrong.json()["error"]["code"] == "invalid_credentials"
        assert "wrong-password" not in wrong.text and "operator-password-123" not in wrong.text
        requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "wrong-password"}, timeout=10)
        requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "wrong-password"}, timeout=10)
        limited = requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "wrong-password"}, timeout=10)
        assert limited.status_code == 429 and limited.json()["error"]["code"] == "rate_limited" and int(limited.headers.get("Retry-After", "0")) >= 1
        # Successful login for operator and viewer (advance clock past lockout).
        now[0] += 35
        operator_login = requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "operator-password-123"}, timeout=10)
        assert operator_login.status_code == 200
        op_payload = operator_login.json()
        op_token = op_payload["session_token"]
        assert op_payload["ok"] is True and op_payload["operator"]["role"] == "operator"
        headers = {"Authorization": f"Bearer {op_token}"}
        session = requests.get(base + "/v1/auth/session", headers=headers, timeout=5).json()
        assert session["authenticated"] is True and session["operator"]["operator_id"] == "operator1" and session["auth_mode"] == "local_dev_sessions"
        assert op_token not in json.dumps(session)
        # Operator can read operational views and use Copilot, but no execution/admin endpoints exist.
        for path in ("/v1/ui/overview", "/v1/ui/wallet", "/v1/ui/trust", "/v1/ui/infrastructure", "/v1/ui/health", "/v1/ui/capabilities", "/v1/ui/operations", "/v1/copilot/status"):
            r = requests.get(base + path, headers=headers, timeout=10)
            assert r.status_code == 200 and r.json()["ok"] is True, (path, r.status_code, r.text[:200])
        parsed = requests.post(base + "/v1/copilot/parse-intent", json={"text": "Pay 15 TAZ to utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c on zcash-testnet for invoice INV-AUTH-1."}, headers=headers, timeout=10)
        assert parsed.status_code == 200 and parsed.json()["executable"] is False
        for path in ("/v1/copilot/execute", "/v1/copilot/approve", "/v1/ui/payments"):
            method = requests.post if path != "/v1/ui/payments" else requests.post
            r = method(base + path, json={}, headers=headers, timeout=5)
            assert r.status_code in (403, 405), (path, r.status_code)
        # Viewer can read operational views but is forbidden from Copilot actions (server-side RBAC).
        viewer_login = requests.post(base + "/v1/auth/login", json={"operator_id": "viewer1", "password": "viewer-password-123"}, timeout=10)
        viewer_token = viewer_login.json()["session_token"]
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
        assert requests.get(base + "/v1/ui/overview", headers=viewer_headers, timeout=10).status_code == 200
        forbidden = requests.post(base + "/v1/copilot/parse-intent", json={"text": "Pay 1 TAZ"}, headers=viewer_headers, timeout=10)
        assert forbidden.status_code == 403 and forbidden.json()["error"]["code"] == "forbidden_role"
        assert requests.post(base + "/v1/copilot/sessions", json={}, headers=viewer_headers, timeout=10).status_code == 403
        # Privilege escalation attempts via headers/body fields are ignored; role comes from server-side session/operator record.
        escalate = requests.get(base + "/v1/ui/overview", headers={"Authorization": f"Bearer {viewer_token}", "X-Role": "admin"}, timeout=10)
        assert escalate.status_code == 200 and "admin" not in json.dumps(escalate.json().get("operator", {}))
        assert requests.post(base + "/v1/copilot/parse-intent", json={"text": "Pay 1 TAZ", "role": "admin"}, headers={**viewer_headers, "X-Role": "admin"}, timeout=10).status_code == 403
        # POST invalid content type for authenticated state-changing Copilot request.
        bad_ct = requests.post(base + "/v1/copilot/parse-intent", data="text=hello", headers={**headers, "Content-Type": "text/plain"}, timeout=5)
        assert bad_ct.status_code == 415 and bad_ct.json()["error"]["code"] == "unsupported_media_type"
        # Logout revokes session; old token fails closed.
        logout = requests.post(base + "/v1/auth/logout", json={}, headers=headers, timeout=5)
        assert logout.status_code == 200 and logout.json()["revoked"] is True
        assert requests.get(base + "/v1/ui/overview", headers=headers, timeout=5).status_code == 401
        # Session expiry fails closed (auth clock advances).
        fresh_login = requests.post(base + "/v1/auth/login", json={"operator_id": "viewer1", "password": "viewer-password-123"}, timeout=10)
        fresh_token = fresh_login.json()["session_token"]
        now[0] += 121
        assert requests.get(base + "/v1/ui/overview", headers={"Authorization": f"Bearer {fresh_token}"}, timeout=5).status_code == 401
        # Responses/errors never contain raw session tokens or passwords.
        assert op_token not in json.dumps(requests.get(base + "/v1/auth/session", headers={"Authorization": "Bearer wrong"}, timeout=5).json())
        assert "operator-password-123" not in json.dumps(core.auth_service.auth_events(limit=100))
    finally:
        server.stop()


def test_cli_auth_operator_bootstrap_uses_password_file_and_never_prints_secret(tmp_path, capsys, monkeypatch):
    password_file = tmp_path / "operator-password.txt"
    password_file.write_text("VeryStrongTestPassword-123", encoding="utf-8")
    auth_db = tmp_path / "cli_auth.sqlite3"
    code = cli.main(["copilot", "auth-create-operator", "--auth-db", str(auth_db), "--operator-id", "alice", "--display-name", "Alice Operator", "--role", "operator", "--password-file", str(password_file), "--now", "1800000000"])
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert code == 0 and payload["ok"] is True and payload["operator_id"] == "alice" and payload["password_stored"] == "pbkdf2_hmac_sha256"
    assert "VeryStrongTestPassword-123" not in output and "password_hash" not in output
    code2 = cli.main(["copilot", "auth-list-operators", "--auth-db", str(auth_db)])
    listed = json.loads(capsys.readouterr().out)
    assert code2 == 0 and listed["operators"][0]["operator_id"] == "alice" and listed["operators"][0]["role"] == "operator"
    assert "password_hash" not in json.dumps(listed) and "password_salt" not in json.dumps(listed)
    monkeypatch.setenv("M014_TEST_OPERATOR_PASSWORD", "EnvProvidedPassword-456")
    code3 = cli.main(["copilot", "auth-create-operator", "--auth-db", str(auth_db), "--operator-id", "bob", "--role", "viewer", "--password-env", "M014_TEST_OPERATOR_PASSWORD"])
    out3 = capsys.readouterr().out
    assert code3 == 0 and "EnvProvidedPassword-456" not in out3
    # Password value as CLI argument is not supported by the parser.
    with pytest.raises(SystemExit):
        cli.main(["copilot", "auth-create-operator", "--auth-db", str(auth_db), "--operator-id", "carol", "--role", "viewer", "--password", "NoSuchFlag-123"])
    assert "NoSuchFlag-123" not in capsys.readouterr().out
