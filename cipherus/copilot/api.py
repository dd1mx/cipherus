"""API facade and local loopback HTTP surface for CIPHERUS Copilot (M012).

No endpoint exposes payment approval, signing, execution, broadcast, policy modification,
key administration, recovery or TrustGate changes. All operations are Copilot sessions,
natural-language draft preparation, deterministic explanations/summaries, history,
provider health and model/prompt metadata.
"""

from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import parse_qs, unquote, urlparse

from .auth import AUTH_MODE_LEGACY, AUTH_MODE_LOCAL_DEV, AuthError, required_permission
from .core import CopilotCore, CopilotError
from .security import redact_text
from .ui_views import UiViewService

_FORBIDDEN_PATH_RE = re.compile(
    r"(?i)^/(?:execute|approve|sign|broadcast|send|transfer|withdraw|payments?(?:/|$)|policies?(?:/|$)|keys?(?:/|$)|recovery(?:/|$)|trustgate(?:/|$)|audit/modify)"
)
_JSON_MAX_BODY = 65536
_UI_ROOT = (Path(__file__).resolve().parent / "ui").resolve()
_UI_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}
_LOOPBACK_API_BASE_RE = re.compile(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?$")


def _ui_public_config() -> dict[str, Any]:
    """Environment-based frontend configuration; loopback-only API base or same-origin default."""
    api_base = os.environ.get("CIPHERUS_UI_API_BASE", "").strip().rstrip("/")
    if api_base and not _LOOPBACK_API_BASE_RE.fullmatch(api_base):
        api_base = ""
    env_label = os.environ.get("CIPHERUS_UI_ENV_LABEL", "LOCAL DEVELOPMENT").strip()[:48] or "LOCAL DEVELOPMENT"
    return {
        "apiBase": api_base,
        "sameOriginDefault": not bool(api_base),
        "environmentLabel": env_label,
        "appVersion": "m013-ui-v1",
        "executionAuthority": "none",
    }


class CopilotAPI:
    def __init__(self, core: CopilotCore, auth: Any = None):
        if not isinstance(core, CopilotCore):
            raise TypeError("core must be a CopilotCore")
        self.core = core
        self.auth = auth if auth is not None else getattr(core, "auth_service", None)
        self.ui = UiViewService(core)

    @staticmethod
    def _ok(payload: Mapping[str, Any]) -> dict[str, Any]:
        return {"ok": True, **dict(payload), "execution_authority": "none", "secrets_included": False}

    @staticmethod
    def _body(body: Any, allowed: set[str], required: tuple[str, ...] = ()) -> dict[str, Any]:
        if body is None:
            body = {}
        if not isinstance(body, Mapping):
            raise CopilotError("invalid_request", "request body must be a JSON object")
        unknown = set(body) - allowed
        if unknown:
            raise CopilotError("invalid_request", f"unexpected request field(s): {sorted(unknown)}")
        missing = [name for name in required if name not in body]
        if missing:
            raise CopilotError("invalid_request", f"missing request field(s): {missing}")
        return dict(body)

    def create_session(self, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        data = self._body(body, {"metadata"})
        return self._ok(self.core.create_session(metadata=data.get("metadata")))

    def submit_request(self, session_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"message", "text"})
        if ("message" in data) == ("text" in data):
            raise CopilotError("invalid_request", "provide exactly one of message or text")
        message = data.get("message", data.get("text"))
        return self._ok(self.core.chat(session_id, message))

    def parse_intent(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "text", "invoice_record_id", "invoice_id"}, ("text",))
        return self._ok(self.core.parse_intent(
            data.get("session_id"), data["text"], invoice_record_id=data.get("invoice_record_id"),
            invoice_id=data.get("invoice_id"),
        ))

    def explain_policy(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "decision_id", "intent_id"})
        return self._ok(self.core.explain_policy(data.get("session_id"), decision_id=data.get("decision_id"), intent_id=data.get("intent_id")))

    def explain_invoice(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "record_id", "invoice_id"})
        return self._ok(self.core.explain_invoice(data.get("session_id"), record_id=data.get("record_id"), invoice_id=data.get("invoice_id")))

    def explain_risk(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "assessment_id", "invoice_record_id"})
        return self._ok(self.core.explain_risk(data.get("session_id"), assessment_id=data.get("assessment_id"), invoice_record_id=data.get("invoice_record_id")))

    def explain_payment(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "intent_id"}, ("intent_id",))
        return self._ok(self.core.explain_payment(data.get("session_id"), intent_id=data["intent_id"]))

    def treasury_summary(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "limit"})
        return self._ok(self.core.treasury_summary(data.get("session_id"), limit=data.get("limit", 20)))

    def explain_audit(self, body: Mapping[str, Any]) -> dict[str, Any]:
        data = self._body(body, {"session_id", "limit", "source"})
        return self._ok(self.core.explain_audit_summary(data.get("session_id"), limit=data.get("limit", 20), source=data.get("source", "copilot")))

    def get_history(self, session_id: str, *, limit: int = 50) -> dict[str, Any]:
        return self._ok(self.core.get_history(session_id, limit=limit))

    def provider_health(self) -> dict[str, Any]:
        return self._ok(self.core.provider_health())

    def metadata(self) -> dict[str, Any]:
        return self._ok(self.core.metadata())

    def status(self) -> dict[str, Any]:
        return self._ok(self.core.status())

    def tools(self) -> dict[str, Any]:
        return self._ok({"tools": self.core.tools.list_tools(), "forbidden_tools_not_exposed": True})

    # -- M013 read-only UI views (no execution/mutation endpoints) ---------
    @staticmethod
    def _view_call(func: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return CopilotAPI._ok(func(**kwargs))
        except ValueError as exc:
            raise CopilotError("invalid_request", str(exc)[:300]) from exc

    def ui_overview(self) -> dict[str, Any]:
        return self._view_call(self.ui.overview)

    def ui_payments(self, *, status: str | None = None, q: str | None = None, limit: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.payments, status=status, q=q, limit=limit)

    def ui_payment_detail(self, intent_id: str) -> dict[str, Any]:
        return self._view_call(self.ui.payment_detail, intent_id=intent_id)

    def ui_invoices(self, *, q: str | None = None, limit: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.invoices, q=q, limit=limit)

    def ui_invoice_detail(self, record_id: str) -> dict[str, Any]:
        return self._view_call(self.ui.invoice_detail, record_id=record_id)

    def ui_risk(self, *, q: str | None = None, limit: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.risk, q=q, limit=limit)

    def ui_risk_detail(self, assessment_id: str) -> dict[str, Any]:
        return self._view_call(self.ui.risk_detail, assessment_id=assessment_id)

    def ui_treasury(self, *, limit: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.treasury, limit=limit)

    def ui_approvals(self, *, limit: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.approvals, limit=limit)

    def ui_audit(self, *, limit: str | None = None, source: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.audit, limit=limit, source=source or "copilot")

    def ui_settings(self) -> dict[str, Any]:
        return self._view_call(self.ui.settings)

    def ui_wallet(self) -> dict[str, Any]:
        return self._view_call(self.ui.wallet)

    def ui_trust(self) -> dict[str, Any]:
        return self._view_call(self.ui.trust)

    def ui_infrastructure(self) -> dict[str, Any]:
        return self._view_call(self.ui.infrastructure)

    def ui_health(self) -> dict[str, Any]:
        return self._view_call(self.ui.health)

    def ui_capabilities(self) -> dict[str, Any]:
        return self._view_call(self.ui.capabilities)

    def ui_operations(self, *, status: str | None = None, q: str | None = None, limit: str | None = None) -> dict[str, Any]:
        return self._view_call(self.ui.operations_list, status=status, q=q, limit=limit)

    def ui_operation_detail(self, operation_id: str) -> dict[str, Any]:
        return self._view_call(self.ui.operation_detail, operation_id=operation_id)

    # -- M014 local-development authentication endpoints -------------------
    def _require_auth(self) -> Any:
        if self.auth is None:
            raise CopilotError("auth_not_enabled", "local-development authentication is not enabled")
        return self.auth

    def auth_login(self, operator_id: Any, password: Any, *, source: str = "loopback") -> dict[str, Any]:
        auth = self._require_auth()
        return self._ok(auth.authenticate(operator_id, password, source=source))

    def auth_session(self, token: str) -> dict[str, Any]:
        auth = self._require_auth()
        return self._ok(auth.session_status(token))

    def auth_logout(self, token: str) -> dict[str, Any]:
        auth = self._require_auth()
        return self._ok(auth.revoke_session(token))


class CopilotHttpServer:
    """Local-loopback JSON HTTP API. No execution endpoints exist by design."""

    def __init__(self, api: CopilotAPI, *, host: str = "127.0.0.1", port: int = 0, token: str | None = None):
        if not isinstance(api, CopilotAPI):
            raise TypeError("api must be a CopilotAPI")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("Copilot M012 HTTP API binds only to loopback in this milestone")
        if token is not None and (not isinstance(token, str) or not token):
            raise ValueError("token must be a non-empty string or None")
        self.api = api
        self.host = host
        self.port = int(port)
        self._token = token
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_bytes(self, status: int, body: bytes, content_type: str, *, csp: str | None = None, cache: str = "no-store", extra_headers: Mapping[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", cache)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
                if csp:
                    self.send_header("Content-Security-Policy", csp)
                for header_name, header_value in (extra_headers or {}).items():
                    self.send_header(str(header_name), str(header_value))
                self.end_headers()
                self.wfile.write(body)

            def _send(self, status: int, payload: Mapping[str, Any], *, extra_headers: Mapping[str, str] | None = None) -> None:
                body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
                self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers=extra_headers)

            @staticmethod
            def _ui_csp() -> str:
                config = _ui_public_config()
                connect = "'self'" + (f" {config['apiBase']}" if config.get("apiBase") else "")
                return (
                    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
                    "object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                    f"font-src 'self'; connect-src {connect}"
                )

            def _serve_static(self, raw_path: str) -> bool:
                """Serve the bundled M013 UI from a fixed directory with path confinement and CSP."""
                path = unquote(raw_path)
                if not path or "\x00" in path or "\\" in path:
                    return False
                if path in ("/", "/index.html"):
                    relative = "index.html"
                elif path == "/ui-config.js":
                    public_config = _ui_public_config()
                    public_config["authMode"] = (
                        AUTH_MODE_LOCAL_DEV if getattr(server_self.api, "auth", None) is not None else AUTH_MODE_LEGACY
                    )
                    body = (
                        "window.CIPHERUS_UI_CONFIG = "
                        + json.dumps(public_config, sort_keys=True, ensure_ascii=False)
                        + ";\n"
                    ).encode("utf-8")
                    self._send_bytes(200, body, "application/javascript; charset=utf-8", csp=self._ui_csp())
                    return True
                elif path.startswith("/assets/"):
                    relative = path.lstrip("/")
                else:
                    return False
                try:
                    candidate = (_UI_ROOT / relative).resolve()
                    candidate.relative_to(_UI_ROOT)
                except (OSError, ValueError):
                    return False
                if not candidate.is_file():
                    return False
                content_type = _UI_MIME.get(candidate.suffix.lower())
                if content_type is None:
                    return False
                try:
                    body = candidate.read_bytes()
                except OSError:
                    return False
                self._send_bytes(200, body, content_type, csp=self._ui_csp())
                return True

            def _authorized(self) -> bool:
                if server_self._token is None:
                    return True
                return self.headers.get("Authorization") == f"Bearer {server_self._token}"

            def _deny_if_needed(self) -> bool:
                if not self._authorized():
                    self._send(401, {"ok": False, "error": {"code": "unauthorized", "message": "invalid API bearer token"}, "execution_authority": "none"})
                    return True
                return False

            def _bearer_token(self) -> str | None:
                header = self.headers.get("Authorization", "")
                if not isinstance(header, str) or not header.startswith("Bearer "):
                    return None
                token = header[len("Bearer "):].strip()
                return token or None

            def _require_json_content_type(self) -> bool:
                length_header = self.headers.get("Content-Length", "0")
                try:
                    length = int(length_header)
                except (TypeError, ValueError):
                    length = 0
                if length <= 0:
                    return True
                content_type = str(self.headers.get("Content-Type", "")).split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    self._send(415, {"ok": False, "error": {"code": "unsupported_media_type", "message": "Content-Type must be application/json for JSON requests"}, "execution_authority": "none", "secrets_included": False})
                    return False
                return True

            def _read_json(self) -> Any:
                length_header = self.headers.get("Content-Length", "0")
                try:
                    length = int(length_header)
                except ValueError:
                    raise CopilotError("invalid_request", "invalid Content-Length") from None
                if length < 0 or length > _JSON_MAX_BODY:
                    self._send(413, {"ok": False, "error": {"code": "request_too_large", "message": "request body exceeds maximum size"}, "execution_authority": "none"})
                    return None
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    self._send(400, {"ok": False, "error": {"code": "invalid_json", "message": "request body is not valid JSON"}, "execution_authority": "none"})
                    return None
                if not isinstance(data, dict):
                    self._send(400, {"ok": False, "error": {"code": "invalid_request", "message": "request body must be a JSON object"}, "execution_authority": "none"})
                    return None
                return data

            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                forbidden_route = path[len("/v1/copilot"):] if path.startswith("/v1/copilot") else path
                if _FORBIDDEN_PATH_RE.match(forbidden_route):
                    self._send(403, {"ok": False, "error": {"code": "endpoint_not_available", "message": "Copilot API has no payment execution/admin endpoint"}, "execution_authority": "none"})
                    return
                # Static UI shell/assets and environment config are served without API auth;
                # every API call (including /v1/ui/*) still goes through bearer-token auth below.
                if method == "GET" and not path.startswith("/v1/"):
                    if self._serve_static(path):
                        return
                auth_service = getattr(server_self.api, "auth", None)
                bearer_token = self._bearer_token()
                # Local-development login endpoint is public (rate limited inside the auth service).
                if path == "/v1/auth/login" and method == "POST":
                    if auth_service is None:
                        self._send(400, {"ok": False, "error": {"code": "auth_not_enabled", "message": "local-development authentication is not enabled"}, "execution_authority": "none", "secrets_included": False})
                        return
                    try:
                        if not self._require_json_content_type():
                            return
                        data = self._read_json()
                        if data is None:
                            return
                        if set(data) - {"operator_id", "password"} or "operator_id" not in data or "password" not in data:
                            raise CopilotError("invalid_request", "login body requires exactly operator_id and password")
                        source = self.client_address[0] if self.client_address else "loopback"
                        payload = server_self.api.auth_login(data.get("operator_id"), data.get("password"), source=source)
                        self._send(200, payload)
                        return
                    except AuthError as exc:
                        headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
                        self._send(exc.status, {"ok": False, "error": {"code": exc.code, "message": exc.message}, "execution_authority": "none", "secrets_included": False}, extra_headers=headers)
                        return
                    except CopilotError as exc:
                        self._send(400, {"ok": False, "error": {"code": exc.code, "message": redact_text(exc.message, max_length=300)}, "execution_authority": "none", "secrets_included": False})
                        return
                if auth_service is not None:
                    try:
                        if not bearer_token:
                            raise AuthError("authentication_required", "valid operator session required", status=401)
                        operator = auth_service.resolve_session(bearer_token)
                        if method == "GET" and path == "/v1/auth/session":
                            self._send(200, server_self.api.auth_session(bearer_token))
                            return
                        if method == "POST" and path == "/v1/auth/logout":
                            if not self._require_json_content_type():
                                return
                            length_header = self.headers.get("Content-Length", "0")
                            try:
                                body_length = int(length_header)
                            except (TypeError, ValueError):
                                body_length = -1
                            if body_length < 0:
                                raise CopilotError("invalid_request", "invalid Content-Length")
                            if body_length > 0:
                                if self._read_json() is None:
                                    return
                            self._send(200, server_self.api.auth_logout(bearer_token))
                            return
                        if path.startswith("/v1/auth/"):
                            self._send(404, {"ok": False, "error": {"code": "not_found", "message": "unknown auth endpoint"}, "execution_authority": "none", "secrets_included": False})
                            return
                        permission = required_permission(method, path)
                        auth_service.authorize(operator, permission)
                    except AuthError as exc:
                        headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
                        self._send(exc.status, {"ok": False, "error": {"code": exc.code, "message": exc.message}, "execution_authority": "none", "secrets_included": False}, extra_headers=headers)
                        return
                    except CopilotError as exc:
                        self._send(400, {"ok": False, "error": {"code": exc.code, "message": redact_text(exc.message, max_length=300)}, "execution_authority": "none", "secrets_included": False})
                        return
                else:
                    if path.startswith("/v1/auth/"):
                        self._send(400, {"ok": False, "error": {"code": "auth_not_enabled", "message": "local-development authentication is not enabled"}, "execution_authority": "none", "secrets_included": False})
                        return
                    if self._deny_if_needed():
                        return
                query = parse_qs(parsed.query)
                def qp(name: str, default: Any = None) -> Any:
                    values = query.get(name)
                    return values[0] if values else default
                try:
                    if path.startswith("/v1/ui/") and method != "GET":
                        self._send(405, {"ok": False, "error": {"code": "method_not_allowed", "message": "UI view endpoints are GET-only read-only capabilities"}, "execution_authority": "none"})
                        return
                    if method == "GET":
                        if path == "/v1/copilot/providers/health":
                            self._send(200, server_self.api.provider_health()); return
                        if path == "/v1/copilot/metadata":
                            self._send(200, server_self.api.metadata()); return
                        if path == "/v1/copilot/tools":
                            self._send(200, server_self.api.tools()); return
                        if path == "/v1/copilot/status":
                            self._send(200, server_self.api.status()); return
                        if path == "/v1/ui/overview":
                            payload = server_self.api.ui_overview()
                            payload["authentication_mode"] = server_self._ui_auth_mode()
                            self._send(200, payload); return
                        if path == "/v1/ui/payments":
                            self._send(200, server_self.api.ui_payments(status=qp("status"), q=qp("q"), limit=qp("limit"))); return
                        if path == "/v1/ui/invoices":
                            self._send(200, server_self.api.ui_invoices(q=qp("q"), limit=qp("limit"))); return
                        if path == "/v1/ui/risk":
                            self._send(200, server_self.api.ui_risk(q=qp("q"), limit=qp("limit"))); return
                        if path == "/v1/ui/treasury":
                            self._send(200, server_self.api.ui_treasury(limit=qp("limit"))); return
                        if path == "/v1/ui/approvals":
                            self._send(200, server_self.api.ui_approvals(limit=qp("limit"))); return
                        if path == "/v1/ui/audit":
                            self._send(200, server_self.api.ui_audit(limit=qp("limit"), source=qp("source"))); return
                        if path == "/v1/ui/settings":
                            payload = server_self.api.ui_settings()
                            payload["authentication_mode"] = server_self._ui_auth_mode()
                            self._send(200, payload); return
                        if path == "/v1/ui/wallet":
                            self._send(200, server_self.api.ui_wallet()); return
                        if path == "/v1/ui/trust":
                            self._send(200, server_self.api.ui_trust()); return
                        if path == "/v1/ui/infrastructure":
                            self._send(200, server_self.api.ui_infrastructure()); return
                        if path == "/v1/ui/health":
                            self._send(200, server_self.api.ui_health()); return
                        if path == "/v1/ui/capabilities":
                            self._send(200, server_self.api.ui_capabilities()); return
                        if path == "/v1/ui/operations":
                            self._send(200, server_self.api.ui_operations(status=qp("status"), q=qp("q"), limit=qp("limit"))); return
                        m = re.fullmatch(r"/v1/ui/operations/([^/]+)", path)
                        if m:
                            self._send(200, server_self.api.ui_operation_detail(unquote(m.group(1)))); return
                        m = re.fullmatch(r"/v1/ui/payments/([^/]+)", path)
                        if m:
                            self._send(200, server_self.api.ui_payment_detail(unquote(m.group(1)))); return
                        m = re.fullmatch(r"/v1/ui/invoices/([^/]+)", path)
                        if m:
                            self._send(200, server_self.api.ui_invoice_detail(unquote(m.group(1)))); return
                        m = re.fullmatch(r"/v1/ui/risk/([^/]+)", path)
                        if m:
                            self._send(200, server_self.api.ui_risk_detail(unquote(m.group(1)))); return
                        m = re.fullmatch(r"/v1/copilot/sessions/([^/]+)/history", path)
                        if m:
                            query = parse_qs(parsed.query)
                            limit_raw = (query.get("limit") or ["50"])[0]
                            try:
                                limit = int(limit_raw)
                            except ValueError:
                                raise CopilotError("invalid_request", "limit must be an integer") from None
                            self._send(200, server_self.api.get_history(m.group(1), limit=limit)); return
                        self._send(404, {"ok": False, "error": {"code": "not_found", "message": "unknown Copilot endpoint"}, "execution_authority": "none"})
                        return
                    if method == "POST":
                        if not self._require_json_content_type():
                            return
                        data = self._read_json()
                        if data is None:
                            return
                        if path == "/v1/copilot/sessions":
                            self._send(200, server_self.api.create_session(data)); return
                        m = re.fullmatch(r"/v1/copilot/sessions/([^/]+)/requests", path)
                        if m:
                            self._send(200, server_self.api.submit_request(m.group(1), data)); return
                        if path == "/v1/copilot/parse-intent":
                            self._send(200, server_self.api.parse_intent(data)); return
                        if path == "/v1/copilot/explain/policy":
                            self._send(200, server_self.api.explain_policy(data)); return
                        if path == "/v1/copilot/explain/invoice":
                            self._send(200, server_self.api.explain_invoice(data)); return
                        if path == "/v1/copilot/explain/risk":
                            self._send(200, server_self.api.explain_risk(data)); return
                        if path == "/v1/copilot/explain/payment":
                            self._send(200, server_self.api.explain_payment(data)); return
                        if path == "/v1/copilot/treasury-summary":
                            self._send(200, server_self.api.treasury_summary(data)); return
                        if path == "/v1/copilot/explain/audit":
                            self._send(200, server_self.api.explain_audit(data)); return
                        self._send(404, {"ok": False, "error": {"code": "not_found", "message": "unknown Copilot endpoint"}, "execution_authority": "none"})
                        return
                    self._send(405, {"ok": False, "error": {"code": "method_not_allowed", "message": "method not allowed"}, "execution_authority": "none"})
                except CopilotError as exc:
                    status = 404 if exc.code in ("session_not_found", "invalid_session_id") else 400
                    self._send(status, {"ok": False, "error": {"code": exc.code, "message": redact_text(exc.message, max_length=300)}, "execution_authority": "none", "secrets_included": False})
                except Exception as exc:  # noqa: BLE001
                    self._send(500, {"ok": False, "error": {"code": "internal_error", "message": f"Copilot API error: {type(exc).__name__}"}, "execution_authority": "none", "secrets_included": False})

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._handle("PUT")

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle("DELETE")

        class QuietServer(ThreadingHTTPServer):
            def handle_error(self, request: Any, client_address: Any) -> None:
                return

        self._server_class = QuietServer
        self._handler_class = Handler

    def start(self) -> "CopilotHttpServer":
        if self._server is not None:
            return self
        self._server = self._server_class((self.host, self.port), self._handler_class)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="cipherus-copilot-api", daemon=True)
        self._thread.start()
        return self

    def _ui_auth_mode(self) -> str:
        if getattr(self.api, "auth", None) is not None:
            return AUTH_MODE_LOCAL_DEV
        return "bearer_token" if self._token else "loopback_none"

    @property
    def base_url(self) -> str:
        host = "127.0.0.1" if self.host == "localhost" else self.host
        return f"http://{host}:{self.port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
