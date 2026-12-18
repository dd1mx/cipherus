"""Explicit allowlisted Copilot tools and AI security boundary (M012).

All AI-accessible capabilities are typed, validated, authorization-checked, timeout-bounded
and audited. There is no generic/unrestricted tool execution and forbidden payment/policy/
key/recovery/filesystem/shell capabilities are not exposed. The application (not the model)
invokes tools; model output can never call a tool.
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .audit import AuditError, CopilotAuditStore
from .context import ContextError, ContextItem, FinancialContextEngine
from .schemas import MAX_INPUT_CHARS
from .security import redact_text

TOOL_READ_INVOICE_SUMMARY = "read_invoice_summary"
TOOL_READ_FRAUD_SUMMARY = "read_fraud_summary"
TOOL_READ_POLICY_DECISION = "read_policy_decision"
TOOL_READ_PAYMENT_STATUS = "read_payment_status"
TOOL_READ_APPROVAL_STATUS = "read_approval_status"
TOOL_READ_TRANSACTION_HISTORY_SUMMARY = "read_transaction_history_summary"
TOOL_PREPARE_PAYMENT_INTENT_DRAFT = "prepare_payment_intent_draft"
TOOL_EXPLAIN_AUDIT_EVENTS = "explain_audit_events"

ALLOWED_TOOL_NAMES = (
    TOOL_READ_INVOICE_SUMMARY, TOOL_READ_FRAUD_SUMMARY, TOOL_READ_POLICY_DECISION,
    TOOL_READ_PAYMENT_STATUS, TOOL_READ_APPROVAL_STATUS, TOOL_READ_TRANSACTION_HISTORY_SUMMARY,
    TOOL_PREPARE_PAYMENT_INTENT_DRAFT, TOOL_EXPLAIN_AUDIT_EVENTS,
)

FORBIDDEN_TOOL_NAMES = frozenset({
    "sign_approval", "approve_payment", "execute_payment", "broadcast_transaction", "send_zec",
    "modify_policy", "change_policy", "rotate_key", "revoke_key", "execute_recovery",
    "change_trustgate_config", "modify_audit_records", "delete_audit_records", "read_arbitrary_file",
    "run_shell_command", "execute_shell", "write_file", "sign_payment_intent", "create_payment_intent",
    "reconcile_payment", "retry_after_review", "settle_payment", "issue_refund", "transfer_funds",
    "admin_key_operation", "call_arbitrary_function", "eval", "exec",
})


class ToolError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class ToolAccessError(ToolError):
    pass


class ToolInputError(ToolError):
    pass


class ToolTimeoutError(ToolError):
    pass


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    access: str  # read | draft
    input_keys: tuple[str, ...]
    required_keys: tuple[str, ...]
    timeout_seconds: float
    validator: Callable[[Mapping[str, Any]], dict[str, Any]]
    handler: Callable[[dict[str, Any], str], ContextItem | dict[str, Any]]

    def public_metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "access": self.access,
            "input_keys": list(self.input_keys),
            "required_keys": list(self.required_keys),
            "timeout_seconds": self.timeout_seconds,
            "execution_authority": "none",
        }


def _exact_keys(arguments: Mapping[str, Any], allowed: tuple[str, ...], required: tuple[str, ...] = ()) -> None:
    if not isinstance(arguments, Mapping):
        raise ToolInputError("invalid_tool_arguments", "tool arguments must be a JSON object")
    unknown = set(arguments) - set(allowed)
    if unknown:
        raise ToolInputError("unexpected_tool_argument", f"unexpected argument(s): {sorted(unknown)}")
    missing = [key for key in required if key not in arguments]
    if missing:
        raise ToolInputError("missing_tool_argument", f"missing argument(s): {missing}")


def _require_text(arguments: Mapping[str, Any], key: str, *, max_length: int = 128) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ToolInputError("invalid_tool_argument", f"{key} must be a non-empty string up to {max_length} characters")
    if any(ord(ch) < 32 for ch in value):
        raise ToolInputError("invalid_tool_argument", f"{key} must not contain control characters")
    return value


def _validate_exactly_one(left: str, right: str, *, max_length: int = 128):
    def _validator(arguments: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(arguments, (left, right))
        present = [key for key in (left, right) if key in arguments]
        if len(present) != 1:
            raise ToolInputError("invalid_tool_arguments", f"provide exactly one of {left} or {right}")
        key = present[0]
        return {key: _require_text(arguments, key, max_length=max_length)}
    return _validator


def _validate_one_id(key: str, *, max_length: int = 128):
    def _validator(arguments: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(arguments, (key,), (key,))
        return {key: _require_text(arguments, key, max_length=max_length)}
    return _validator


def _validate_history(arguments: Mapping[str, Any]) -> dict[str, Any]:
    _exact_keys(arguments, ("limit", "status"))
    result: dict[str, Any] = {}
    if "limit" in arguments:
        limit = arguments["limit"]
        if type(limit) is not int or not (1 <= limit <= 50):
            raise ToolInputError("invalid_tool_argument", "limit must be an integer in 1..50")
        result["limit"] = limit
    if "status" in arguments:
        status = arguments["status"]
        if not isinstance(status, str) or not status.strip() or len(status) > 32 or any(ord(ch) < 32 for ch in status):
            raise ToolInputError("invalid_tool_argument", "status must be a non-empty string up to 32 characters")
        result["status"] = status
    return result


def _validate_prepare(arguments: Mapping[str, Any]) -> dict[str, Any]:
    _exact_keys(arguments, ("text",), ("text",))
    text = arguments["text"]
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_INPUT_CHARS:
        raise ToolInputError("invalid_tool_argument", f"text must be a non-empty string up to {MAX_INPUT_CHARS} characters")
    return {"text": text}


def _validate_audit(arguments: Mapping[str, Any]) -> dict[str, Any]:
    _exact_keys(arguments, ("limit", "session_id", "source"))
    result: dict[str, Any] = {}
    if "limit" in arguments:
        limit = arguments["limit"]
        if type(limit) is not int or not (1 <= limit <= 50):
            raise ToolInputError("invalid_tool_argument", "limit must be an integer in 1..50")
        result["limit"] = limit
    if "session_id" in arguments:
        result["session_id"] = _require_text(arguments, "session_id")
    if "source" in arguments:
        source = arguments["source"]
        if source not in ("copilot", "key"):
            raise ToolInputError("invalid_tool_argument", "source must be 'copilot' or 'key'")
        result["source"] = source
    return result


class CopilotToolBoundary:
    """Application-owned allowlist boundary. Models never receive tool execution handles."""

    def __init__(
        self,
        *,
        context: FinancialContextEngine,
        audit_store: CopilotAuditStore,
        prepare_draft_handler: Callable[[str, str, int | None], dict[str, Any]] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        if not isinstance(context, FinancialContextEngine):
            raise TypeError("context must be a FinancialContextEngine")
        if not isinstance(audit_store, CopilotAuditStore):
            raise TypeError("audit_store must be a CopilotAuditStore")
        self.context = context
        self.audit_store = audit_store
        self._clock = clock
        self._prepare_handler = prepare_draft_handler
        self._specs: dict[str, ToolSpec] = {}
        self._register_default_tools()

    def _register_default_tools(self) -> None:
        context = self.context

        def prepare_handler(args: dict[str, Any], session_id: str) -> dict[str, Any]:
            if self._prepare_handler is None:
                raise ToolError("tool_not_ready", "draft preparation handler is not configured")
            return self._prepare_handler(session_id, args["text"], None)

        specs = [
            ToolSpec(
                TOOL_READ_INVOICE_SUMMARY,
                "Read minimized verification, duplicate, match and risk summary for an invoice record or invoice id.",
                "read", ("record_id", "invoice_id"), (), 5.0,
                _validate_exactly_one("record_id", "invoice_id"),
                lambda args, _session: context.get_invoice_summary(args["record_id"]) if "record_id" in args else context.find_invoice_summary(args["invoice_id"]),
            ),
            ToolSpec(
                TOOL_READ_FRAUD_SUMMARY,
                "Read minimized fraud assessment summary for an assessment id or invoice record id.",
                "read", ("assessment_id", "invoice_record_id"), (), 5.0,
                _validate_exactly_one("assessment_id", "invoice_record_id"),
                lambda args, _session: context.get_fraud_summary(args["assessment_id"]) if "assessment_id" in args else context.find_fraud_summary(args["invoice_record_id"]),
            ),
            ToolSpec(
                TOOL_READ_POLICY_DECISION,
                "Read deterministic Treasury Policy decision and policy rules for a decision id or intent id.",
                "read", ("decision_id", "intent_id"), (), 5.0,
                _validate_exactly_one("decision_id", "intent_id"),
                lambda args, _session: context.get_policy_decision(args["decision_id"]) if "decision_id" in args else context.get_policy_decision_for_intent(args["intent_id"]),
            ),
            ToolSpec(
                TOOL_READ_PAYMENT_STATUS,
                "Read deterministic payment status, confirmations, reconciliation indicators and approval counts.",
                "read", ("intent_id",), ("intent_id",), 5.0,
                _validate_one_id("intent_id"),
                lambda args, _session: context.get_payment_status(args["intent_id"]),
            ),
            ToolSpec(
                TOOL_READ_APPROVAL_STATUS,
                "Read recorded approval count/roles and deterministic decision requirements (not signing authority).",
                "read", ("intent_id", "decision_id"), (), 5.0,
                _validate_exactly_one("intent_id", "decision_id"),
                lambda args, _session: context.get_approval_status(intent_id=args.get("intent_id"), decision_id=args.get("decision_id")),
            ),
            ToolSpec(
                TOOL_READ_TRANSACTION_HISTORY_SUMMARY,
                "Read minimized summary of recorded payment statuses and recent transactions.",
                "read", ("limit", "status"), (), 5.0,
                _validate_history,
                lambda args, _session: context.get_transaction_history_summary(limit=args.get("limit", 20), status=args.get("status")),
            ),
            ToolSpec(
                TOOL_PREPARE_PAYMENT_INTENT_DRAFT,
                "Prepare a non-executable, unapproved Payment Intent draft from natural language; never approves or executes.",
                "draft", ("text",), ("text",), 30.0,
                _validate_prepare,
                prepare_handler,
            ),
            ToolSpec(
                TOOL_EXPLAIN_AUDIT_EVENTS,
                "Read minimized Copilot audit event summaries for explanation (operational audit, not financial records).",
                "read", ("limit", "session_id", "source"), (), 5.0,
                _validate_audit,
                lambda args, session: context.get_audit_summary(
                    session_id=args.get("session_id", session if args.get("source", "copilot") == "copilot" else None),
                    limit=args.get("limit", 20), source=args.get("source", "copilot"),
                ),
            ),
        ]
        for spec in specs:
            if spec.name in FORBIDDEN_TOOL_NAMES or spec.name not in ALLOWED_TOOL_NAMES:
                raise ValueError(f"tool spec {spec.name!r} is not allowed")
            self._specs[spec.name] = spec

    def list_tools(self) -> list[dict[str, Any]]:
        return [self._specs[name].public_metadata() for name in ALLOWED_TOOL_NAMES]

    def _record(self, *, tool_name: str, session_id: str, outcome: str, error_code: str | None, request_id: str | None = None, now: int | None = None) -> str | None:
        try:
            event = self.audit_store.append_event(
                "tool_call", session_id=session_id, request_id=request_id, now=now,
                result_classification="TOOL_CALL",
                validation_outcome=outcome,
                tool_calls=[{"tool": tool_name[:64], "outcome": outcome, "error_code": error_code or ""}],
                metadata={"tool": tool_name[:64], "outcome": outcome, "error_code": error_code},
            )
            return event["event_id"]
        except AuditError:
            return None

    def execute(
        self, tool_name: str, arguments: Mapping[str, Any], *, session_id: str, request_id: str | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(session_id, str) or not session_id:
            raise ToolAccessError("tool_session_required", "an existing Copilot session is required for tool execution")
        try:
            if not self.audit_store.session_exists(session_id):
                raise ToolAccessError("tool_session_not_found", f"session {session_id!r} does not exist")
        except AuditError as exc:
            raise ToolAccessError("tool_authorization_failed", exc.message) from exc
        if not isinstance(tool_name, str) or tool_name in FORBIDDEN_TOOL_NAMES or tool_name not in self._specs:
            self._record(tool_name=str(tool_name)[:64], session_id=session_id, outcome="denied", error_code="tool_not_allowed", request_id=request_id, now=now)
            raise ToolAccessError("tool_not_allowed", f"tool {tool_name!r} is not on the Copilot allowlist")
        spec = self._specs[tool_name]
        try:
            normalized = spec.validator(arguments)
        except ToolInputError as exc:
            self._record(tool_name=tool_name, session_id=session_id, outcome="denied", error_code=exc.code, request_id=request_id, now=now)
            raise
        result_box: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

        def _run() -> None:
            try:
                result_box.put(("ok", spec.handler(normalized, session_id)))
            except BaseException as exc:  # noqa: BLE001
                result_box.put(("error", exc))

        thread = threading.Thread(target=_run, name=f"copilot-tool-{tool_name}", daemon=True)
        thread.start()
        try:
            status, value = result_box.get(timeout=spec.timeout_seconds)
        except queue.Empty as exc:
            self._record(tool_name=tool_name, session_id=session_id, outcome="timeout", error_code="tool_timeout", request_id=request_id, now=now)
            raise ToolTimeoutError("tool_timeout", f"tool {tool_name!r} exceeded timeout {spec.timeout_seconds}s") from exc
        if status == "error":
            exc = value
            code = getattr(exc, "code", type(exc).__name__)
            if isinstance(exc, ContextError):
                self._record(tool_name=tool_name, session_id=session_id, outcome="error", error_code=code, request_id=request_id, now=now)
                raise ToolError(code, redact_text(getattr(exc, "message", str(exc)), max_length=300)) from exc
            if isinstance(exc, ToolError):
                self._record(tool_name=tool_name, session_id=session_id, outcome="error", error_code=code, request_id=request_id, now=now)
                raise
            self._record(tool_name=tool_name, session_id=session_id, outcome="error", error_code=code, request_id=request_id, now=now)
            raise ToolError("tool_execution_failed", f"tool {tool_name!r} failed: {type(exc).__name__}") from exc
        event_id = self._record(tool_name=tool_name, session_id=session_id, outcome="ok", error_code=None, request_id=request_id, now=now)
        payload = value.to_dict() if isinstance(value, ContextItem) else value
        return {
            "ok": True,
            "tool": tool_name,
            "access": spec.access,
            "result": payload,
            "audit_event_id": event_id,
            "execution_authority": "none",
            "secrets_included": False,
        }
