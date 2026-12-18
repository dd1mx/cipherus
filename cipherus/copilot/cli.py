"""CLI commands for CIPHERUS Copilot (M012). Uses the existing CLI framework."""

from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from pathlib import Path
from typing import Any, Mapping

from .api import CopilotAPI, CopilotHttpServer
from .auth import AuthError, LocalDevAuthService, ROLES
from .comparison import run_provider_comparison
from .core import CopilotCore, CopilotError, build_copilot_from_config
from .evaluation_m012_1 import (
    render_evaluation_markdown, run_deterministic_parser_evaluation, run_m012_1_evaluation,
)
from .providers import PROVIDER_CLASS_MOCK, PROVIDER_CLASS_UNAVAILABLE, provider_class_from_capabilities
from .security import redact_text

_COPILOT_EXIT_OK_STATUSES = {"DRAFT_READY", "NEEDS_CLARIFICATION", "OK"}


def _print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _config_from_args(args: argparse.Namespace) -> dict[str, Any]:
    if getattr(args, "config", None):
        try:
            config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CopilotError("invalid_copilot_config", f"cannot read copilot config: {type(exc).__name__}") from exc
        if not isinstance(config, dict):
            raise CopilotError("invalid_copilot_config", "copilot config must be a JSON object")
        config = copy.deepcopy(config)
    else:
        config = {}
    audit = dict(config.get("audit") or {})
    if getattr(args, "audit_db", None):
        audit["db_path"] = args.audit_db
    if getattr(args, "retention_days", None) is not None:
        audit["retention_days"] = args.retention_days
    if getattr(args, "store_prompt_text", False):
        audit["store_prompt_text"] = True
    if audit:
        config["audit"] = audit
    context = dict(config.get("context") or {})
    for flag_name, key in (
        ("policy_db", "policy_db"), ("payments_db", "payments_db"),
        ("invoice_db", "invoice_db"), ("fraud_db", "fraud_db"),
    ):
        value = getattr(args, flag_name, None)
        if value:
            context[key] = value
    if context:
        config["context"] = context
    provider_choice = getattr(args, "provider", None)
    if provider_choice:
        if provider_choice == "mock":
            config["providers"] = [{"type": "mock", "provider_id": getattr(args, "mock_provider_id", None) or "mock-local"}]
        elif provider_choice == "http":
            base_url = getattr(args, "http_base_url", None)
            model_id = getattr(args, "http_model_id", None)
            if not base_url or not model_id:
                raise CopilotError("invalid_copilot_config", "--provider http requires --http-base-url and --http-model-id")
            spec: dict[str, Any] = {
                "type": "openai_compatible",
                "provider_id": getattr(args, "http_provider_id", None) or "openai-compatible",
                "base_url": base_url,
                "model_id": model_id,
                "model_version": getattr(args, "http_model_version", None) or "unversioned",
                "local": bool(getattr(args, "http_local", False)),
            }
            if getattr(args, "http_api_key_env", None) is not None:
                spec["api_key_env"] = args.http_api_key_env
            if getattr(args, "http_api_key_file", None) is not None:
                spec["api_key_file"] = args.http_api_key_file
            if getattr(args, "http_max_request_bytes", None) is not None:
                spec["max_request_bytes"] = args.http_max_request_bytes
            if getattr(args, "http_max_response_bytes", None) is not None:
                spec["max_response_bytes"] = args.http_max_response_bytes
            config["providers"] = [spec]
        routing = dict(config.get("routing") or {})
        if provider_choice:
            routing["provider_order"] = [config["providers"][0]["provider_id"]]
        if getattr(args, "allow_cloud_task", None):
            tasks = list(routing.get("cloud_allowed_tasks") or [])
            for task in args.allow_cloud_task:
                if task not in tasks:
                    tasks.append(task)
            routing["cloud_allowed_tasks"] = tasks
        if getattr(args, "allow_cloud_classification", None):
            classes = list(routing.get("cloud_allowed_classifications") or [])
            for cls in args.allow_cloud_classification:
                if cls not in classes:
                    classes.append(cls)
            routing["cloud_allowed_classifications"] = classes
        if routing:
            config["routing"] = routing
    elif getattr(args, "allow_cloud_task", None) or getattr(args, "allow_cloud_classification", None):
        routing = dict(config.get("routing") or {})
        if getattr(args, "allow_cloud_task", None):
            routing["cloud_allowed_tasks"] = list(dict.fromkeys(list(routing.get("cloud_allowed_tasks") or []) + list(args.allow_cloud_task)))
        if getattr(args, "allow_cloud_classification", None):
            routing["cloud_allowed_classifications"] = list(dict.fromkeys(list(routing.get("cloud_allowed_classifications") or []) + list(args.allow_cloud_classification)))
        config["routing"] = routing
    return config


def _build_core(args: argparse.Namespace) -> CopilotCore:
    config = _config_from_args(args)
    now = getattr(args, "now", None)
    clock = (lambda: int(now)) if now is not None else time.time
    return build_copilot_from_config(config, clock=clock)


def _error(code: str, message: str, exit_code: int = 2) -> int:
    _print_json({"ok": False, "error": {"code": code, "message": redact_text(message, max_length=400)}, "execution_authority": "none", "secrets_included": False})
    return exit_code


def _run_response(core: CopilotCore, call: Any) -> int:
    try:
        response = call()
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    _print_json(response)
    status = response.get("status")
    return 0 if status in _COPILOT_EXIT_OK_STATUSES else 1


def cmd_copilot_status(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        _print_json(core.status(now=getattr(args, "now", None)))
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_metadata(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        _print_json(core.metadata())
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_tools(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        _print_json({"ok": True, "tools": core.tools.list_tools(), "forbidden_tools_not_exposed": True, "execution_authority": "none", "secrets_included": False})
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_chat(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.chat(getattr(args, "session_id", None), args.message, now=getattr(args, "now", None)))


def cmd_copilot_parse_intent(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.parse_intent(
        getattr(args, "session_id", None), args.text, now=getattr(args, "now", None),
        invoice_record_id=getattr(args, "invoice_record_id", None), invoice_id=getattr(args, "invoice_id", None),
    ))


def cmd_copilot_explain_policy(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.explain_policy(
        getattr(args, "session_id", None), decision_id=getattr(args, "decision_id", None),
        intent_id=getattr(args, "intent_id", None), now=getattr(args, "now", None),
    ))


def cmd_copilot_explain_invoice(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.explain_invoice(
        getattr(args, "session_id", None), record_id=getattr(args, "record_id", None),
        invoice_id=getattr(args, "invoice_id", None), now=getattr(args, "now", None),
    ))


def cmd_copilot_explain_risk(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.explain_risk(
        getattr(args, "session_id", None), assessment_id=getattr(args, "assessment_id", None),
        invoice_record_id=getattr(args, "invoice_record_id", None), now=getattr(args, "now", None),
    ))


def cmd_copilot_explain_payment(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.explain_payment(getattr(args, "session_id", None), intent_id=args.intent_id, now=getattr(args, "now", None)))


def cmd_copilot_treasury_summary(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.treasury_summary(getattr(args, "session_id", None), limit=getattr(args, "limit", 20), now=getattr(args, "now", None)))


def cmd_copilot_audit_summary(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    return _run_response(core, lambda: core.explain_audit_summary(
        getattr(args, "session_id", None), limit=getattr(args, "limit", 20),
        source=getattr(args, "source", "copilot"), now=getattr(args, "now", None),
    ))


def cmd_copilot_history(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        result = core.get_history(args.session_id, limit=getattr(args, "limit", 50), now=getattr(args, "now", None))
        _print_json({"ok": True, **result})
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_provider_health(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        _print_json({"ok": True, **core.provider_health(now=getattr(args, "now", None))})
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def _first_provider_meta(core: CopilotCore) -> dict[str, Any]:
    provider = next(iter(core.providers.values()), None)
    if provider is None:
        return {"provider_id": None, "provider_class": PROVIDER_CLASS_UNAVAILABLE, "provider_type": None, "real_inference": False}
    caps = provider.capabilities()
    health = provider.health()
    provider_class = provider_class_from_capabilities(caps, available=bool(health.available))
    configured_class = provider_class_from_capabilities(caps, available=True)
    meta: dict[str, Any] = {
        "provider_id": provider.provider_id, "provider_type": caps.provider_type, "provider_class": provider_class,
        "configured_provider_class": configured_class, "model_id": provider.model_id, "model_version": provider.model_version,
        "local": caps.local, "real_inference": caps.real_inference, "real_inference_evaluated": False,
        "token_usage_source": "mock_estimated_usage" if provider_class == PROVIDER_CLASS_MOCK else "provider_reported_if_exposed",
    }
    return meta


def cmd_copilot_evaluate(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        now = getattr(args, "now", None)
        current = core._now(now)  # noqa: SLF001 - CLI clock validation
        if getattr(args, "deterministic_parser", False):
            result = run_deterministic_parser_evaluation(now=current)
        else:
            result = run_m012_1_evaluation(core=core, now=current, provider_meta=_first_provider_meta(core), evaluation_mode="cli_configured_provider")
        if getattr(args, "out", None):
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            _print_json(result)
        if getattr(args, "report_out", None):
            Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.report_out).write_text(render_evaluation_markdown(result), encoding="utf-8")
        return 0 if result["all_cases_passed"] else 1
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_compare(args: argparse.Namespace) -> int:
    try:
        config = _config_from_args(args)
        now = getattr(args, "now", None)
        clock = (lambda: int(now)) if now is not None else time.time
        pricing = None
        if getattr(args, "pricing_file", None):
            try:
                pricing = json.loads(Path(args.pricing_file).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CopilotError("invalid_pricing_config", f"cannot read pricing file: {type(exc).__name__}") from exc
        configured_core = build_copilot_from_config(config, clock=clock) if (config.get("providers") or getattr(args, "provider", None)) else None
        result = run_provider_comparison(
            configured_core=configured_core, now=int(clock()), pricing=pricing,
            confirm_real_inference=bool(getattr(args, "confirm_real_provider_calls", False)),
        )
        if getattr(args, "out", None):
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            _print_json(result)
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def _auth_db_from_args(args: argparse.Namespace) -> str:
    if getattr(args, "auth_db", None):
        return args.auth_db
    if getattr(args, "config", None):
        try:
            config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CopilotError("invalid_auth_config", f"cannot read config: {type(exc).__name__}") from exc
        auth = config.get("auth") if isinstance(config, dict) else None
        if isinstance(auth, dict) and auth.get("db_path"):
            return str(auth["db_path"])
    return ".state/ui_auth.sqlite3"


def cmd_copilot_auth_create_operator(args: argparse.Namespace) -> int:
    try:
        password = None
        if getattr(args, "password_env", None):
            import os
            password = os.environ.get(args.password_env)
        elif getattr(args, "password_file", None):
            try:
                password = Path(args.password_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise AuthError("password_file_unreadable", "cannot read password file", status=400) from exc
        if not password:
            raise AuthError("password_source_required", "provide --password-file or --password-env (password values are never accepted as CLI arguments)", status=400)
        service = LocalDevAuthService(_auth_db_from_args(args), clock=(lambda: args.now) if getattr(args, "now", None) is not None else time.time)
        result = service.create_operator(
            operator_id=args.operator_id, display_name=args.display_name or args.operator_id,
            role=args.role, password=password, active=True, now=getattr(args, "now", None),
        )
        _print_json({"ok": True, **result, "secrets_included": False})
        return 0
    except AuthError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_auth_list_operators(args: argparse.Namespace) -> int:
    try:
        service = LocalDevAuthService(_auth_db_from_args(args), clock=(lambda: args.now) if getattr(args, "now", None) is not None else time.time)
        _print_json({"ok": True, "operators": service.list_operators(), "auth_mode": "local_dev_sessions", "production_identity_provider": False, "secrets_included": False})
        return 0
    except (AuthError, CopilotError) as exc:
        return _error(exc.code, exc.message, exit_code=1)


def cmd_copilot_ui(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        token = None
        if getattr(args, "api_token_file", None):
            try:
                token = Path(args.api_token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise CopilotError("api_token_unreadable", "cannot read API token file") from exc
            if not token:
                raise CopilotError("api_token_invalid", "API token file is empty")
        API = CopilotAPI(core)
        server = CopilotHttpServer(API, host=args.host, port=args.port, token=token).start()
        base = server.base_url
        _print_json({
            "ok": True, "ui_url": base + "/", "api_base_url": base, "bind": [server.host, server.port],
            "authentication": "bearer_token" if token else "loopback_none", "environment": "local_development",
            "frontend_version": "m013-ui-v1", "execution_endpoints": [], "execution_authority": "none", "secrets_included": False,
        })
        if getattr(args, "open_browser", False):
            try:
                import webbrowser
                webbrowser.open(base + "/")
            except Exception:  # noqa: BLE001
                pass
        if getattr(args, "once", False):
            server.stop()
            return 0
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        finally:
            server.stop()
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    except Exception as exc:  # noqa: BLE001
        return _error(getattr(exc, "code", "invalid_copilot_ui"), str(getattr(exc, "message", str(exc))), exit_code=1)


def cmd_copilot_api(args: argparse.Namespace) -> int:
    try:
        core = _build_core(args)
        token = None
        if getattr(args, "api_token_file", None):
            try:
                token = Path(args.api_token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise CopilotError("api_token_unreadable", "cannot read API token file") from exc
            if not token:
                raise CopilotError("api_token_invalid", "API token file is empty")
        API = CopilotAPI(core)
        server = CopilotHttpServer(API, host=args.host, port=args.port, token=token).start()
        _print_json({"ok": True, "base_url": server.base_url, "bind": [server.host, server.port], "authentication": "bearer_token" if token else "loopback_none", "execution_endpoints": [], "execution_authority": "none", "secrets_included": False})
        if getattr(args, "once", False):
            # For startup/CLI tests: print bound address then immediately stop; no interaction.
            server.stop()
            return 0
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        finally:
            server.stop()
        return 0
    except CopilotError as exc:
        return _error(exc.code, exc.message, exit_code=1)
    except Exception as exc:  # noqa: BLE001
        return _error(getattr(exc, "code", "invalid_copilot_api"), str(getattr(exc, "message", str(exc))), exit_code=1)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="Copilot JSON config (non-secret; secrets via env/protected files only)")
    parser.add_argument("--audit-db", help="SQLite path for Copilot operational audit")
    parser.add_argument("--retention-days", type=int, default=None)
    parser.add_argument("--store-prompt-text", action="store_true", help="explicitly allow redacted prompt text in audit metadata (default off)")
    parser.add_argument("--policy-db", help="existing policy SQLite path for read-only context")
    parser.add_argument("--payments-db", help="existing payments SQLite path for read-only context")
    parser.add_argument("--invoice-db", help="existing invoice SQLite path for read-only context")
    parser.add_argument("--fraud-db", help="existing fraud SQLite path for read-only context")
    parser.add_argument("--provider", choices=("mock", "http"), default=None, help="override configured provider for this command")
    parser.add_argument("--mock-provider-id", default=None)
    parser.add_argument("--http-base-url", default=None, help="OpenAI-compatible base URL (e.g. https://api.openai.com/v1 or local loopback /v1)")
    parser.add_argument("--http-provider-id", default=None)
    parser.add_argument("--http-model-id", default=None)
    parser.add_argument("--http-model-version", default=None)
    parser.add_argument("--http-local", action="store_true", help="mark HTTP provider as locally-hosted (allows loopback HTTP)")
    parser.add_argument("--http-api-key-env", default=None)
    parser.add_argument("--http-api-key-file", default=None)
    parser.add_argument("--http-max-request-bytes", type=int, default=None)
    parser.add_argument("--http-max-response-bytes", type=int, default=None)
    parser.add_argument("--allow-cloud-task", action="append", default=None)
    parser.add_argument("--allow-cloud-classification", action="append", default=None)
    parser.add_argument("--now", type=int, help="override Unix timestamp for deterministic tests")


def register_copilot_commands(sub: Any) -> None:
    copilot = sub.add_parser("copilot", help="CIPHERUS Copilot: explain/prepare drafts through deterministic services (NO execution authority)")
    copilot_sub = copilot.add_subparsers(dest="copilot_command", required=True)

    p = copilot_sub.add_parser("status", help="show provider health, model/prompt metadata, routing, tools and audit status")
    _add_common(p); p.set_defaults(func=cmd_copilot_status)

    p = copilot_sub.add_parser("metadata", help="show model/prompt registry, routing policy, limits and allowlisted tools")
    _add_common(p); p.set_defaults(func=cmd_copilot_metadata)

    p = copilot_sub.add_parser("provider-health", help="check all configured provider health/class plus read-only local runtime availability")
    _add_common(p); p.set_defaults(func=cmd_copilot_provider_health)

    p = copilot_sub.add_parser("evaluate", help="run the M012.1 120-case synthetic bilingual evaluation (mock by default)")
    _add_common(p)
    p.add_argument("--deterministic-parser", action="store_true", help="evaluate direct deterministic parser baseline only")
    p.add_argument("--out", default=None, help="write full JSON evaluation result")
    p.add_argument("--report-out", default=None, help="write concise Markdown evaluation summary")
    p.set_defaults(func=cmd_copilot_evaluate)

    p = copilot_sub.add_parser("compare", help="compare deterministic parser, mock, and configured real/local providers on the synthetic dataset")
    _add_common(p)
    p.add_argument("--pricing-file", default=None, help="optional explicit non-secret pricing JSON; no cost is estimated without it")
    p.add_argument("--confirm-real-provider-calls", action="store_true", help="explicit confirmation before calling a configured real cloud provider")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_copilot_compare)

    p = copilot_sub.add_parser("tools", help="list Copilot-accessible allowlisted tools")
    _add_common(p); p.set_defaults(func=cmd_copilot_tools)

    p = copilot_sub.add_parser("chat", help="submit a supported natural-language request (payment draft or explain/summary)")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--message", required=True)
    p.set_defaults(func=cmd_copilot_chat)

    p = copilot_sub.add_parser("parse-intent", help="prepare a validated, non-executable Payment Intent draft from natural language")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--text", required=True)
    p.add_argument("--invoice-record-id", default=None)
    p.add_argument("--invoice-id", default=None)
    p.set_defaults(func=cmd_copilot_parse_intent)

    p = copilot_sub.add_parser("explain-policy", help="explain a deterministic Treasury Policy decision")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--decision-id", default=None)
    p.add_argument("--intent-id", default=None)
    p.set_defaults(func=cmd_copilot_explain_policy)

    p = copilot_sub.add_parser("explain-invoice", help="explain deterministic invoice verification/duplicate/match/risk findings")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--record-id", default=None)
    p.add_argument("--invoice-id", default=None)
    p.set_defaults(func=cmd_copilot_explain_invoice)

    p = copilot_sub.add_parser("explain-risk", help="explain deterministic fraud assessment indicators and model limitations")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--assessment-id", default=None)
    p.add_argument("--invoice-record-id", default=None)
    p.set_defaults(func=cmd_copilot_explain_risk)

    p = copilot_sub.add_parser("explain-payment", help="explain deterministic payment status/reconciliation state (read-only)")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--intent-id", required=True)
    p.set_defaults(func=cmd_copilot_explain_payment)

    p = copilot_sub.add_parser("treasury-summary", help="summarize deterministic payment status counts (read-only)")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_copilot_treasury_summary)

    p = copilot_sub.add_parser("audit-summary", help="explain this session's Copilot operational audit events")
    _add_common(p)
    p.add_argument("--session-id", default=None)
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--source", choices=("copilot", "key"), default="copilot")
    p.set_defaults(func=cmd_copilot_audit_summary)

    p = copilot_sub.add_parser("history", help="retrieve minimized session history")
    _add_common(p)
    p.add_argument("--session-id", required=True)
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_copilot_history)

    p = copilot_sub.add_parser("auth-create-operator", help="create a local-development operator for M014 session auth (password from env/file only, never CLI args)")
    p.add_argument("--config", default=None, help="Copilot JSON config (auth.db_path is used when --auth-db is omitted)")
    p.add_argument("--auth-db", default=None, help="local auth SQLite path")
    p.add_argument("--operator-id", required=True)
    p.add_argument("--display-name", default=None)
    p.add_argument("--role", required=True, choices=ROLES)
    p.add_argument("--password-env", default=None, help="name of environment variable containing the initial password")
    p.add_argument("--password-file", default=None, help="path to owner-only file containing the initial password")
    p.add_argument("--now", type=int, default=None)
    p.set_defaults(func=cmd_copilot_auth_create_operator)

    p = copilot_sub.add_parser("auth-list-operators", help="list local-development operator metadata (no password hashes or tokens)")
    p.add_argument("--config", default=None)
    p.add_argument("--auth-db", default=None)
    p.add_argument("--now", type=int, default=None)
    p.set_defaults(func=cmd_copilot_auth_list_operators)

    p = copilot_sub.add_parser("ui", help="serve the M013/M014 loopback web console (static UI + read-only API; local development only)")
    _add_common(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--api-token-file", default=None)
    p.add_argument("--open-browser", action="store_true", help="open the local UI URL in the default browser")
    p.add_argument("--once", action="store_true", help="bind/print/stop immediately (test/startup validation)")
    p.set_defaults(func=cmd_copilot_ui)

    p = copilot_sub.add_parser("api", help="serve local loopback Copilot JSON HTTP API (no execution endpoints)")
    _add_common(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--api-token-file", default=None)
    p.add_argument("--once", action="store_true", help="bind/print/stop immediately (test/startup validation)")
    p.set_defaults(func=cmd_copilot_api)
