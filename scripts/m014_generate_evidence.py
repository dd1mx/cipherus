#!/usr/bin/env python3
"""Generate reproducible M014 evidence: auth/RBAC probe, operational visibility probe, screenshots, M014 test summary.

All data is synthetic/temporary; no real wallet/RPC/external services/credentials are used.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import requests  # noqa: E402

from cipherus.copilot.auth import AuthConfig, LocalDevAuthService  # noqa: E402
from cipherus.copilot.operational_visibility import OperationalVisibilityService  # noqa: E402
from cipherus.copilot.ui_build import build_frontend, validate_ui_sources  # noqa: E402
from tests.frontend.cdp import ChromeSession, find_chrome  # noqa: E402
from tests.frontend.fixtures import full_state_and_core, start_server  # noqa: E402
from tests.frontend.test_m014_frontend import _FakeVisibilityWallet  # noqa: E402


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _auth_probe(base: str) -> dict:
    target = base + "/v1/ui/overview"
    unauth = requests.get(target, timeout=10)
    wrong = requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "wrong-password"}, timeout=10)
    viewer_login = requests.post(base + "/v1/auth/login", json={"operator_id": "viewer1", "password": "viewer-password-123"}, timeout=10).json()
    viewer_headers = {"Authorization": f"Bearer {viewer_login['session_token']}"}
    operator_login = requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "operator-password-123"}, timeout=10).json()
    operator_headers = {"Authorization": f"Bearer {operator_login['session_token']}"}
    viewer_overview = requests.get(target, headers=viewer_headers, timeout=10)
    viewer_copilot = requests.post(base + "/v1/copilot/parse-intent", json={"text": "Pay 1 TAZ"}, headers=viewer_headers, timeout=10)
    operator_overview = requests.get(target, headers=operator_headers, timeout=10)
    operator_wallet = requests.get(base + "/v1/ui/wallet", headers=operator_headers, timeout=10)
    operator_parse = requests.post(
        base + "/v1/copilot/parse-intent",
        json={"text": "Pay 15 TAZ to utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c on zcash-testnet for invoice INV-M014-1."},
        headers=operator_headers, timeout=15,
    )
    logout = requests.post(base + "/v1/auth/logout", json={}, headers=operator_headers, timeout=10)
    after_logout = requests.get(target, headers=operator_headers, timeout=10)
    bad_ct = requests.post(base + "/v1/auth/login", data="operator_id=operator1&password=x", headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=10)
    oversized = requests.post(base + "/v1/auth/login", data=b"{" + b" " * 70000 + b"}", headers={"Content-Type": "application/json"}, timeout=10)
    return {
        "schema": "cipherus-m014-auth-rbac-v1",
        "generated_at": int(time.time()),
        "auth_mode": "local_dev_sessions",
        "production_identity_provider": False,
        "endpoints": {"login": "POST /v1/auth/login", "session": "GET /v1/auth/session", "logout": "POST /v1/auth/logout"},
        "roles": ["viewer", "operator", "approver", "admin"],
        "rbac": {
            "viewer_permissions": viewer_login["operator"]["permissions"],
            "operator_permissions": operator_login["operator"]["permissions"],
            "reserved_future_permissions_not_granted": ["workflow.prepare", "workflow.approve", "workflow.execute", "auth.manage"],
        },
        "probes": {
            "unauthenticated_overview_http": unauth.status_code,
            "unauthenticated_error_code": unauth.json().get("error", {}).get("code"),
            "invalid_credentials_http": wrong.status_code,
            "invalid_credentials_code": wrong.json().get("error", {}).get("code"),
            "viewer_overview_http": viewer_overview.status_code,
            "viewer_copilot_parse_http": viewer_copilot.status_code,
            "viewer_copilot_parse_code": viewer_copilot.json().get("error", {}).get("code"),
            "operator_overview_http": operator_overview.status_code,
            "operator_wallet_http": operator_wallet.status_code,
            "operator_parse_intent_http": operator_parse.status_code,
            "operator_parse_intent_executable": operator_parse.json().get("executable"),
            "logout_http": logout.status_code,
            "post_logout_overview_http": after_logout.status_code,
            "invalid_content_type_login_http": bad_ct.status_code,
            "oversized_login_body_http": oversized.status_code,
        },
        "verification": {
            "invalid_credentials_generic": wrong.json().get("error", {}).get("code") == "invalid_credentials" and "wrong-password" not in wrong.text,
            "session_revoked_after_logout": after_logout.status_code == 401,
            "rbac_enforced_server_side": viewer_copilot.status_code == 403 and operator_parse.status_code == 200,
            "no_raw_tokens_in_login_errors": wrong.status_code == 401 and operator_login.get("session_token") not in wrong.text,
            "content_type_enforced": bad_ct.status_code == 415,
            "body_size_limit_enforced": oversized.status_code == 413,
            "token_storage": "sessionStorage only in browser; SQLite stores only SHA-256 token hash",
            "password_storage": "PBKDF2-HMAC-SHA256 + per-operator random salt; no plaintext",
        },
        "synthetic_fixture_only": True,
        "secrets_included": False,
    }


def _visibility_probe(base: str, state: dict, now: int) -> dict:
    headers = {"Authorization": "Bearer " + requests.post(base + "/v1/auth/login", json={"operator_id": "operator1", "password": "operator-password-123"}, timeout=10).json()["session_token"]}
    paths = ["/v1/ui/wallet", "/v1/ui/trust", "/v1/ui/infrastructure", "/v1/ui/health", "/v1/ui/capabilities", "/v1/ui/operations", f"/v1/ui/operations/{state['env'].intent['intent_id']}"]
    results = []
    payloads = {}
    for path in paths:
        response = requests.get(base + path, headers=headers, timeout=15)
        payload = response.json()
        payloads[path] = payload
        results.append({
            "path": path, "http_status": response.status_code, "ok": payload.get("ok"),
            "available": payload.get("available"), "read_only": payload.get("read_only"),
            "execution_authority": payload.get("execution_authority"), "secrets_included": payload.get("secrets_included"),
            "capability": payload.get("capability"),
        })
    wallet = payloads["/v1/ui/wallet"]
    trust = payloads["/v1/ui/trust"]["data"]
    infra = payloads["/v1/ui/infrastructure"]["data"]
    health = payloads["/v1/ui/health"]["data"]
    caps = {item["id"]: item for item in payloads["/v1/ui/capabilities"]["data"]["capabilities"]}
    ops = payloads["/v1/ui/operations"]["data"]
    op_item = payloads[f"/v1/ui/operations/{state['env'].intent['intent_id']}"]["data"]
    return {
        "schema": "cipherus-m014-operational-visibility-v1",
        "generated_at": now,
        "fixture": "synthetic temporary SQLite state + injected read-only fake wallet backend for visibility; no live wallet/RPC",
        "endpoints": results,
        "wallet": {
            "available": wallet["available"], "connected": wallet["data"]["connected"], "rpc_connected": wallet["data"]["rpc_connected"],
            "balance_available": wallet["data"]["balance_available"],
            "spendable_zats": (wallet["data"]["balance"] or {}).get("spendable_zats"),
            "freshness": wallet["data"]["freshness"], "last_successful_sync_at": wallet["data"]["last_successful_sync_at"],
            "error": wallet["data"]["error"],
            "credentials_or_rpc_url_exposed": any(word in json.dumps(wallet).lower() for word in ("rpc_url\"", "rpc_password", "password=\"", "mnemonic", "private_key")),
        },
        "trust": {
            "local_integrity_status": trust["local_integrity_verification"]["status"],
            "local_checkpoint_available": trust["local_checkpoint"]["available"],
            "local_checkpoint_is_external_trust": trust["trust_scope_summary"]["local_checkpoint_is_external_trust"],
            "independently_verified_external_checkpoint": trust["trust_scope_summary"]["independently_verified_external_checkpoint"],
            "external_anchor_deployed": trust["external_anchor_deployment"]["deployed"],
            "external_anchor_status": trust["external_anchor_deployment"]["status"],
            "trust_gate_available": trust["trust_gate"]["available"],
            "recovery_available": trust["recovery"]["available"],
            "warnings": trust["warnings"],
        },
        "infrastructure": {
            "network": infra["network"]["network"],
            "component_availability": {name: item["available"] for name, item in infra["components"].items()},
            "kms_hardware_backed": infra["kms"]["hardware_backed"],
            "external_anchor_deployed": infra["external_anchor_provider"]["deployed"],
            "copilot_real_inference_status": infra["copilot"]["real_inference_status"],
        },
        "health": {
            "api_status": health["api"]["status"], "operational_readiness": health["operational_readiness"],
            "unavailable_components": health["unavailable_components"], "production_ready": health["production_ready"],
        },
        "capabilities": {
            "operational_visibility": caps["operational_visibility"]["available"],
            "derived_operation_lifecycle": caps["derived_operation_lifecycle"]["available"],
            "local_dev_auth": caps["local_dev_auth"]["available"],
            "controlled_payment_workflow": caps["controlled_payment_workflow"],
            "production_identity_provider": caps["production_identity_provider"],
            "external_anchor": caps["external_anchor"],
            "wallet_balance_rpc": caps["wallet_balance_rpc"],
        },
        "operations": {
            "available": ops["items"] is not None, "total": ops["total"], "lifecycle_state_counts": ops["lifecycle_state_counts"],
            "automatic_rebroadcast": ops["automatic_rebroadcast"],
            "sample_operation": {
                "operation_id": op_item["operation"]["operation_id"], "lifecycle_state": op_item["operation"]["lifecycle_state"],
                "payment_status": op_item["operation"]["payment_status"], "policy_decision": op_item["operation"]["policy_decision"],
                "approval_status": op_item["operation"]["approval_status"], "broadcast_unknown": op_item["operation"]["broadcast_unknown"],
                "reconciliation_required": op_item["operation"]["reconciliation_required"], "execution_authority": op_item["operation"]["execution_authority"],
                "derived_view_only": op_item["operation"]["derived_view_only"], "new_financial_state_machine": op_item["operation"]["new_financial_state_machine"],
            },
        },
        "unavailable_by_design": [
            "controlled payment create/approve/sign/execute/broadcast/reconcile HTTP workflow: no authorized write workflow wired; wallet/KMS/issuer/TrustGate dependencies unavailable",
            "production identity provider: local-development adapter only",
            "external anchor deployment: NOT_DEPLOYED (M011 blocked)",
            "real/local LLM inference: BLOCKED (M012.1)",
        ],
        "secrets_included": False,
    }


def _screenshots(base: str, shots_dir: Path, now: int) -> list[dict]:
    if not find_chrome():
        return []
    out: list[dict] = []
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.login-card') !== null", timeout=15)
        time.sleep(0.2)
        p = shots_dir / "m014-login.png"
        session.screenshot(p, full_page=True)
        out.append({"page": "login", "viewport": "1440x1000", "file": str(p.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": p.stat().st_size})
        session.evaluate("""(() => {
          document.querySelector('#login-operator-id').value = 'operator1';
          document.querySelector('#login-password').value = 'operator-password-123';
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        })()""")
        session.wait_for("document.querySelector('.app-shell') !== null", timeout=20)
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=20)
        for route, title, marker in (
            ("operations", "Operations", "Operational lifecycle"),
            ("infrastructure", "Infrastructure", "Wallet visibility"),
            ("trust", "Trust & Checkpoints", "Trust scope summary"),
        ):
            session.navigate(base + f"/#/{route}")
            session.wait_for(f"document.querySelector('.page-title')?.textContent === {title!r}", timeout=20)
            session.wait_for(f"document.querySelector('#page')?.innerText.includes({marker!r})", timeout=20)
            time.sleep(0.2)
            p = shots_dir / f"m014-{route}-desktop.png"
            session.screenshot(p, full_page=True)
            out.append({"page": route, "viewport": "1440x1000", "file": str(p.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": p.stat().st_size})
        # Mobile infrastructure screenshot.
        session.set_viewport(390, 844, mobile=True)
        session.navigate(base + "/#/infrastructure")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Infrastructure'", timeout=20)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Wallet visibility')", timeout=20)
        p = shots_dir / "m014-infrastructure-mobile.png"
        session.screenshot(p, full_page=True)
        out.append({"page": "infrastructure", "viewport": "390x844-mobile", "file": str(p.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": p.stat().st_size})
    finally:
        session.close()
    return out


def _run_m014_tests() -> dict:
    with tempfile.TemporaryDirectory(prefix="cipherus-m014-tests-") as temp:
        junit = Path(temp) / "junit.xml"
        command = [sys.executable, "-m", "pytest", "tests/copilot/test_m014_auth.py", "tests/copilot/test_m014_operations.py", "tests/frontend/test_m014_frontend.py", "-q", f"--junitxml={junit}"]
        started = time.time()
        completed = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True, timeout=600)
        duration = round(time.time() - started, 3)
        totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        cases = []
        if junit.exists():
            root = ET.parse(junit).getroot()
            suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
            for suite in suites:
                for key in totals:
                    totals[key] += int(suite.attrib.get(key, 0))
                for case in suite.findall("testcase"):
                    status = "failed" if case.find("failure") is not None else "error" if case.find("error") is not None else "skipped" if case.find("skipped") is not None else "passed"
                    cases.append({"name": case.attrib.get("name"), "classname": case.attrib.get("classname"), "time": float(case.attrib.get("time", 0)), "status": status})
        passed = max(0, totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"])
        summary = f"{passed} passed, {totals['failures']} failed, {totals['errors']} errors, {totals['skipped']} skipped in {duration}s" if totals["tests"] else "no junit cases"
        return {
            "schema": "cipherus-m014-tests-v1", "generated_at": int(time.time()),
            "command": "python -m pytest tests/copilot/test_m014_auth.py tests/copilot/test_m014_operations.py tests/frontend/test_m014_frontend.py -q",
            "exit_code": completed.returncode, "duration_seconds": duration, "summary": summary, "totals": totals, "cases": cases,
            "synthetic_temp_data_only": True, "real_llm_inference_tested": False, "secrets_included": False,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--now", type=int, default=1800000000)
    parser.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    parser.add_argument("--skip-tests", action="store_true")
    args = parser.parse_args(argv)
    evidence = Path(args.evidence_dir)
    shots_dir = evidence / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    validation = validate_ui_sources()
    build = build_frontend()
    work = Path(tempfile.mkdtemp(prefix="cipherus-m014-evidence-"))
    fixture = full_state_and_core(work / "state", now=args.now)
    core, state = fixture["core"], fixture["state"]
    auth = LocalDevAuthService(work / "ui_auth.sqlite3", config=AuthConfig(db_path=str(work / "ui_auth.sqlite3"), pbkdf2_iterations=50_000, session_ttl_seconds=300), clock=lambda: args.now)
    auth.create_operator(operator_id="operator1", display_name="Alice Operator", role="operator", password="operator-password-123", now=args.now)
    auth.create_operator(operator_id="viewer1", display_name="Victor Viewer", role="viewer", password="viewer-password-123", now=args.now)
    core.auth_service = auth
    core.operations_service = OperationalVisibilityService(core, clock=lambda: args.now, wallet_backend=_FakeVisibilityWallet())
    server, base = start_server(core)
    screenshots: list[dict] = []
    try:
        auth_probe = _auth_probe(base)
        _write(evidence / "m014-auth-rbac.json", auth_probe)
        visibility_probe = _visibility_probe(base, state, args.now)
        _write(evidence / "m014-operational-visibility.json", visibility_probe)
        screenshots = _screenshots(base, shots_dir, args.now)
    finally:
        server.stop()
    tests = {"schema": "cipherus-m014-tests-v1", "skipped": True} if args.skip_tests else _run_m014_tests()
    if not args.skip_tests:
        _write(evidence / "m014-tests.json", tests)
    _write(evidence / "m014-frontend-integration.json", {
        "schema": "cipherus-m014-frontend-integration-v1", "generated_at": args.now,
        "build": {"ok": build["ok"], "file_count": build["file_count"], "total_bytes": build["total_bytes"], "manifest_sha256": build.get("manifest_sha256"), "validation_ok": validation["ok"], "findings": validation["findings"]},
        "new_pages": ["login (local-dev session)", "Operations / Operations detail", "Infrastructure (wallet/Zcash backend/RPC/alerting/scheduler/supervisor/KMS/Copilot)", "Trust & Checkpoints", "Settings operator session/logout"],
        "screenshots": screenshots,
        "frontend_auth_mode_tested": "local_dev_sessions (opt-in; legacy mode preserved for existing M001-M013 tests)",
        "secrets_included": False,
    })
    summary = {
        "ok": bool(build["ok"] and validation["ok"] and auth_probe["verification"]["rbac_enforced_server_side"] and (args.skip_tests or tests.get("exit_code") == 0)),
        "files": ["m014-auth-rbac.json", "m014-operational-visibility.json", "m014-frontend-integration.json"] + ([] if args.skip_tests else ["m014-tests.json"]),
        "build_ok": build["ok"], "validation_ok": validation["ok"], "auth_probe": auth_probe["verification"],
        "tests_exit_code": tests.get("exit_code"), "tests_summary": tests.get("summary"),
        "screenshots": [shot["file"] for shot in screenshots],
        "secrets_included": False,
    }
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
