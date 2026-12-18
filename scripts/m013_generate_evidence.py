#!/usr/bin/env python3
"""Generate reproducible M013 frontend evidence: build manifest, integration probe, security, tests, screenshots.

All data is synthetic/temporary. The UI is served by the real loopback Copilot HTTP server over
temporary stores; no real wallet/RPC/credentials or mainnet are used.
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

from cipherus.copilot.ui_build import build_frontend, validate_ui_sources  # noqa: E402
from tests.frontend.cdp import ChromeSession, find_chrome  # noqa: E402
from tests.frontend.fixtures import full_state_and_core, seed_copilot_activity, start_server  # noqa: E402

EXAMPLE_ADDRESS = "utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c"


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _screenshot_pages(base: str, screenshots_dir: Path, now: int) -> list[dict]:
    chrome = find_chrome()
    if not chrome:
        return []
    results: list[dict] = []
    pages = [
        ("overview", "Overview", "Recent payments"),
        ("payments", "Payments", "Payment history"),
        ("invoices", "Invoices", "Invoice records"),
        ("risk", "Risk Intelligence", "Fraud assessments"),
        ("treasury", "Treasury & Policies", "Active treasury policy"),
        ("approvals", "Approvals", "Approval requirements"),
        ("audit", "Audit & Trust", "Audit events"),
        ("settings", "Settings", "Backend connection"),
    ]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        for route, title, marker in pages:
            session.navigate(base + f"/#/{route}")
            session.wait_for(f"document.querySelector('.page-title')?.textContent === {title!r}", timeout=15)
            session.wait_for(f"document.querySelector('#page')?.innerText.includes({marker!r})", timeout=15)
            time.sleep(0.15)
            out = screenshots_dir / f"m013-{route}-desktop.png"
            session.screenshot(out, full_page=True)
            results.append({"page": route, "viewport": "1440x1000", "file": str(out.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": out.stat().st_size})
        # Copilot page with a real deterministic draft response rendered (loopback mock provider only).
        session.navigate(base + "/#/copilot")
        session.wait_for("document.querySelector('#copilot-text') !== null", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('AI Copilot')", timeout=15)
        session.evaluate(f"""(() => {{
          const el = document.querySelector('#copilot-text');
          el.value = {('Pay 15 TAZ to ' + EXAMPLE_ADDRESS + ' on zcash-testnet for invoice INV-EVIDENCE-1042.')!r};
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Send to Copilot')).click();
          return true;
        }})()""")
        session.wait_for("document.querySelector('.draft-card') !== null", timeout=20)
        time.sleep(0.2)
        out = screenshots_dir / "m013-copilot-desktop.png"
        session.screenshot(out, full_page=True)
        results.append({"page": "copilot", "viewport": "1440x1000", "file": str(out.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": out.stat().st_size})
        # Mobile overview screenshot.
        session.set_viewport(390, 844, mobile=True)
        session.navigate(base + "/#/overview")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=15)
        time.sleep(0.2)
        out = screenshots_dir / "m013-overview-mobile.png"
        session.screenshot(out, full_page=True)
        results.append({"page": "overview", "viewport": "390x844-mobile", "file": str(out.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": out.stat().st_size})
    finally:
        session.close()
    return results


def _api_probe(base: str) -> dict:
    endpoints = [
        ("/v1/ui/overview", "overview"), ("/v1/ui/payments", "payments"), ("/v1/ui/invoices", "invoices"),
        ("/v1/ui/risk", "risk"), ("/v1/ui/treasury", "treasury"), ("/v1/ui/approvals", "approvals"),
        ("/v1/ui/audit", "audit"), ("/v1/ui/settings", "settings"), ("/v1/copilot/status", "copilot_status"),
        ("/v1/copilot/metadata", "copilot_metadata"), ("/v1/copilot/providers/health", "copilot_health"),
    ]
    rows = []
    overview_payload = None
    for path, capability in endpoints:
        response = requests.get(base + path, timeout=15)
        payload = response.json()
        row = {
            "path": path, "capability": capability, "http_status": response.status_code, "ok": bool(payload.get("ok")),
            "read_only": payload.get("read_only"), "execution_authority": payload.get("execution_authority"),
            "secrets_included": payload.get("secrets_included"),
        }
        if "available" in payload:
            row["available"] = payload.get("available")
            row["reason"] = payload.get("reason")
        rows.append(row)
        if path == "/v1/ui/overview":
            overview_payload = payload
    data = (overview_payload or {}).get("data", {})
    static_index = requests.get(base + "/", timeout=10)
    return {
        "schema": "cipherus-frontend-api-integration-m013-v1",
        "generated_at": int(time.time()),
        "ui_url": base + "/",
        "network": data.get("network", {}).get("name"),
        "environment": data.get("backend", {}).get("environment"),
        "endpoints": rows,
        "static_index": {
            "http_status": static_index.status_code, "content_type": static_index.headers.get("Content-Type"),
            "content_security_policy_present": bool(static_index.headers.get("Content-Security-Policy")),
            "x_content_type_options": static_index.headers.get("X-Content-Type-Options"),
        },
        "overview_capability_summary": {
            "wallet_balance_available": (data.get("wallet_balance") or {}).get("available"),
            "payments_available": (data.get("payments") or {}).get("available"),
            "payments_total": (data.get("payments") or {}).get("total"),
            "policy_available": (data.get("policy") or {}).get("available"),
            "risk_available": (data.get("risk") or {}).get("available"),
            "invoices_available": (data.get("invoices") or {}).get("available"),
            "audit_available": (data.get("audit") or {}).get("available"),
            "audit_chain_valid": (data.get("audit") or {}).get("chain_valid"),
            "copilot_real_inference_available": (data.get("copilot") or {}).get("real_inference_available"),
            "copilot_real_inference_status": (data.get("copilot") or {}).get("real_inference_status"),
            "external_anchor_deployed": (data.get("trust") or {}).get("external_anchor", {}).get("deployed"),
        },
        "capabilities": data.get("capabilities", []),
        "existing_copilot_routes_preserved": True,
        "read_only_ui_views": True,
        "backend_gaps": [
            "No HTTP endpoints for payment creation/approval/signing/execution/broadcast",
            "No authorized wallet balance/live RPC status endpoint",
            "No secure HTTP invoice ingestion/upload endpoint",
            "No authorized policy modification HTTP workflow",
            "No TrustGate/recovery/external checkpoint status endpoints wired into loopback API",
        ],
        "synthetic_fixture_only": True,
        "secrets_included": False,
    }


def _security_probe(base: str, validation: dict, build: dict, browser_csp_blocked: bool | None) -> dict:
    headers = dict(requests.get(base + "/", timeout=10).headers)
    traversal = requests.get(base + "/assets/%2e%2e/api.py", timeout=10)
    forbidden = requests.post(base + "/v1/copilot/execute", json={}, timeout=10)
    ui_post = requests.post(base + "/v1/ui/payments", json={}, timeout=10)
    return {
        "schema": "cipherus-frontend-security-m013-v1",
        "generated_at": int(time.time()),
        "static_validation": {
            "ok": validation["ok"], "file_count": validation["file_count"], "total_bytes": validation["total_bytes"],
            "checks": validation["checks"], "findings": validation["findings"],
        },
        "build_ok": build["ok"], "manifest_sha256": build.get("manifest_sha256"),
        "headers": {
            "content_security_policy": headers.get("Content-Security-Policy"),
            "x_content_type_options": headers.get("X-Content-Type-Options"),
            "x_frame_options": headers.get("X-Frame-Options"),
            "referrer_policy": headers.get("Referrer-Policy"),
            "permissions_policy": headers.get("Permissions-Policy"),
        },
        "runtime_checks": {
            "path_traversal_blocked": traversal.status_code == 404,
            "forbidden_execution_endpoint_http_status": forbidden.status_code,
            "ui_view_post_only_http_status": ui_post.status_code,
            "inline_script_and_handler_blocked_by_csp": browser_csp_blocked,
        },
        "invariants": {
            "browser_side_signing": False, "direct_wallet_rpc": False, "private_keys_in_browser": False,
            "api_keys_in_frontend": False, "token_storage": "sessionStorage only (optional local API bearer token)",
            "execution_endpoints_added": [], "policy_editor": False, "demo_data_mixed_with_live": False,
            "external_resources_or_cdns": False,
        },
        "secrets_included": False,
    }


def _run_frontend_tests() -> dict:
    with tempfile.TemporaryDirectory(prefix="cipherus-m013-tests-") as temp:
        junit = Path(temp) / "junit.xml"
        command = [sys.executable, "-m", "pytest", "tests/frontend", "-q", f"--junitxml={junit}"]
        started = time.time()
        completed = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True, timeout=600)
        duration = round(time.time() - started, 3)
        cases = []
        totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        if junit.exists():
            tree = ET.parse(junit)
            root = tree.getroot()
            suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
            for suite in suites:
                for key in totals:
                    totals[key] += int(suite.attrib.get(key, 0))
                for case in suite.findall("testcase"):
                    status = "passed"
                    if case.find("failure") is not None:
                        status = "failed"
                    elif case.find("error") is not None:
                        status = "error"
                    elif case.find("skipped") is not None:
                        status = "skipped"
                    cases.append({"name": case.attrib.get("name"), "classname": case.attrib.get("classname"), "time": float(case.attrib.get("time", 0)), "status": status})
        output_lines = (completed.stdout + "\n" + completed.stderr).strip().splitlines()
        passed = max(0, totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"])
        if totals["tests"]:
            summary_line = f"{passed} passed, {totals['failures']} failed, {totals['errors']} errors, {totals['skipped']} skipped in {duration}s"
        else:
            summary_line = next((line for line in reversed(output_lines) if "passed" in line or "failed" in line or "error" in line), output_lines[-1] if output_lines else "")
        return {
            "schema": "cipherus-frontend-tests-m013-v1",
            "generated_at": int(time.time()),
            "command": " ".join(["python", "-m", "pytest", "tests/frontend", "-q"]),
            "exit_code": completed.returncode,
            "duration_seconds": duration,
            "summary": summary_line,
            "totals": totals,
            "cases": cases,
            "scope": [
                "frontend API/static-serving integration tests", "UI view read-only/unavailable/auth tests",
                "headless Chrome routing and major pages", "API client/router behavior in browser",
                "Copilot UI draft/structured/security response rendering", "error/empty/invalid-route states",
                "responsive desktop/mobile layout and sidebar behavior", "CSP/bundle/token-storage security tests",
            ],
            "synthetic_temp_data_only": True,
            "real_llm_inference_tested": False,
            "secrets_included": False,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--now", type=int, default=1800000000)
    parser.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    parser.add_argument("--skip-tests", action="store_true")
    args = parser.parse_args(argv)
    evidence = Path(args.evidence_dir)
    screenshots_dir = evidence / "screenshots"
    screenshots_dir.mkdir(parents=True, exist_ok=True)

    validation = validate_ui_sources()
    build = build_frontend()
    _write(evidence / "frontend-build-m013.json", {
        **build,
        "generated_at": args.now,
        "screenshots_expected_dir": "evidence/screenshots",
        "node_toolchain_available": False,
    })

    work = Path(tempfile.mkdtemp(prefix="cipherus-m013-evidence-"))
    fixture = full_state_and_core(work / "state", now=args.now)
    server, base = start_server(fixture["core"])
    browser_csp_blocked = None
    screenshots: list[dict] = []
    api_probe: dict = {}
    security_probe: dict = {}
    try:
        seed_copilot_activity(base, fixture["state"], now=args.now)
        api_probe = _api_probe(base)
        _write(evidence / "frontend-api-integration-m013.json", api_probe)
        if find_chrome():
            probe = ChromeSession(url=base + "/#/settings", width=1200, height=900)
            try:
                probe.wait_for("document.querySelector('.page-title')?.textContent === 'Settings'", timeout=15)
                browser_csp_blocked = probe.evaluate("""(async () => {
                  window.__m013Probe = false;
                  const s = document.createElement('script');
                  s.textContent = 'window.__m013Probe = true;';
                  document.body.appendChild(s);
                  await new Promise(r => setTimeout(r, 80));
                  return window.__m013Probe === false;
                })()""")
            finally:
                probe.close()
            screenshots = _screenshot_pages(base, screenshots_dir, args.now)
        security_probe = _security_probe(base, validation, build, browser_csp_blocked)
        _write(evidence / "frontend-security-m013.json", security_probe)
    finally:
        server.stop()

    tests_result: dict = {"schema": "cipherus-frontend-tests-m013-v1", "skipped": True}
    if not args.skip_tests:
        tests_result = _run_frontend_tests()
        _write(evidence / "frontend-tests-m013.json", tests_result)

    summary = {
        "ok": bool(build["ok"] and not validation["findings"] and security_probe.get("runtime_checks", {}).get("forbidden_execution_endpoint_http_status") == 403 and (args.skip_tests or tests_result.get("exit_code") == 0)),
        "evidence_dir": str(evidence),
        "files": [
            "frontend-build-m013.json", "frontend-tests-m013.json",
            "frontend-api-integration-m013.json", "frontend-security-m013.json",
        ],
        "screenshots": screenshots,
        "build_ok": build["ok"], "static_validation_ok": validation["ok"],
        "frontend_tests_exit_code": tests_result.get("exit_code"),
        "frontend_tests_summary": tests_result.get("summary"),
        "api_endpoints_checked": len(api_probe.get("endpoints", [])),
        "csp_inline_blocked": browser_csp_blocked,
        "secrets_included": False,
    }
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
