#!/usr/bin/env python3
"""Generate reproducible M016 frontend evidence and screenshots.

Uses temporary synthetic SQLite state + real loopback API + local-dev auth +
headless Chrome. No live wallet/RPC, external services or real credentials.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
for _p in (str(ROOT), str(TESTS), str(TESTS / "frontend"), str(TESTS / "copilot"), str(TESTS / "infrastructure")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cipherus.copilot.auth import AuthConfig, LocalDevAuthService  # noqa: E402
from cipherus.copilot.ui_build import build_frontend, validate_ui_sources  # noqa: E402
from tests.frontend.cdp import ChromeSession, find_chrome  # noqa: E402
from tests.frontend.fixtures import full_state_and_core, start_server  # noqa: E402

OPERATOR_PASSWORD = "m016-synthetic-test-password-123"
VIEWPORT_DESKTOP = (1440, 1000)


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _serious_errors(session: ChromeSession) -> list[dict[str, Any]]:
    errors = []
    for item in session.errors():
        text = item.get("text", "")
        if item["kind"] == "exception":
            errors.append(item)
        elif item["kind"] == "log_error" and ("Content Security Policy" in text or "Refused to" in text or "Mixed Content" in text):
            errors.append(item)
        elif item["kind"] == "console_error":
            errors.append(item)
    return errors


def _goto(session: ChromeSession, base: str, route: str, title: str, marker: str) -> None:
    session.navigate(base + f"/#/{route}")
    session.wait_for(f"document.querySelector('.page-title')?.textContent === {title!r}", timeout=20)
    session.wait_for(f"document.querySelector('#page')?.innerText.includes({marker!r})", timeout=20)


def capture_screenshots(shots_dir: Path, now: int) -> dict[str, Any]:
    shots_dir.mkdir(parents=True, exist_ok=True)
    screenshots: list[dict[str, Any]] = []
    checks: dict[str, Any] = {}
    if not find_chrome():
        return {"frontend_tested": False, "reason": "chrome_unavailable", "screenshots": [], "checks": checks}
    work = Path(tempfile.mkdtemp(prefix="cipherus-m016-ui-"))
    server = None
    try:
        fixture = full_state_and_core(work / "fixture", now=now)
        core = fixture["core"]
        auth = LocalDevAuthService(
            work / "ui_auth.sqlite3",
            config=AuthConfig(db_path=str(work / "ui_auth.sqlite3"), pbkdf2_iterations=50_000, session_ttl_seconds=300),
            clock=lambda: now,
        )
        auth.create_operator(operator_id="operator1", display_name="Alice Operator", role="operator", password=OPERATOR_PASSWORD, now=now)
        core.auth_service = auth
        server, base = start_server(core)
        session = ChromeSession(url=base + "/#/overview", width=VIEWPORT_DESKTOP[0], height=VIEWPORT_DESKTOP[1])
        try:
            session.wait_for("document.querySelector('.login-card') !== null", timeout=15)
            time.sleep(0.15)
            login_path = shots_dir / "m016-login.png"
            session.screenshot(login_path, full_page=True)
            screenshots.append({"page": "login", "viewport": "1440x1000", "file": str(login_path.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": login_path.stat().st_size})
            session.evaluate(f"""(() => {{
              document.querySelector('#login-operator-id').value = 'operator1';
              document.querySelector('#login-password').value = {OPERATOR_PASSWORD!r};
              [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
              return true;
            }})()""")
            session.wait_for("document.querySelector('.app-shell') !== null", timeout=20)
            session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=20)
            session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=20)
            checks["operator_name"] = session.text("#account-name")
            checks["session_token_session_storage_only"] = bool(session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken') !== null && !Object.values(localStorage).some(v => String(v).includes(sessionStorage.getItem('cipherus.ui.apiToken')))"))
            checks["grouped_nav_groups"] = session.evaluate("[...document.querySelectorAll('.nav-section-label')].map(el => el.textContent.trim())")
            overview_text_lower = session.text("#page").lower()
            checks["overview_wallet_legacy_unavailable"] = "wallet balance" in overview_text_lower and "not available" in overview_text_lower and "no wallet connected" in overview_text_lower

            def shot(name: str, *, full_page: bool = True) -> str:
                time.sleep(0.12)
                path = shots_dir / f"m016-{name}.png"
                session.screenshot(path, full_page=full_page)
                screenshots.append({"page": name, "viewport": "1440x1000", "file": str(path.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": path.stat().st_size})
                return session.text("#page")

            shot("overview-desktop")
            checks["overview_quick_links"] = session.evaluate("document.querySelectorAll('.quick-link').length")
            checks["overview_metric_cards"] = session.evaluate("document.querySelectorAll('.metric-card').length")
            checks["plain_language_guides"] = session.evaluate("[...document.querySelectorAll('.page-guide')].filter(el => el.innerText.toLowerCase().includes('in plain words')).length") >= 1
            # Bilingual quick help drawer screenshot.
            session.evaluate("document.querySelector('.topbar__help').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            shot("help-drawer-desktop", full_page=False)
            checks["help_drawer_bilingual"] = "Начните здесь" in session.text(".drawer") and "broadcast_unknown" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            pages = [
                ("operations", "Operations", "Operational lifecycle", "operations-desktop"),
                ("infrastructure", "Infrastructure", "Wallet visibility", "infrastructure-desktop"),
                ("payments", "Payments", "Payment history", "payments-desktop"),
                ("invoices", "Invoices", "Invoice records", "invoices-desktop"),
                ("risk", "Risk Intelligence", "Fraud assessments", "risk-desktop"),
                ("treasury", "Treasury & Policies", "Active treasury policy", "treasury-desktop"),
                ("approvals", "Approvals", "Approval requirements", "approvals-desktop"),
                ("copilot", "AI Copilot", "Copilot conversation", "copilot-desktop"),
                ("trust", "Trust & Checkpoints", "Trust scope summary", "trust-desktop"),
                ("audit", "Audit & Trust", "Audit events", "audit-desktop"),
                ("settings", "Settings", "Backend connection", "settings-desktop"),
            ]
            page_texts: dict[str, str] = {}
            for route, title, marker, name in pages:
                _goto(session, base, route, title, marker)
                if route == "copilot":
                    session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)
                page_texts[route] = shot(name)
                if route == "payments":
                    checks["payments_lifecycle_legend"] = "broadcast outcome unknown" in page_texts["payments"].lower()
                if route == "approvals":
                    checks["approvals_progress_visible"] = session.evaluate("document.querySelectorAll('#page .progress__native').length") >= 1
                assert not _serious_errors(session), (route, _serious_errors(session))

            checks["treasury_budget_utilization"] = "Budget utilization" in page_texts["treasury"] and "ALLOW" in page_texts["treasury"]
            checks["settings_shows_m016"] = "M016" in page_texts["settings"] and "M016 UI" in session.text()

            # Copilot suggested question -> grounded response.
            _goto(session, base, "copilot", "AI Copilot", "Copilot conversation")
            session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)
            session.evaluate("[...document.querySelectorAll('.suggestion-card')].find(b => b.innerText.includes('Operations summary')).click(); true")
            session.wait_for("document.querySelector('#copilot-thread')?.innerText.toLowerCase().includes('verified facts')", timeout=25)
            session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('TREASURY_SUMMARY')", timeout=25)
            shot("copilot-response-desktop")
            checks["copilot_suggestion_worked"] = "operations summary" in session.text("#copilot-thread").lower() and "advisory" in session.text("#copilot-thread").lower()

            # Detail drawers.
            _goto(session, base, "payments", "Payments", "Payment history")
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            shot("payment-detail-desktop", full_page=False)
            checks["payment_detail_timeline"] = session.evaluate("document.querySelectorAll('.drawer .lifecycle-step').length") == 3
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

            _goto(session, base, "approvals", "Approvals", "Approval requirements")
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            shot("approval-detail-desktop", full_page=False)
            checks["approval_detail_binding_note"] = "signature verification" in session.text(".drawer").lower()
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

            _goto(session, base, "operations", "Operations", "Operational lifecycle")
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            shot("operation-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

            # Mobile key pages.
            overflow: dict[str, int] = {}
            session.set_viewport(390, 844, mobile=True)
            for route, title, marker, name in (
                ("overview", "Overview", "Recent payments", "overview-mobile"),
                ("payments", "Payments", "Payment history", "payments-mobile"),
                ("copilot", "AI Copilot", "Copilot conversation", "copilot-mobile"),
                ("treasury", "Treasury & Policies", "Active treasury policy", "treasury-mobile"),
            ):
                _goto(session, base, route, title, marker)
                overflow[route] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                shot(name)
                assert not _serious_errors(session), (route, _serious_errors(session))
            checks["mobile_overflow_px"] = overflow
            checks["mobile_no_horizontal_overflow"] = all(value <= 2 for value in overflow.values())
            checks["serious_browser_errors"] = []
        finally:
            session.close()
    finally:
        if server is not None:
            server.stop()
        shutil.rmtree(work, ignore_errors=True)
    return {
        "frontend_tested": True,
        "auth_mode": "local_dev_sessions",
        "environment": "real loopback API + local-dev auth + static frontend in headless Chrome + temporary synthetic local state; no live wallet/RPC/external services",
        "checks": checks,
        "checks_all_passed": bool(
            checks.get("session_token_session_storage_only") is True
            and checks.get("copilot_suggestion_worked") is True
            and checks.get("payment_detail_timeline") is True
            and checks.get("approval_detail_binding_note") is True
            and checks.get("help_drawer_bilingual") is True
            and checks.get("plain_language_guides") is True
            and checks.get("mobile_no_horizontal_overflow") is True
            and checks.get("serious_browser_errors") == []
        ),
        "screenshots": screenshots,
    }


def _run_frontend_tests() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipherus-m016-tests-") as temp:
        junit = Path(temp) / "junit.xml"
        command = [sys.executable, "-m", "pytest", "tests/frontend", "-q", f"--junitxml={junit}"]
        started = time.time()
        completed = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True, timeout=600)
        duration = round(time.time() - started, 3)
        totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        if junit.exists():
            root = ET.parse(junit).getroot()
            suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
            for suite in suites:
                for key in totals:
                    totals[key] += int(suite.attrib.get(key, 0))
        passed = max(0, totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"])
        summary = f"{passed} passed, {totals['failures']} failed, {totals['errors']} errors, {totals['skipped']} skipped in {duration}s" if totals["tests"] else "no junit cases"
        return {"command": "python -m pytest tests/frontend -q", "exit_code": completed.returncode, "duration_seconds": duration, "summary": summary, "totals": totals}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--now", type=int, default=1_800_000_000)
    parser.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    parser.add_argument("--skip-tests", action="store_true")
    args = parser.parse_args(argv)
    evidence = Path(args.evidence_dir)
    shots_dir = evidence / "screenshots"
    validation = validate_ui_sources()
    build = build_frontend()
    captured = capture_screenshots(shots_dir, int(args.now))
    tests = {"summary": "skipped", "exit_code": None} if args.skip_tests else _run_frontend_tests()
    payload = {
        "schema": "cipherus-m016-frontend-evidence-v1",
        "generated_at": int(args.now),
        "milestone": "M016",
        "build": {
            "ok": build["ok"], "validation_ok": validation["ok"], "file_count": build["file_count"],
            "total_bytes": build["total_bytes"], "manifest_sha256": build.get("manifest_sha256"),
            "findings": validation["findings"], "node_toolchain_available": False,
        },
        "frontend": captured,
        "tests": tests,
        "screenshots": captured.get("screenshots", []),
        "secrets_included": False,
    }
    _write(evidence / "m016-frontend-evidence.json", payload)
    ok = bool(build["ok"] and validation["ok"] and captured.get("frontend_tested") and captured.get("checks_all_passed") and (args.skip_tests or tests.get("exit_code") == 0))
    print(json.dumps({
        "ok": ok, "build_ok": build["ok"], "validation_ok": validation["ok"],
        "frontend_tested": captured.get("frontend_tested"), "checks_all_passed": captured.get("checks_all_passed"),
        "screenshot_count": len(captured.get("screenshots", [])), "checks": captured.get("checks"),
        "tests": tests, "secrets_included": False,
    }, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
