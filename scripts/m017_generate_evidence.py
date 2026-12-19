#!/usr/bin/env python3
"""Generate reproducible M017 frontend evidence and screenshots.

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

OPERATOR_PASSWORD = "m017-synthetic-test-password-123"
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
    for old in shots_dir.glob("m017-*.png"):
        old.unlink()
    screenshots: list[dict[str, Any]] = []
    checks: dict[str, Any] = {}
    if not find_chrome():
        return {"frontend_tested": False, "reason": "chrome_unavailable", "screenshots": [], "checks": checks}
    work = Path(tempfile.mkdtemp(prefix="cipherus-m017-ui-"))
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
            login_path = shots_dir / "m017-login.png"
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
            time.sleep(0.8)
            checks["operator_name"] = session.text("#account-name")
            checks["session_token_session_storage_only"] = bool(session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken') !== null && !Object.values(localStorage).some(v => String(v).includes(sessionStorage.getItem('cipherus.ui.apiToken')))"))
            checks["grouped_nav_groups"] = session.evaluate("[...document.querySelectorAll('.nav-group')].map(g => ({label: g.querySelector('.nav-section-label')?.textContent.trim(), paths: [...g.querySelectorAll('.nav-item')].map(a => a.getAttribute('data-path'))}))")
            fonts_and_type = session.evaluate("""(async () => {
              await document.fonts.ready;
              const size = (sel) => parseFloat(getComputedStyle(document.querySelector(sel)).fontSize);
              const secondary = ['.subtle', '.card__subtitle', '.page-guide'].flatMap(sel => [...document.querySelectorAll(sel)].map(el => parseFloat(getComputedStyle(el).fontSize)));
              return {
                interLoaded: document.fonts.check('400 15px Inter'),
                plexMonoLoaded: document.fonts.check('400 12px "IBM Plex Mono"'),
                body: size('body'), pageTitle: size('.page-title'), cardTitle: size('.card__title'), nav: size('.nav-item'), button: size('.btn'),
                secondaryMin: secondary.length ? Math.min(...secondary) : 0,
                amountFamily: getComputedStyle(document.querySelector('.amount-main')).fontFamily,
                addressFamily: getComputedStyle(document.querySelector('.address')).fontFamily,
              };
            })()""")
            checks["fonts"] = fonts_and_type
            checks["fonts_loaded"] = bool(fonts_and_type["interLoaded"] and fonts_and_type["plexMonoLoaded"])
            checks["typography_scale"] = bool(14 <= fonts_and_type["body"] <= 16 and 26 <= fonts_and_type["pageTitle"] <= 32 and 17 <= fonts_and_type["cardTitle"] <= 20 and 14 <= fonts_and_type["nav"] <= 15 and 14 <= fonts_and_type["button"] <= 15 and fonts_and_type["secondaryMin"] >= 13 and "IBM Plex Mono" not in fonts_and_type["amountFamily"] and "IBM Plex Mono" in fonts_and_type["addressFamily"])

            def shot(name: str, *, full_page: bool = True) -> str:
                time.sleep(0.2)
                path = shots_dir / f"m017-{name}.png"
                session.screenshot(path, full_page=full_page)
                screenshots.append({"page": name, "viewport": "1440x1000", "file": str(path.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": path.stat().st_size})
                return session.text("#page")

            overview_text = shot("overview-desktop")
            lower_overview = overview_text.lower()
            checks["overview_kpi_count"] = session.evaluate("document.querySelectorAll('#page .metric-card').length")
            checks["overview_wallet_not_connected"] = "wallet not connected" in lower_overview and "not available" in lower_overview and "no wallet is connected" in lower_overview
            checks["overview_attention_explains"] = all(p in overview_text for p in ("Attention required", "What happened", "Why it matters", "What to do next"))
            checks["overview_technical_hash_hidden"] = "07433633bfaa" not in overview_text
            checks["plain_language_guides"] = session.evaluate("[...document.querySelectorAll('.page-guide')].filter(el => el.innerText.toLowerCase().includes('in plain words')).length") >= 1
            tip_texts = session.evaluate("[...document.querySelectorAll('#page .tip')].map(el => el.getAttribute('data-tip') || '')")
            checks["tooltips_present"] = bool(len(tip_texts) >= 2 and any("100,000,000 zats" in tip or "largest amount" in tip for tip in tip_texts))

            # Bilingual quick-help drawer screenshot.
            session.evaluate("document.querySelector('.topbar__help').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            shot("help-drawer-desktop", full_page=False)
            checks["help_drawer_bilingual"] = "Начните здесь" in session.text(".drawer") and "broadcast_unknown" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Desktop 1920px overview screenshot and layout overflow check.
            session.set_viewport(1920, 1080, mobile=False)
            _goto(session, base, "overview", "Overview", "Recent payments")
            time.sleep(0.5)
            path_1920 = shots_dir / "m017-overview-1920.png"
            session.screenshot(path_1920, full_page=True)
            screenshots.append({"page": "overview-1920", "viewport": "1920x1080", "file": str(path_1920.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": path_1920.stat().st_size})
            checks["desktop_1920_overflow_px"] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            session.set_viewport(1440, 1000, mobile=False)

            pages = [
                ("payments", "Payments", "Payment history"),
                ("treasury", "Treasury & Policies", "Active treasury policy"),
                ("approvals", "Approvals", "Approval requirements"),
                ("invoices", "Invoices", "Invoice records"),
                ("risk", "Risk Intelligence", "Fraud assessments"),
                ("audit", "Audit & Trust", "Audit events"),
                ("copilot", "AI Copilot", "Copilot conversation"),
                ("operations", "Operations", "Operational lifecycle"),
                ("settings", "Settings", "Backend connection"),
                ("infrastructure", "Infrastructure", "Wallet visibility"),
                ("trust", "Trust & Checkpoints", "Trust scope summary"),
            ]
            page_texts: dict[str, str] = {}
            for route, title, marker in pages:
                _goto(session, base, route, title, marker)
                if route == "copilot":
                    session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)
                page_texts[route] = shot(f"{route}-desktop")
                assert not _serious_errors(session), (route, _serious_errors(session))
            checks["settings_shows_m017"] = "M017 — User-Centered UI/UX Redesign" in page_texts["settings"] and "M017 UI" in page_texts["settings"]
            checks["operations_advanced_hub"] = all(p in page_texts["operations"] for p in ("Backend API", "Operational readiness", "Advanced tools", "Infrastructure diagnostics", "Trust & Checkpoints"))

            # Payments: status guide disclosure, filter reset, structured drawer, technical payload hidden until expanded.
            _goto(session, base, "payments", "Payments", "Payment history")
            checks["payments_human_statuses"] = "Completed" in page_texts["payments"] and "broadcast_unknown" not in session.text("#page").lower()
            session.evaluate("document.querySelector('#page .guide-details').open = true; true")
            legend = session.text("#page .lifecycle-legend").lower()
            checks["payments_status_guide_hides_internal_names"] = all(label in legend for label in ("draft", "awaiting approval", "approved", "processing", "completed", "failed", "needs investigation", "expired")) and "broadcast_unknown" not in legend
            session.evaluate("""(() => { const i = document.querySelector('#page input[name=q]'); i.value = 'no-such-payment-xyz'; document.querySelector('#page form.filters').requestSubmit(); return true; })()""")
            session.wait_for("document.querySelector('#page')?.innerText.includes('No matching payments')", timeout=12)
            session.evaluate("[...document.querySelectorAll('#page button')].find(b => b.textContent.includes('Reset')).click(); true")
            session.wait_for("document.querySelectorAll('#page table tbody tr').length >= 1", timeout=12)
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            drawer = session.text(".drawer")
            checks["payment_detail_sections"] = ("Payment information" in drawer and "Payment progress" in drawer and session.evaluate("document.querySelectorAll('.drawer .lifecycle-step').length") == 5)
            checks["payment_technical_hidden_by_default"] = "Transaction ID" not in drawer
            shot("payment-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
            time.sleep(0.2)
            checks["payment_technical_details"] = "Transaction ID" in session.text(".drawer") and "Raw internal status" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Treasury: plain-language rules first, hashes and raw IDs only after opening details.
            _goto(session, base, "treasury", "Treasury & Policies", "Active treasury policy")
            treasury_text = session.text("#page")
            pillars = session.evaluate("[...document.querySelectorAll('.decision-pillar')].map(el => el.innerText)")
            checks["treasury_plain_language_rules"] = bool(len(pillars) == 3 and any("ALLOW" in p for p in pillars) and any("REQUIRES APPROVAL" in p and "Additional authorization is required" in p for p in pillars) and any("BLOCKED" in p and "Payment violates a treasury rule" in p for p in pillars) and "Budget utilization" in treasury_text)
            checks["treasury_hash_hidden_by_default"] = "07433633bfaa" not in treasury_text
            session.evaluate("document.querySelector('#page .tech-details').open = true; true")
            checks["treasury_technical_details"] = "07433633bfaa" in session.text("#page")
            if session.evaluate("document.querySelectorAll('#page table tbody tr').length > 0"):
                session.evaluate("document.querySelector('#page table tbody tr').click(); true")
                session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
                time.sleep(0.25)
                tdrawer = session.text(".drawer")
                checks["treasury_decision_drawer_plain"] = "Decision summary" in tdrawer and "Outcome" in tdrawer and "pd_" not in tdrawer
                shot("treasury-decision-desktop", full_page=False)
                session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
                checks["treasury_decision_technical_details"] = "pd_" in session.text(".drawer")
                session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
                session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Approvals: readable progress, enriched recipient, policy binding note and technical binding in details.
            _goto(session, base, "approvals", "Approvals", "Approval requirements")
            approvals_text = session.text("#page")
            checks["approvals_progress_visible"] = session.evaluate("document.querySelectorAll('#page .progress__native').length") >= 1
            checks["approvals_plain_language"] = "Approval is required because the recipient is new" in approvals_text and "2 of 2" in approvals_text and "Why approval is needed" in approvals_text and "utest19q" in approvals_text
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            adrawer = session.text(".drawer")
            checks["approval_detail_plain_sections"] = all(p in adrawer for p in ("Payment information", "Why approval is needed", "Approval progress", "No approval or signing authority in the browser"))
            checks["approval_detail_binding_note"] = "Signature verification & policy binding" in adrawer and "Policy version binding" not in adrawer
            shot("approval-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
            checks["approval_technical_policy_binding"] = "Policy version binding" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Invoices: structured detail drawer, raw record only in technical details.
            _goto(session, base, "invoices", "Invoices", "Invoice records")
            checks["invoices_plain_table"] = all(p in session.text("#page") for p in ("Invoice", "Supplier", "Amount", "Verification", "Linked payment", "Risk findings", "Verified"))
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            idrawer = session.text(".drawer")
            checks["invoice_detail_plain_sections"] = all(p in idrawer for p in ("Invoice information", "Verification", "Risk findings", "A risk score is not a probability of fraud"))
            checks["invoice_technical_hidden"] = "Record ID" not in idrawer
            shot("invoice-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
            checks["invoice_technical_details"] = "Record ID" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Risk: deterministic vs AI separation; raw feature evidence only in technical details.
            _goto(session, base, "risk", "Risk Intelligence", "Fraud assessments")
            risk_text = session.text("#page")
            checks["risk_plain_explanation"] = all(p in risk_text for p in ("Risk scores are not probabilities", "synthetic data", "Deterministic findings", "AI model assessment", "Overall risk", "Recommended next step"))
            checks["risk_raw_features_hidden_by_default"] = "Feature contributions" not in risk_text
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            rdrawer = session.text(".drawer")
            checks["risk_detail_plain_sections"] = all(p in rdrawer for p in ("Deterministic findings", "AI model assessment", "Combined risk", "not a probability of fraud"))
            checks["risk_detail_technical_hidden"] = "Feature contributions" not in rdrawer and "Assessment ID" not in rdrawer
            shot("risk-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
            checks["risk_detail_technical_evidence"] = "Feature contributions (model evidence)" in session.text(".drawer") and "Assessment ID" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Audit & Trust: human activity summary first; raw events and store reports in technical details.
            _goto(session, base, "audit", "Audit & Trust", "Audit events")
            audit_text = session.text("#page")
            checks["audit_plain_summary"] = all(p in audit_text for p in ("Local verification is not independent external trust", "VERIFIED", "EXTERNAL", "NOT DEPLOYED", "NOT PERFORMED", "Audit events", "What is verified"))
            checks["audit_raw_hidden_by_default"] = "Session / request" not in audit_text and "Records checked" not in audit_text
            session.evaluate("[...document.querySelectorAll('#page .tech-details')].forEach(d => { d.open = true; }); true")
            time.sleep(0.2)
            audit_full = session.text("#page")
            checks["audit_technical_details"] = "Session / request" in audit_full and "Records checked" in audit_full
            session.evaluate("[...document.querySelectorAll('#page .tech-details')].forEach(d => { d.open = false; }); true")

            # Copilot: suggested questions, structured advisory answers, honest local notice, provider status in sidebar.
            _goto(session, base, "copilot", "AI Copilot", "Copilot conversation")
            session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)
            copilot_page = session.text("#page")
            suggestions = session.evaluate("[...document.querySelectorAll('.suggestion-card')].map(b => b.innerText.replace(/\\s+/g, ' ').trim())")
            checks["copilot_suggestions"] = suggestions
            checks["copilot_suggestion_list"] = bool(len(suggestions) == 5 and all(any(label in item for item in suggestions) for label in ("Explain my recent payments.", "Why was this payment blocked?", "What requires my attention?", "Explain the current treasury policy.", "Summarize recent risk findings.")))
            checks["copilot_provider_status"] = "REAL INFERENCE BLOCKED" in copilot_page and "MOCK AVAILABLE" in copilot_page and "No real AI model is connected" in copilot_page

            def click_suggestion(text: str) -> None:
                session.evaluate(f"[...document.querySelectorAll('.suggestion-card')].find(b => b.innerText.includes({text!r})).click(); true")

            def new_conversation() -> None:
                session.evaluate("[...document.querySelectorAll('button')].find(b => b.textContent.includes('New conversation')).click(); true")
                session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)

            click_suggestion("Explain my recent payments.")
            session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('Payments on record')", timeout=25)
            time.sleep(0.3)
            thread = session.text("#copilot-thread")
            section_titles = session.evaluate("[...document.querySelectorAll('#copilot-thread .answer-section__title')].map(el => el.textContent)")
            checks["copilot_suggestion_worked"] = "TREASURY_SUMMARY" in thread and "Payments on record" in thread
            checks["copilot_structured_sections"] = section_titles[:4] == ["What happened", "What it means", "Why it matters", "Recommended next step"]
            checks["copilot_distinguishes_ai_and_facts"] = "Verified facts" in thread and "AI interpretation · advisory" in thread and "Advisory" in thread
            checks["copilot_technical_hidden_by_default"] = "Provider metadata" not in thread and "Verified facts (structured)" not in thread
            shot("copilot-response-desktop")
            session.evaluate("document.querySelector('#copilot-thread .answer-card__tech').open = true; true")
            copilot_tech = session.text("#copilot-thread")
            checks["copilot_technical_details"] = "Provider metadata" in copilot_tech and "Verified facts (structured)" in copilot_tech

            new_conversation()
            click_suggestion("Why was this payment blocked?")
            session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('No blocked payment')", timeout=20)
            time.sleep(0.25)
            no_blocked_text = session.text("#copilot-thread")
            checks["copilot_no_fabricated_block"] = "No blocked payments are currently recorded" in no_blocked_text and "CIPHERUS data" in no_blocked_text and "NOT AI" in no_blocked_text
            shot("copilot-no-blocked-desktop")

            new_conversation()
            click_suggestion("Explain the current treasury policy.")
            session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('Treasury policy outcome')", timeout=25)
            policy_text = session.text("#copilot-thread")
            checks["copilot_policy_suggestion"] = "POLICY_EXPLANATION" in policy_text and "Requires approval" in policy_text

            new_conversation()
            click_suggestion("Summarize recent risk findings.")
            session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('Risk assessment:')", timeout=25)
            risk_copi = session.text("#copilot-thread")
            checks["copilot_risk_suggestion"] = "RISK_EXPLANATION" in risk_copi and "not a probability of fraud" in risk_copi.lower()
            checks["serious_browser_errors"] = _serious_errors(session)
            assert not _serious_errors(session), _serious_errors(session)

            # Mobile key pages at 390px.
            session.set_viewport(390, 844, mobile=True)
            overflow: dict[str, int] = {}
            for route, title, marker in (
                ("overview", "Overview", "Recent payments"),
                ("payments", "Payments", "Payment history"),
                ("treasury", "Treasury & Policies", "Active treasury policy"),
                ("approvals", "Approvals", "Approval requirements"),
                ("copilot", "AI Copilot", "Copilot conversation"),
                ("audit", "Audit & Trust", "Audit events"),
            ):
                _goto(session, base, route, title, marker)
                time.sleep(0.4)
                overflow[route] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                path = shots_dir / f"m017-{route}-mobile.png"
                session.screenshot(path, full_page=True)
                screenshots.append({"page": f"{route}-mobile", "viewport": "390x844", "file": str(path.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": path.stat().st_size})
                assert not _serious_errors(session), (route, _serious_errors(session))
            checks["mobile_overflow_px"] = overflow
            checks["mobile_no_horizontal_overflow"] = all(value <= 2 for value in overflow.values())
            checks["serious_browser_errors_after_mobile"] = _serious_errors(session)
        finally:
            session.close()
    finally:
        if server is not None:
            server.stop()
        shutil.rmtree(work, ignore_errors=True)
    required_true = (
        "session_token_session_storage_only", "fonts_loaded", "typography_scale", "plain_language_guides", "help_drawer_bilingual", "tooltips_present",
        "overview_wallet_not_connected", "overview_attention_explains", "overview_technical_hash_hidden", "settings_shows_m017",
        "operations_advanced_hub", "payments_human_statuses", "payments_status_guide_hides_internal_names", "payment_detail_sections",
        "payment_technical_hidden_by_default", "payment_technical_details", "treasury_plain_language_rules", "treasury_hash_hidden_by_default",
        "treasury_technical_details", "approvals_progress_visible", "approvals_plain_language", "approval_detail_plain_sections",
        "approval_detail_binding_note", "approval_technical_policy_binding", "invoices_plain_table", "invoice_detail_plain_sections",
        "invoice_technical_hidden", "invoice_technical_details", "risk_plain_explanation", "risk_raw_features_hidden_by_default",
        "risk_detail_plain_sections", "risk_detail_technical_hidden", "risk_detail_technical_evidence", "audit_plain_summary",
        "audit_raw_hidden_by_default", "audit_technical_details", "copilot_suggestion_list", "copilot_provider_status",
        "copilot_suggestion_worked", "copilot_structured_sections", "copilot_distinguishes_ai_and_facts", "copilot_technical_hidden_by_default",
        "copilot_technical_details", "copilot_no_fabricated_block", "copilot_policy_suggestion", "copilot_risk_suggestion",
        "mobile_no_horizontal_overflow",
    )
    checks_all = all(checks.get(key) is True for key in required_true) and checks.get("overview_kpi_count") == 4 and all(checks.get("grouped_nav_groups", [{}])[i]["label"] == label for i, label in enumerate(["Home", "Finance", "Security", "Intelligence", "System"])) and checks.get("desktop_1920_overflow_px", 99) <= 2 and checks.get("serious_browser_errors") == [] and checks.get("serious_browser_errors_after_mobile") == []
    return {
        "frontend_tested": True,
        "auth_mode": "local_dev_sessions",
        "environment": "real loopback API + local-dev auth + static frontend in headless Chrome + temporary synthetic local state; no live wallet/RPC/external services",
        "checks": checks,
        "checks_all_passed": bool(checks_all),
        "screenshots": screenshots,
    }


def _run_frontend_tests() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipherus-m017-tests-") as temp:
        junit = Path(temp) / "junit.xml"
        command = [sys.executable, "-m", "pytest", "tests/frontend", "-q", f"--junitxml={junit}"]
        started = time.time()
        completed = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True, timeout=900)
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
        "schema": "cipherus-m017-frontend-evidence-v1",
        "generated_at": int(args.now),
        "milestone": "M017",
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
    _write(evidence / "m017-frontend-evidence.json", payload)
    ok = bool(build["ok"] and validation["ok"] and captured.get("frontend_tested") and captured.get("checks_all_passed") and (args.skip_tests or tests.get("exit_code") == 0))
    print(json.dumps({
        "ok": ok, "build_ok": build["ok"], "validation_ok": validation["ok"],
        "frontend_tested": captured.get("frontend_tested"), "checks_all_passed": captured.get("checks_all_passed"),
        "screenshot_count": len(captured.get("screenshots", [])), "failed_checks": [k for k, v in (captured.get("checks") or {}).items() if v is False],
        "tests": tests, "secrets_included": False,
    }, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
