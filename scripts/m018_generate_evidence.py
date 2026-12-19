#!/usr/bin/env python3
"""Generate reproducible M018 frontend evidence and screenshots.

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

OPERATOR_PASSWORD = "m018-synthetic-test-password-123"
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
    for old in shots_dir.glob("m018-*.png"):
        old.unlink()
    screenshots: list[dict[str, Any]] = []
    checks: dict[str, Any] = {}
    if not find_chrome():
        return {"frontend_tested": False, "reason": "chrome_unavailable", "screenshots": [], "checks": checks}
    work = Path(tempfile.mkdtemp(prefix="cipherus-m018-ui-"))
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
            login_path = shots_dir / "m018-login.png"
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
            time.sleep(0.9)
            checks["operator_name"] = session.text("#account-name")
            checks["session_token_session_storage_only"] = bool(session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken') !== null && !Object.values(localStorage).some(v => String(v).includes(sessionStorage.getItem('cipherus.ui.apiToken')))"))
            checks["grouped_nav_groups"] = session.evaluate("[...document.querySelectorAll('.nav-group')].map(g => ({label: g.querySelector('.nav-section-label')?.textContent.trim(), paths: [...g.querySelectorAll('.nav-item')].map(a => a.getAttribute('data-path'))}))")
            nav_groups = checks["grouped_nav_groups"]
            checks["task_nav_complete"] = bool([g["label"] for g in nav_groups] == ["Overview", "Wallet", "Finance", "Security", "Intelligence", "System"] and [g["paths"] for g in nav_groups][1] == ["/portfolio", "/assets", "/activity"])

            identity = session.evaluate("""(async () => {
              await document.fonts.ready;
              const css = getComputedStyle(document.documentElement);
              const size = (sel) => parseFloat(getComputedStyle(document.querySelector(sel)).fontSize);
              const secondary = ['.subtle', '.card__subtitle', '.page-guide', '.section-heading__sub'].flatMap(sel => [...document.querySelectorAll(sel)].map(el => parseFloat(getComputedStyle(el).fontSize)));
              return {
                interLoaded: document.fonts.check('400 15px Inter'), plexMonoLoaded: document.fonts.check('400 12px "IBM Plex Mono"'),
                bgToken: css.getPropertyValue('--bg').trim().toLowerCase(), sidebarToken: css.getPropertyValue('--sidebar').trim().toLowerCase(),
                surfaceToken: css.getPropertyValue('--surface').trim().toLowerCase(), accentToken: css.getPropertyValue('--accent').trim().toLowerCase(),
                body: size('body'), pageTitle: size('.page-title'), sectionTitle: size('.section-heading__title'), nav: size('.nav-item'), button: size('.btn'),
                secondaryMin: secondary.length ? Math.min(...secondary) : 0,
                balanceFamily: getComputedStyle(document.querySelector('.balance-panel__amount')).fontFamily,
                addressFamily: getComputedStyle(document.querySelector('.address')).fontFamily,
              };
            })()""")
            checks["fonts"] = identity
            checks["fonts_loaded"] = bool(identity["interLoaded"] and identity["plexMonoLoaded"])
            checks["palette_tokens"] = bool(identity["bgToken"] == "#0b0e11" and identity["sidebarToken"] == "#101419" and identity["surfaceToken"] == "#151b21" and identity["accentToken"] == "#10b981")
            checks["typography_scale"] = bool(14 <= identity["body"] <= 16 and 26 <= identity["pageTitle"] <= 32 and 17 <= identity["sectionTitle"] <= 20 and 14 <= identity["nav"] <= 15 and 14 <= identity["button"] <= 15 and identity["secondaryMin"] >= 13 and "Inter" in identity["balanceFamily"] and "IBM Plex Mono" in identity["addressFamily"])

            def shot(name: str, *, full_page: bool = True, viewport: str = "1440x1000") -> str:
                time.sleep(0.25)
                path = shots_dir / f"m018-{name}.png"
                session.screenshot(path, full_page=full_page)
                screenshots.append({"page": name, "viewport": viewport, "file": str(path.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": path.stat().st_size})
                return session.text("#page")

            # Account menu behavior before taking the primary screenshot.
            session.evaluate("document.querySelector('.topbar__account').click(); true")
            session.wait_for("document.querySelector('.account-menu__pop') !== null", timeout=10)
            checks["account_menu_works"] = all(p in session.text(".account-menu__pop") for p in ("Settings", "Quick help", "Log out"))
            session.evaluate("document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); true")
            session.wait_for("document.querySelector('.account-menu__pop') === null", timeout=8)

            overview_text = shot("overview-desktop")
            checks["overview_not_kpi_grid"] = bool(session.evaluate("document.querySelectorAll('#page .metric-card').length === 0 && document.querySelectorAll('#page .overview-kpis').length === 0 && Boolean(document.querySelector('#page .balance-panel')) && Boolean(document.querySelector('#page .folio-summary'))"))
            balance_text = session.text(".balance-panel")
            checks["overview_wallet_not_connected"] = all(p in balance_text for p in ("Wallet balance", "Wallet not connected", "Not available", "Zcash (ZEC)", "zcash-testnet"))
            checks["overview_connectivity_separated"] = all(p in balance_text for p in ("Wallet connection", "Not connected", "Zcash RPC", "Not available", "Backend API", "Connected"))
            quick = session.evaluate("[...document.querySelectorAll('#page .quick-actions .btn')].map(b => ({text: b.textContent.trim(), tag: b.tagName, disabled: b.disabled, href: b.getAttribute('href'), title: b.getAttribute('title') || ''}))")
            quick_by = {item["text"]: item for item in quick}
            checks["quick_actions_safe"] = bool(quick_by.get("Send", {}).get("disabled") is True and "Not available" in quick_by.get("Send", {}).get("title", "") and quick_by.get("Receive", {}).get("disabled") is True and quick_by.get("View payments", {}).get("href") == "#/payments" and quick_by.get("Open Copilot", {}).get("href") == "#/copilot")
            checks["attention_center_compact"] = bool("Attention center" in overview_text and "Wallet not connected" in session.text(".attention-center") and session.evaluate("document.querySelector('.attention-row').getBoundingClientRect().height < 190"))
            session.evaluate("document.querySelector('.attention-row__why').open = true; true")
            checks["attention_explains_why_next"] = all(p in session.text(".attention-center") for p in ("Why it matters", "What to do next", "never asks for seed phrases"))
            session.evaluate("document.querySelector('.attention-row__why').open = false; true")
            recent_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].slice(0, 5).map(th => th.textContent.trim())")
            checks["overview_activity_columns"] = recent_headers == ["Transaction", "Recipient", "Amount", "Status", "Date"]
            checks["overview_activity_human"] = bool("INV-M008-1" in session.text("#page table") and "Completed" in session.text("#page table") and "confirmed" not in session.text("#page table").lower())
            checks["overview_assets_only_supported"] = bool("Portfolio / Assets" in overview_text and "ZEC" in overview_text and "Supported asset" in overview_text and "BTC" not in overview_text and "ETH" not in overview_text)
            checks["overview_treasury_plain"] = all(p in overview_text for p in ("Treasury summary", "Treasury policy status", "Active policy", "Maximum payment amount", "Daily spending limit", "Remaining budget", "Pending approvals", "Recipient restrictions"))
            checks["overview_technical_hash_hidden"] = "07433633bfaa" not in overview_text and "cipherus-treasury · version" not in overview_text
            checks["overview_system_status"] = all(p in overview_text for p in ("System status", "Connected", "Operational", "Verified locally", "Audit & trust events", "External verification", "NOT DEPLOYED"))
            checks["overview_copilot_callout"] = bool("AI Copilot" in overview_text and "Need help understanding a payment or treasury decision?" in overview_text and "REAL INFERENCE BLOCKED" in overview_text)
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

            # Desktop 1920 + 1280 overview screenshots and overflow.
            session.set_viewport(1920, 1080, mobile=False)
            _goto(session, base, "overview", "Overview", "Recent payments")
            overview_1920 = shot("overview-1920", viewport="1920x1080")
            checks["desktop_1920_overflow_px"] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            checks["overview_1920_balance_summary"] = bool(session.evaluate("Boolean(document.querySelector('.balance-panel') && document.querySelector('.folio-summary'))"))
            session.set_viewport(1280, 900, mobile=False)
            _goto(session, base, "overview", "Overview", "Recent payments")
            shot("overview-1280", viewport="1280x900")
            checks["desktop_1280_overflow_px"] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            checks["overview_1280_primary_widths"] = bool(session.evaluate("document.querySelector('.balance-panel').getBoundingClientRect().width > 500 && document.querySelector('.folio-summary').getBoundingClientRect().width > 250"))
            session.set_viewport(1440, 1000, mobile=False)

            pages = [
                ("portfolio", "Portfolio", "Total wallet balance"),
                ("assets", "Assets", "Supported assets"),
                ("activity", "Activity", "Transaction activity"),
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
            checks["settings_shows_m018"] = "M018 — Institutional Crypto Finance UI" in page_texts["settings"] and "M018 UI" in page_texts["settings"]

            # Portfolio (disconnected state, no fabricated balances, separated connectivity).
            _goto(session, base, "portfolio", "Portfolio", "Total wallet balance")
            portfolio_text = session.text("#page")
            checks["wallet_portfolio_disconnected"] = bool("Wallet not connected" in portfolio_text and "Backend connected" in portfolio_text and "Backend connectivity is not proof of a connected wallet" in portfolio_text and "0.00000000 ZEC" not in portfolio_text)
            checks["wallet_portfolio_distinct_states"] = all(p in session.text(".wallet-side-panel") for p in ("Wallet not connected", "Zcash RPC", "Not connected", "Backend API", "Connected", "zcash-testnet", "ZEC (Zcash)"))
            checks["wallet_actions_disabled"] = bool(session.evaluate("[...document.querySelectorAll('#page .action-stack .btn')].length === 2 && [...document.querySelectorAll('#page .action-stack .btn')].every(b => b.disabled)"))
            checks["wallet_technical_hidden"] = "wallet_backend_not_configured" not in portfolio_text
            session.evaluate("[...document.querySelectorAll('#page .tech-details')].find(d => d.innerText.includes('Technical wallet details')).open = true; true")
            checks["wallet_technical_details"] = "wallet_backend_not_configured" in session.text("#page") and "Wallet visibility endpoint" in session.text("#page")
            session.evaluate("[...document.querySelectorAll('#page .tech-details')].forEach(d => { d.open = false; }); true")

            # Assets (real supported asset only).
            _goto(session, base, "assets", "Assets", "Supported assets")
            assets_text = session.text("#page")
            asset_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
            asset_rows = session.evaluate("[...document.querySelectorAll('#page table tbody tr')].map(tr => tr.innerText.replace(/\\s+/g, ' ').trim())")
            checks["assets_columns"] = asset_headers == ["Asset", "Network", "Available balance", "Asset status"]
            checks["assets_only_supported"] = bool(len(asset_rows) == 1 and "ZEC" in asset_rows[0] and "zcash-testnet" in asset_rows[0] and not any(fake in assets_text for fake in ("BTC", "Bitcoin", "ETH", "Ethereum", "USDT", "SOL", "BNB")))
            checks["assets_readonly_boundaries"] = all(p in assets_text for p in ("Supported asset", "Zcash (ZEC)", "Trading, swaps, staking", "Not available", "Wallet not connected"))
            checks["assets_no_market_data_default"] = "No market data" not in assets_text
            session.evaluate("document.querySelector('#page .tech-details').open = true; true")
            checks["assets_technical_details"] = "No market data" in session.text("#page") and "wallet_backend_not_configured" in session.text("#page")

            # Activity (payment activity, filters/reset, contextual drawer).
            _goto(session, base, "activity", "Activity", "Transaction activity")
            activity_text = session.text("#page")
            activity_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
            checks["activity_columns"] = activity_headers[:5] == ["Transaction", "Recipient", "Amount", "Status", "Date"]
            checks["activity_scope"] = bool("Transaction activity" in activity_text and "INV-M008-1" in activity_text and "Completed" in activity_text and "confirmed" not in session.text("#page table").lower() and "Activity scope" in activity_text)
            session.evaluate("""(() => { const i = document.querySelector('#page input[name=q]'); i.value = 'no-such-activity-xyz'; document.querySelector('#page form.filters').requestSubmit(); return true; })()""")
            session.wait_for("document.querySelector('#page')?.innerText.includes('No activity matches')", timeout=12)
            session.evaluate("[...document.querySelectorAll('#page button')].find(b => b.textContent.includes('Reset')).click(); true")
            session.wait_for("document.querySelectorAll('#page table tbody tr').length >= 1", timeout=12)
            checks["activity_filter_reset"] = True
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            activity_drawer = session.text(".drawer")
            checks["activity_detail_drawer"] = all(p in activity_drawer for p in ("Overview", "Progress", "Intent created", "Policy evaluated", "Approval completed", "Broadcast", "Confirmation"))
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Payments: status guide, progress labels, technical fields and reconciliation evidence.
            _goto(session, base, "payments", "Payments", "Payment history")
            payments_text = session.text("#page")
            checks["payments_human_statuses"] = "Completed" in payments_text and "broadcast_unknown" not in payments_text.lower()
            session.evaluate("document.querySelector('#page .guide-details').open = true; true")
            legend = session.text("#page .lifecycle-legend").lower()
            checks["payments_status_guide_hides_internal_names"] = all(label in legend for label in ("draft", "awaiting approval", "approved", "processing", "completed", "failed", "needs investigation", "expired")) and "broadcast_unknown" not in legend
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            drawer = session.text(".drawer")
            step_titles = session.evaluate("[...document.querySelectorAll('.drawer .lifecycle-step__title')].map(el => el.textContent)")
            checks["payment_progress_steps"] = step_titles == ["Intent created", "Policy evaluated", "Approval completed", "Broadcast", "Confirmation"]
            checks["payment_detail_overview"] = all(p in drawer for p in ("Overview", "Progress", "Payment reference", "Current status", "Amount", "Recipient"))
            checks["payment_technical_hidden_by_default"] = "TxID" not in drawer and "Internal lifecycle state" not in drawer and "Reconciliation evidence" not in drawer
            shot("payment-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
            time.sleep(0.2)
            ptech = session.text(".drawer")
            checks["payment_technical_details"] = all(p.lower() in ptech.lower() for p in ("TxID", "Fee", "Network", "Internal lifecycle state", "Reconciliation evidence", "confirmed"))
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Treasury: plain-language outcomes, limits, recipient restrictions, approval requirements, hidden hash.
            _goto(session, base, "treasury", "Treasury & Policies", "Active treasury policy")
            treasury_text = session.text("#page")
            pillars = session.evaluate("[...document.querySelectorAll('.decision-pillar')].map(el => el.innerText)")
            checks["treasury_plain_language_rules"] = bool(len(pillars) == 3 and any("ALLOW" in p for p in pillars) and any("REQUIRES APPROVAL" in p and "Additional authorization is required" in p for p in pillars) and any("BLOCKED" in p and "Payment violates a treasury rule" in p for p in pillars))
            checks["treasury_restrictions_and_approvals"] = all(p in treasury_text for p in ("Spending overview", "payment limits", "Recipient restrictions", "Transparent recipients", "Blocked", "Trusted recipients", "Approval requirements", "Approval tiers", "Roles allowed to approve"))
            checks["treasury_hash_hidden_by_default"] = "07433633bfaa" not in treasury_text
            checks["treasury_readonly_no_edit_buttons"] = not any("edit" in item.lower() or "save" in item.lower() for item in session.evaluate("[...document.querySelectorAll('#page button')].map(b => b.textContent)"))
            session.evaluate("document.querySelector('#page .tech-details').open = true; true")
            checks["treasury_technical_details"] = "07433633bfaa" in session.text("#page")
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

            # Approvals: visible policy binding, progress, drawer, hidden technical version binding.
            _goto(session, base, "approvals", "Approvals", "Approval requirements")
            approvals_text = session.text("#page")
            checks["approvals_progress_visible"] = session.evaluate("document.querySelectorAll('#page .progress__native').length") >= 1
            checks["approvals_workspace_plain"] = all(p in approvals_text for p in ("Policy cipherus-treasury v1", "Why approval is needed", "Roles needed", "Approval progress", "Expires", "2 of 2", "Completed", "utest19q"))
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            adrawer = session.text(".drawer")
            checks["approval_detail_policy_binding"] = "Policy binding" in adrawer and "cipherus-treasury v1" in adrawer and "Policy version binding" not in adrawer and "No approval or signing authority in the browser" in adrawer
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

            # Risk: deterministic vs AI, M018 sections, feature evidence hidden until details.
            _goto(session, base, "risk", "Risk Intelligence", "Fraud assessments")
            risk_text = session.text("#page")
            risk_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
            checks["risk_headers"] = all(h in risk_headers for h in ("Deterministic rules", "AI assessment", "Overall risk", "Recommended action"))
            checks["risk_plain_explanation"] = all(p in risk_text for p in ("Risk scores are not probabilities", "synthetic data", "Deterministic rules", "AI assessment", "Overall risk", "Recommended action"))
            checks["risk_raw_features_hidden_by_default"] = "Feature contributions" not in risk_text
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            time.sleep(0.25)
            rdrawer = session.text(".drawer")
            checks["risk_detail_plain_sections"] = all(p in rdrawer for p in ("What was detected", "Deterministic rules triggered", "What the AI assessed", "Recommended action", "Combined risk", "not a probability of fraud"))
            checks["risk_detail_technical_hidden"] = "Feature contributions (model evidence)" not in rdrawer and "Assessment ID" not in rdrawer
            shot("risk-detail-desktop", full_page=False)
            session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
            checks["risk_detail_technical_evidence"] = "Feature contributions (model evidence)" in session.text(".drawer") and "Assessment ID" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)

            # Audit & Trust: readable timeline, checkpoint/external status, raw events in technical details.
            _goto(session, base, "audit", "Audit & Trust", "Audit events")
            audit_text = session.text("#page")
            timeline_count = session.evaluate("document.querySelectorAll('#page .activity-timeline__item').length")
            checks["audit_timeline"] = bool(1 <= timeline_count <= 12)
            checks["audit_plain_summary"] = all(p in audit_text for p in ("Local verification is not independent external trust", "VERIFIED", "EXTERNAL", "NOT DEPLOYED", "NOT PERFORMED", "Audit events", "What is verified", "Local checkpoint", "External verification"))
            checks["audit_raw_hidden_by_default"] = "Session / request" not in audit_text and "Records checked" not in audit_text
            session.evaluate("[...document.querySelectorAll('#page .tech-details')].forEach(d => { d.open = true; }); true")
            time.sleep(0.2)
            audit_full = session.text("#page")
            checks["audit_technical_details"] = "Session / request" in audit_full and "Records checked" in audit_full
            session.evaluate("[...document.querySelectorAll('#page .tech-details')].forEach(d => { d.open = false; }); true")

            # Operations: connectivity/readiness matrix + advanced tools + lifecycle.
            _goto(session, base, "operations", "Operations", "Operational lifecycle")
            ops_text = session.text("#page")
            ops_cells = session.evaluate("[...document.querySelectorAll('#page .ops-readiness__label')].map(el => el.textContent)")
            checks["operations_readiness_matrix"] = all(label in ops_cells for label in ("Backend API", "Wallet connectivity", "Zcash RPC", "Infrastructure readiness", "Copilot provider", "Network", "Local integrity"))
            checks["operations_advanced_hub"] = all(p in ops_text for p in ("Advanced tools", "Infrastructure diagnostics", "Trust & Checkpoints", "Audit & Trust", "Settings & connection", "Operational lifecycle", "READ ONLY", "CONFIRMED", "REQUIRE_APPROVAL"))
            session.evaluate("document.querySelector('#page .tech-details').open = true; true")
            checks["operations_technical_details"] = "Wallet visibility endpoint" in session.text("#page") and "Copilot mock available" in session.text("#page")

            # Copilot: product-like workspace, suggestions, structured advisory answers, honest no-blocked notice.
            _goto(session, base, "copilot", "AI Copilot", "Copilot conversation")
            session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)
            copilot_page = session.text("#page")
            suggestions = session.evaluate("[...document.querySelectorAll('.suggestion-card')].map(b => b.innerText.replace(/\\s+/g, ' ').trim())")
            checks["copilot_suggestions"] = suggestions
            checks["copilot_suggestion_list"] = bool(len(suggestions) == 5 and all(any(label in item for item in suggestions) for label in ("Explain my recent payments.", "Why was this payment blocked?", "What requires my attention?", "Explain the current treasury policy.", "Summarize recent risk findings.")))
            checks["copilot_workspace_shell"] = bool("How can I help with your treasury?" in copilot_page and "CIPHERUS Copilot" in copilot_page and session.evaluate("Boolean(document.querySelector('.copilot-composer__box'))") and "Advisory answers" in copilot_page)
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

            # Clicking a recent activity row on Overview opens the contextual drawer in place.
            _goto(session, base, "overview", "Overview", "Recent payments")
            session.evaluate("document.querySelector('#page table tbody tr').click(); true")
            session.wait_for("document.querySelector('.drawer') !== null", timeout=15)
            checks["overview_row_opens_drawer"] = "Overview" in session.text(".drawer") and "Progress" in session.text(".drawer")
            session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
            session.wait_for("document.querySelector('.drawer') === null", timeout=10)
            checks["serious_browser_errors"] = _serious_errors(session)
            assert not _serious_errors(session), _serious_errors(session)

            # Mobile 390px key pages.
            session.set_viewport(390, 844, mobile=True)
            overflow: dict[str, int] = {}
            for route, title, marker in (
                ("overview", "Overview", "Recent payments"),
                ("portfolio", "Portfolio", "Total wallet balance"),
                ("assets", "Assets", "Supported assets"),
                ("activity", "Activity", "Transaction activity"),
                ("payments", "Payments", "Payment history"),
                ("treasury", "Treasury & Policies", "Active treasury policy"),
                ("approvals", "Approvals", "Approval requirements"),
                ("copilot", "AI Copilot", "Copilot conversation"),
                ("audit", "Audit & Trust", "Audit events"),
            ):
                _goto(session, base, route, title, marker)
                time.sleep(0.45)
                overflow[route] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                path = shots_dir / f"m018-{route}-mobile.png"
                session.screenshot(path, full_page=True)
                screenshots.append({"page": f"{route}-mobile", "viewport": "390x844", "file": str(path.relative_to(ROOT / "evidence")).replace("\\", "/"), "bytes": path.stat().st_size})
                assert not _serious_errors(session), (route, _serious_errors(session))
            checks["mobile_overflow_px"] = overflow
            checks["mobile_no_horizontal_overflow"] = all(value <= 2 for value in overflow.values())
            checks["mobile_nav_works"] = False
            try:
                session.evaluate("document.querySelector('.topbar__menu').click(); true")
                session.wait_for("document.querySelector('.app-shell').classList.contains('is-mobile-open')", timeout=5)
                session.evaluate("document.querySelector('.nav-item[data-path=\"/portfolio\"]').click(); true")
                session.wait_for("document.querySelector('.page-title')?.textContent === 'Portfolio'", timeout=12)
                session.wait_for("!document.querySelector('.app-shell').classList.contains('is-mobile-open')", timeout=8)
                checks["mobile_nav_works"] = True
            except Exception as exc:  # pragma: no cover - recorded as evidence failure
                checks["mobile_nav_error"] = str(exc)[:200]
            checks["serious_browser_errors_after_mobile"] = _serious_errors(session)
        finally:
            session.close()
    finally:
        if server is not None:
            server.stop()
        shutil.rmtree(work, ignore_errors=True)
    required_true = (
        "session_token_session_storage_only", "task_nav_complete", "fonts_loaded", "palette_tokens", "typography_scale", "account_menu_works",
        "overview_not_kpi_grid", "overview_wallet_not_connected", "overview_connectivity_separated", "quick_actions_safe", "attention_center_compact",
        "attention_explains_why_next", "overview_activity_columns", "overview_activity_human", "overview_assets_only_supported",
        "overview_treasury_plain", "overview_technical_hash_hidden", "overview_system_status", "overview_copilot_callout", "plain_language_guides",
        "tooltips_present", "help_drawer_bilingual", "settings_shows_m018", "wallet_portfolio_disconnected", "wallet_portfolio_distinct_states",
        "wallet_actions_disabled", "wallet_technical_hidden", "wallet_technical_details", "assets_columns", "assets_only_supported",
        "assets_readonly_boundaries", "assets_no_market_data_default", "assets_technical_details", "activity_columns", "activity_scope",
        "activity_filter_reset", "activity_detail_drawer", "payments_human_statuses", "payments_status_guide_hides_internal_names",
        "payment_progress_steps", "payment_detail_overview", "payment_technical_hidden_by_default", "payment_technical_details",
        "treasury_plain_language_rules", "treasury_restrictions_and_approvals", "treasury_hash_hidden_by_default", "treasury_readonly_no_edit_buttons",
        "treasury_technical_details", "treasury_decision_drawer_plain", "treasury_decision_technical_details", "approvals_progress_visible",
        "approvals_workspace_plain", "approval_detail_policy_binding", "approval_technical_policy_binding", "invoices_plain_table",
        "invoice_detail_plain_sections", "invoice_technical_hidden", "invoice_technical_details", "risk_headers", "risk_plain_explanation",
        "risk_raw_features_hidden_by_default", "risk_detail_plain_sections", "risk_detail_technical_hidden", "risk_detail_technical_evidence",
        "audit_timeline", "audit_plain_summary", "audit_raw_hidden_by_default", "audit_technical_details", "operations_readiness_matrix",
        "operations_advanced_hub", "operations_technical_details", "copilot_suggestion_list", "copilot_workspace_shell", "copilot_provider_status",
        "copilot_suggestion_worked", "copilot_structured_sections", "copilot_distinguishes_ai_and_facts", "copilot_technical_hidden_by_default",
        "copilot_technical_details", "copilot_no_fabricated_block", "copilot_policy_suggestion", "copilot_risk_suggestion",
        "overview_row_opens_drawer", "mobile_no_horizontal_overflow", "mobile_nav_works",
    )
    checks_all = (
        all(checks.get(key) is True for key in required_true)
        and checks.get("desktop_1920_overflow_px", 99) <= 2
        and checks.get("desktop_1280_overflow_px", 99) <= 2
        and checks.get("overview_1920_balance_summary") is True
        and checks.get("overview_1280_primary_widths") is True
        and checks.get("serious_browser_errors") == []
        and checks.get("serious_browser_errors_after_mobile") == []
    )
    return {
        "frontend_tested": True,
        "auth_mode": "local_dev_sessions",
        "environment": "real loopback API + local-dev auth + static frontend in headless Chrome + temporary synthetic local state; no live wallet/RPC/external services",
        "checks": checks,
        "checks_all_passed": bool(checks_all),
        "screenshots": screenshots,
    }


def _run_frontend_tests() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipherus-m018-tests-") as temp:
        junit = Path(temp) / "junit.xml"
        command = [sys.executable, "-m", "pytest", "tests/frontend", "-q", f"--junitxml={junit}"]
        started = time.time()
        completed = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True, timeout=1200)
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
        "schema": "cipherus-m018-frontend-evidence-v1",
        "generated_at": int(args.now),
        "milestone": "M018",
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
    _write(evidence / "m018-frontend-evidence.json", payload)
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
