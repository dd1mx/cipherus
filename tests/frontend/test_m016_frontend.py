"""M016/M017 redesigned frontend validation: task-based navigation, core/supporting UX, Copilot suggestions, progressive disclosure, responsive layout and preserved security boundaries.

Presentation assertions from the earlier M016 redesign were updated for the M017 user-centered IA and copy; security/no-execution/no-secret boundaries are unchanged.
"""
from __future__ import annotations

import pytest

from tests.frontend.cdp import ChromeSession, find_chrome
from tests.frontend.fixtures import full_state_and_core, seed_copilot_activity, start_server

pytestmark = pytest.mark.skipif(find_chrome() is None, reason="Chrome/Edge binary not available for headless UI tests")


@pytest.fixture(scope="module")
def m016_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("m016-ui")
    fixture = full_state_and_core(root)
    server, base = start_server(fixture["core"])
    seed_copilot_activity(base, fixture["state"], now=fixture["now"])
    yield {"base": base, "fixture": fixture}
    server.stop()


def _serious_errors(session: ChromeSession):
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


def _open(session: ChromeSession, base: str, route: str, title: str, marker: str | None = None):
    session.navigate(base + f"/#/{route}")
    session.wait_for(f"document.querySelector('.page-title')?.textContent === {title!r}", timeout=15)
    if marker:
        session.wait_for(f"document.querySelector('#page')?.innerText.includes({marker!r})", timeout=15)


def test_redesigned_shell_grouped_navigation_breadcrumbs_kickers_and_sidebar_shortcut(m016_env):
    base = m016_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=15)
        groups = session.evaluate("[...document.querySelectorAll('.nav-section-label')].map(el => el.textContent.trim())")
        assert groups == ["Home", "Finance", "Security", "Intelligence", "System"], groups
        assert session.evaluate("document.querySelectorAll('.nav-group').length") == 5
        assert session.evaluate("document.querySelector('.nav-more') !== null && document.querySelector('.nav-more:not([open])') !== null") is True
        assert session.evaluate("document.querySelector('.nav-more .nav-item[data-path=\"/infrastructure\"]') !== null") is True
        assert session.evaluate("document.querySelector('.nav-more .nav-item[data-path=\"/trust\"]') !== null") is True
        assert session.evaluate("document.querySelectorAll('.nav-item__index').length") == 0
        assert "OVERVIEW" in session.text("#page-eyebrow") and session.text("#page-eyebrow").startswith("CIPHERUS /")
        assert "home / overview" in session.text(".page-header__kicker").lower()
        assert session.evaluate("document.querySelector('.page-guide') !== null") is True
        assert "in plain words" in session.text(".page-guide").lower()
        assert session.evaluate("document.querySelector('.nav-item[data-path=\"/overview\"]').classList.contains('is-active')") is True
        # Bilingual quick-help drawer is reachable from the topbar and closes cleanly.
        session.evaluate("document.querySelector('.topbar__help').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=10)
        help_text = session.text(".drawer")
        assert "Начните здесь" in help_text and "broadcast_unknown" in help_text and "Никогда не вводите секреты" in help_text
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        session.wait_for("document.querySelector('.drawer') === null", timeout=10)
        # Keyboard shortcut "[" collapses the sidebar; active nav labels hide as before.
        session.evaluate("document.body.dispatchEvent(new KeyboardEvent('keydown', { key: '[', bubbles: true })); true")
        session.wait_for("document.querySelector('.app-shell').classList.contains('is-collapsed')", timeout=5)
        assert session.evaluate("getComputedStyle(document.querySelector('.nav-item__label')).display") == "none"
        session.evaluate("document.body.dispatchEvent(new KeyboardEvent('keydown', { key: '[', bubbles: true })); true")
        session.wait_for("!document.querySelector('.app-shell').classList.contains('is-collapsed')", timeout=5)
        # Real nav click updates title, breadcrumb, page kicker and active state.
        session.evaluate("document.querySelector('.nav-item[data-path=\"/payments\"]').click(); true")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Payments'", timeout=12)
        assert "FINANCE / PAYMENTS" in session.text("#page-eyebrow")
        assert "finance / payments" in session.text(".page-header__kicker").lower()
        assert session.evaluate("document.querySelector('.nav-item[data-path=\"/payments\"]').classList.contains('is-active')") is True
        assert session.evaluate("document.querySelector('.sidebar__brand-row .brand-name')?.textContent === 'CIPHERUS'") is True
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_overview_financial_summary_attention_and_redesigned_dashboard_hierarchy(m016_env):
    base = m016_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1050)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=15)
        text = session.text("#page")
        # Simplified task dashboard: no quick-link grid or old clutter.
        assert session.evaluate("document.querySelectorAll('.quick-link').length") == 0
        assert "Operational snapshot" not in text and "Risk intelligence" not in text and "Invoice intelligence" not in text
        assert session.evaluate("document.querySelectorAll('.metric-card').length") == 4
        for label in ("Wallet balance", "Pending payments", "Awaiting approval", "System status"):
            assert label in text, label
        assert "Wallet not connected" in text and "Not available" in text
        assert "Attention required" in text
        assert "What happened" in text and "Why it matters" in text and "What to do next" in text
        assert "LOCAL DEVELOPMENT" in session.text() and "NO EXECUTION AUTHORITY" in session.text()
        assert "Treasury policy status" in text and "Audit & trust events" in text and "AI Copilot" in text
        assert "LIVE BACKEND" in text
        # Navigation still works from the simplified sidebar.
        session.evaluate("document.querySelector('.nav-item[data-path=\"/copilot\"]').click(); true")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'AI Copilot'", timeout=12)
        _open(session, base, "overview", "Overview", "Recent payments")
        # Operations is a top-level System item; developer tools live in the collapsed Advanced group and auto-open when active.
        _open(session, base, "operations", "Operations", "Operational lifecycle")
        assert session.evaluate("document.querySelector('.nav-more').open") is False
        _open(session, base, "infrastructure", "Infrastructure", "Wallet visibility")
        assert session.evaluate("document.querySelector('.nav-more').open") is True
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_payments_human_statuses_columns_filters_and_structured_detail(m016_env):
    base = m016_env["base"]
    session = ChromeSession(url=base + "/#/payments", width=1440, height=1050)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Payments'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Payment history')", timeout=15)
        page_text = session.text("#page")
        assert "Completed" in page_text
        assert "INV-M008-1" in page_text
        # The status guide is progressively disclosed behind a summary.
        session.evaluate("document.querySelector('#page .guide-details').open = true; true")
        legend_text = session.text("#page .lifecycle-legend")
        for label in ("Draft", "Awaiting approval", "Approved", "Processing", "Completed", "Failed", "Needs investigation", "Expired"):
            assert label.lower() in legend_text.lower(), label
        assert "broadcast_unknown" not in legend_text.lower()
        headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        assert {"Payment", "Recipient", "Amount", "Status", "Date"}.issubset(set(headers)), headers
        # Real search/filter interaction through the existing GET API.
        session.evaluate("""(() => { const i = document.querySelector('#page input[name=q]'); i.value = 'no-such-payment-xyz'; document.querySelector('#page form.filters').requestSubmit(); return true; })()""")
        session.wait_for("document.querySelector('#page')?.innerText.includes('No matching payments')", timeout=12)
        session.evaluate("[...document.querySelectorAll('#page button')].find(b => b.textContent.includes('Reset')).click(); true")
        session.wait_for("document.querySelectorAll('#page table tbody tr').length >= 1", timeout=12)
        # Detail drawer: structured sections, supported-only progress steps and technical details behind disclosure.
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer = session.text(".drawer")
        assert "Payment information" in drawer and "Payment progress" in drawer
        for step_title in ("Created", "Policy checked", "Approval completed", "Submitted", "Confirmed"):
            assert step_title in drawer, step_title
        assert session.evaluate("document.querySelectorAll('.drawer .lifecycle-step').length") == 5
        assert "Transaction ID" not in drawer
        session.evaluate("const d = document.querySelector('.drawer .tech-details'); d.open = true; true")
        tech = session.text(".drawer")
        assert "Transaction ID" in tech and "Raw internal status" in tech and "confirmed" in tech.lower()
        assert "Press Esc to close" in drawer or "Esc" in drawer
        buttons = session.evaluate("[...document.querySelectorAll('.drawer button')].map(b => b.textContent.trim().toLowerCase())")
        for forbidden in ("execute payment", "approve payment", "sign payment", "broadcast payment", "rebroadcast", "reconcile now"):
            assert not any(forbidden in item for item in buttons), (forbidden, buttons)
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_treasury_plain_language_rules_budget_utilization_and_approvals_progress(m016_env):
    base = m016_env["base"]
    session = ChromeSession(url=base + "/#/treasury", width=1440, height=1100)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Treasury & Policies'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Active treasury policy')", timeout=15)
        pillars = session.evaluate("[...document.querySelectorAll('.decision-pillar')].map(el => el.innerText)")
        assert len(pillars) == 3
        assert any("ALLOW" in item for item in pillars) and any("REQUIRES APPROVAL" in item for item in pillars) and any("BLOCKED" in item for item in pillars), pillars
        text = session.text("#page")
        assert "Payment follows treasury rules" in text and "Additional authorization is required" in text and "Payment violates a treasury rule" in text
        assert "Budget utilization" in text and "latest recorded policy check" in text
        assert session.evaluate("document.querySelectorAll('.progress__native').length") >= 3
        assert "Policy modification is not available in the frontend" in text
        # Hashes and versions stay in the advanced details panel.
        assert "07433633bfaa" not in text
        session.evaluate("document.querySelector('#page .tech-details').open = true; true")
        assert "07433633bfaa" in session.text("#page")
        # Approvals workspace: human progress, reasons and policy-binding note.
        _open(session, base, "approvals", "Approvals", "Approval requirements")
        assert session.evaluate("document.querySelectorAll('#page .progress__native').length") >= 1
        approvals_text = session.text("#page")
        assert "Completed" in approvals_text and "INV-M008-1" in approvals_text
        assert "2 of 2" in approvals_text or "2 required" in approvals_text
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer = session.text(".drawer")
        assert "Payment information" in drawer and "Approval progress" in drawer
        assert "Signature verification & policy binding" in drawer
        assert "Policy version binding" not in drawer
        assert "never in the browser" in drawer
        session.evaluate("const d = document.querySelector('.drawer .tech-details'); d.open = true; true")
        assert "Policy version binding" in session.text(".drawer")
        buttons = session.evaluate("[...document.querySelectorAll('.drawer button')].map(b => b.textContent.trim().toLowerCase())")
        assert not any(("approve" in item or "sign" in item) and "close" not in item for item in buttons), buttons
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_copilot_suggested_questions_and_structured_answers(m016_env):
    base = m016_env["base"]
    session = ChromeSession(url=base + "/#/copilot", width=1440, height=1050)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'AI Copilot'", timeout=15)
        session.wait_for("document.querySelector('#copilot-text') !== null", timeout=15)
        suggestions = session.evaluate("[...document.querySelectorAll('.suggestion-card')].map(b => b.innerText.replace(/\\s+/g, ' ').trim())")
        assert len(suggestions) == 5, suggestions
        for expected in ("Explain my recent payments.", "Why was this payment blocked?", "What requires my attention?", "Explain the current treasury policy.", "Summarize recent risk findings."):
            assert any(expected in item for item in suggestions), (expected, suggestions)
        # Clicking a suggested question performs a supported request and renders a structured advisory answer.
        session.evaluate("[...document.querySelectorAll('.suggestion-card')].find(b => b.innerText.includes('Explain my recent payments')).click(); true")
        session.wait_for("document.querySelector('#copilot-thread')?.innerText.toLowerCase().includes('verified facts')", timeout=25)
        session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('TREASURY_SUMMARY')", timeout=25)
        thread = session.text("#copilot-thread")
        thread_lower = thread.lower()
        assert "explain my recent payments" in thread_lower
        for section in ("what happened", "what it means", "why it matters", "recommended next step"):
            assert section in thread_lower, section
        assert "verified facts" in thread_lower and "ai interpretation" in thread_lower and "advisory" in thread_lower
        assert "payments on record" in thread_lower
        assert session.evaluate("document.querySelectorAll('#copilot-thread .response-stack').length") >= 1
        assert "REAL INFERENCE BLOCKED" in session.text() and "MOCK AVAILABLE" in session.text()
        buttons = session.evaluate("[...document.querySelectorAll('#page button')].map(b => b.textContent.trim().toLowerCase())")
        for forbidden in ("approve payment", "sign payment", "broadcast payment", "execute payment"):
            assert not any(forbidden in item for item in buttons), (forbidden, buttons)
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_redesigned_pages_mobile_responsive_and_settings_show_current_ui_revision(m016_env):
    base = m016_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=390, height=844)
    try:
        mobile_pages = [
            ("overview", "Overview", "Recent payments"),
            ("payments", "Payments", "Payment history"),
            ("invoices", "Invoices", "Invoice records"),
            ("treasury", "Treasury & Policies", "Active treasury policy"),
            ("approvals", "Approvals", "Approval requirements"),
            ("copilot", "AI Copilot", "Copilot conversation"),
            ("audit", "Audit & Trust", "Audit events"),
            ("trust", "Trust & Checkpoints", "Trust scope summary"),
            ("infrastructure", "Infrastructure", "Wallet visibility"),
            ("operations", "Operations", "Operational lifecycle"),
        ]
        for route, title, marker in mobile_pages:
            _open(session, base, route, title, marker)
            overflow = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            assert overflow <= 2, (route, overflow)
            assert _serious_errors(session) == [], (route, _serious_errors(session))
        # Settings desktop: current UI revision is surfaced while legacy token flow stays intact.
        session.set_viewport(1440, 1000, mobile=False)
        _open(session, base, "settings", "Settings", "Backend connection")
        text = session.text()
        assert "M017 — User-Centered UI/UX Redesign" in text
        assert "M017 UI" in text
        assert "No secret entry for provider/wallet credentials" in text
        assert _serious_errors(session) == []
    finally:
        session.close()
