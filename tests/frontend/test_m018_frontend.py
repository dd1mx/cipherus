"""M018 Institutional Crypto Finance UI validation.

Covers the new design identity (Inter/IBM Plex Mono, emerald-on-charcoal tokens, account menu),
the portfolio-oriented Overview, new Wallet views (Portfolio, Assets, Activity) built only from real data,
M018 refinements across Payments/Treasury/Approvals/Risk/Audit/Operations/Copilot,
and responsive layouts at 1920 / 1440 / 1280 / 390 pixels.
"""
from __future__ import annotations

import pytest

from tests.frontend.cdp import ChromeSession, find_chrome
from tests.frontend.fixtures import full_state_and_core, seed_copilot_activity, start_server

pytestmark = pytest.mark.skipif(find_chrome() is None, reason="Chrome/Edge binary not available for headless UI tests")
pytest.skip(
    "Historical dark-sidebar UI suite (M018). PR #1 (df6043e) replaced that interface with the light top-navigation redesign; "
    "assertions here describe removed layouts/labels. Current browser coverage lives in tests/frontend/test_light_ui_frontend.py.",
    allow_module_level=True,
)


@pytest.fixture(scope="module")
def m018_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("m018-ui")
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


def test_m018_design_identity_typography_tokens_navigation_and_account_menu(m018_env):
    base = m018_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=15)
        identity = session.evaluate("""(async () => {
          await document.fonts.ready;
          const css = getComputedStyle(document.documentElement);
          const size = (el) => parseFloat(getComputedStyle(el).fontSize);
          const secondary = ['.subtle', '.card__subtitle', '.page-guide', '.section-heading__sub'].flatMap(sel => [...document.querySelectorAll(sel)].map(size));
          const balance = document.querySelector('.balance-panel');
          return {
            inter: document.fonts.check('400 15px Inter'),
            mono: document.fonts.check('400 12px "IBM Plex Mono"'),
            bodyBg: css.getPropertyValue('--bg').trim().toLowerCase(),
            sidebarBg: css.getPropertyValue('--sidebar').trim().toLowerCase(),
            surface: css.getPropertyValue('--surface').trim().toLowerCase(),
            accent: css.getPropertyValue('--accent').trim().toLowerCase(),
            bodySize: size(document.body), titleSize: size(document.querySelector('.page-title')),
            sectionTitleSize: size(document.querySelector('.section-heading__title')), navSize: size(document.querySelector('.nav-item')),
            buttonSize: size(document.querySelector('.btn')), secondaryMin: secondary.length ? Math.min(...secondary) : 0,
            balanceFont: getComputedStyle(document.querySelector('.balance-panel__amount')).fontFamily,
            addressFont: getComputedStyle(document.querySelector('.address')).fontFamily,
            primaryBg: getComputedStyle(document.querySelector('#page .btn--primary') || balance).backgroundColor,
            sidebarComputed: getComputedStyle(document.querySelector('.sidebar')).backgroundColor,
            bodyComputed: getComputedStyle(document.body).backgroundColor,
          };
        })()""")
        assert identity["inter"] is True and identity["mono"] is True, identity
        assert identity["bodyBg"] == "#0b0e11" and identity["sidebarBg"] == "#101419" and identity["surface"] == "#151b21" and identity["accent"] == "#10b981", identity
        assert identity["bodyComputed"] == "rgb(11, 14, 17)" and identity["sidebarComputed"] == "rgb(16, 20, 25)", identity
        assert identity["primaryBg"] in ("rgb(16, 185, 129)", "rgba(0, 0, 0, 0)"), identity["primaryBg"]
        assert 14 <= identity["bodySize"] <= 16 and 26 <= identity["titleSize"] <= 32, (identity["bodySize"], identity["titleSize"])
        assert 17 <= identity["sectionTitleSize"] <= 20 and 14 <= identity["navSize"] <= 15 and 14 <= identity["buttonSize"] <= 15, identity
        assert identity["secondaryMin"] >= 13, identity["secondaryMin"]
        assert "Inter" in identity["balanceFont"], identity["balanceFont"]
        assert "IBM Plex Mono" in identity["addressFont"], identity["addressFont"]
        # No external runtime resources.
        external = session.evaluate("[...document.querySelectorAll('link[href],script[src],img[src]')].map(el => el.href || el.src).filter(u => !u.startsWith(location.origin))")
        assert external == [], external
        # Task-based navigation with Wallet section and advanced developer tools kept out of primary nav.
        groups = session.evaluate("[...document.querySelectorAll('.nav-group')].map(g => ({ label: g.querySelector('.nav-section-label')?.textContent.trim(), paths: [...g.querySelectorAll('.nav-item')].map(a => a.getAttribute('data-path')) }))")
        assert [g["label"] for g in groups] == ["Overview", "Wallet", "Finance", "Security", "Intelligence", "System"], groups
        by_label = {g["label"]: g["paths"] for g in groups}
        assert by_label["Overview"] == ["/overview"]
        assert by_label["Wallet"] == ["/portfolio", "/assets", "/activity"]
        assert by_label["Finance"] == ["/payments", "/invoices", "/treasury"]
        assert by_label["Security"] == ["/approvals", "/risk", "/audit"]
        assert by_label["Intelligence"] == ["/copilot"]
        assert by_label["System"] == ["/operations", "/settings"]
        assert session.evaluate("document.querySelector('.nav-more .nav-item[data-path=\"/infrastructure\"]') !== null && document.querySelector('.nav-more .nav-item[data-path=\"/trust\"]') !== null && document.querySelector('.nav-group .nav-item[data-path=\"/infrastructure\"]') === null && document.querySelector('.nav-group .nav-item[data-path=\"/trust\"]') === null") is True
        # Topbar header: network indicator, connection status, Help and functional account menu.
        assert session.evaluate("document.querySelector('.top-pill--network')?.textContent.includes('zcash-testnet')") is True
        assert session.evaluate("document.querySelector('#topbar-connection')?.innerText.includes('Connected')") is True
        session.evaluate("document.querySelector('.topbar__account').click(); true")
        session.wait_for("document.querySelector('.account-menu__pop') !== null", timeout=8)
        menu = session.text(".account-menu__pop")
        assert "Settings" in menu and "Quick help" in menu and "Log out" in menu
        assert session.evaluate("document.querySelector('.topbar__account').getAttribute('aria-expanded')") == "true"
        session.evaluate("document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); true")
        session.wait_for("document.querySelector('.account-menu__pop') === null", timeout=8)
        assert session.evaluate("document.querySelector('.topbar__account').getAttribute('aria-expanded')") == "false"
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_m018_overview_portfolio_composition_quick_actions_and_wallet_distinction(m018_env):
    base = m018_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1050)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=15)
        text = session.text("#page")
        # Not a generic grid of identical KPI cards: one dominant balance panel + supporting summary/columns.
        assert session.evaluate("document.querySelectorAll('#page .metric-card').length === 0 && document.querySelectorAll('#page .overview-kpis').length === 0") is True
        assert session.evaluate("Boolean(document.querySelector('.balance-panel')) && Boolean(document.querySelector('.folio-summary')) && Boolean(document.querySelector('.overview-columns'))") is True
        balance = session.text(".balance-panel")
        for phrase in ("Wallet balance", "Wallet not connected", "Not available", "Zcash (ZEC)", "zcash-testnet", "Wallet connection", "Zcash RPC", "Backend API"):
            assert phrase in balance, phrase
        # The disconnected state is explicit and does not pretend a balance exists; backend connectivity is separate.
        assert session.evaluate("document.querySelector('.balance-panel').classList.contains('balance-panel--disconnected')") is True
        quick = session.evaluate("[...document.querySelectorAll('#page .quick-actions .btn')].map(b => ({text: b.textContent.trim(), tag: b.tagName, disabled: b.disabled, href: b.getAttribute('href'), title: b.getAttribute('title') || ''}))")
        by_text = {item["text"]: item for item in quick}
        assert by_text["Send"]["tag"] == "BUTTON" and by_text["Send"]["disabled"] is True and "Not available" in by_text["Send"]["title"]
        assert by_text["Receive"]["tag"] == "BUTTON" and by_text["Receive"]["disabled"] is True
        assert by_text["View payments"]["href"] == "#/payments" and by_text["Open Copilot"]["href"] == "#/copilot"
        # Compact, prioritized attention center.
        attention = session.text(".attention-center")
        assert "Attention center" in attention and "Wallet not connected" in attention
        assert session.evaluate("document.querySelectorAll('.attention-center .attention-row').length >= 1 && document.querySelectorAll('.attention-center .attention-row').length <= 4") is True
        row_height = session.evaluate("document.querySelector('.attention-row').getBoundingClientRect().height")
        assert row_height < 190, row_height
        session.evaluate("document.querySelector('.attention-row__why').open = true; true")
        attention_open = session.text(".attention-center")
        assert "Why it matters" in attention_open and "What to do next" in attention_open and "never asks for seed phrases" in attention_open
        assert session.evaluate("document.querySelector('.attention-row__action')?.getAttribute('href')") == "#/operations"
        # Recent activity table per M018: Transaction, Recipient, Amount, Status, Date; no long hashes.
        headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        assert headers[:5] == ["Transaction", "Recipient", "Amount", "Status", "Date"], headers
        table_text = session.text("#page table")
        assert "INV-M008-1" in table_text and "Completed" in table_text and "confirmed" not in table_text.lower()
        assert "5fc36955-66b1-4fa7-ae34-b36da110383c" not in table_text
        # Portfolio / Assets: single genuine asset row, no fabricated tokens.
        assert "Portfolio / Assets" in text and "Supported asset" in text and "ZEC" in text
        asset_rows = session.evaluate("[...document.querySelectorAll('#page .flat-section')].find(sec => sec.innerText.includes('Portfolio / Assets'))?.querySelectorAll('tbody tr').length")
        assert asset_rows == 1, asset_rows
        # Treasury summary + hidden technical details.
        for phrase in ("Treasury summary", "Treasury policy status", "Active policy", "Maximum payment amount", "Daily spending limit", "Remaining budget", "Pending approvals", "Recipient restrictions"):
            assert phrase in text, phrase
        assert "07433633bfaa" not in text and "cipherus-treasury · version" not in text
        session.evaluate("[...document.querySelectorAll('#page .tech-details')].find(d => d.innerText.includes('Technical policy details')).open = true; true")
        assert "07433633bfaa" in session.text("#page") and "cipherus-treasury" in session.text("#page")
        # System status, external verification, Copilot callout.
        for phrase in ("System status", "Connected", "Operational", "Verified locally", "Audit & trust events", "External verification", "NOT DEPLOYED", "AI Copilot", "REAL INFERENCE BLOCKED"):
            assert phrase in text, phrase
        assert session.evaluate("document.querySelector('.copilot-callout a')?.getAttribute('href')") == "#/copilot"
        # Clicking a recent activity row opens the contextual payment drawer without leaving Overview.
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer = session.text(".drawer")
        assert "Overview" in drawer and "Progress" in drawer and "Intent created" in drawer and "Broadcast" in drawer and "Confirmation" in drawer
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        session.wait_for("document.querySelector('.drawer') === null", timeout=8)
        assert session.text(".page-title") == "Overview"
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_m018_wallet_portfolio_assets_and_activity_use_real_data_only(m018_env):
    base = m018_env["base"]
    session = ChromeSession(url=base + "/#/portfolio", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Portfolio'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Total wallet balance')", timeout=15)
        portfolio = session.text("#page")
        assert "Wallet not connected" in portfolio and "Backend connected" in portfolio
        assert "Backend connectivity is not proof of a connected wallet" in portfolio
        assert "0.00000000 ZEC" not in portfolio  # no fabricated zero balance
        side = session.text(".wallet-side-panel")
        for phrase in ("Wallet connection", "Wallet not connected", "Zcash RPC", "Not connected", "Backend API", "Connected", "Network", "zcash-testnet", "Asset", "ZEC (Zcash)"):
            assert phrase in side, phrase
        assert session.evaluate("[...document.querySelectorAll('#page .action-stack .btn')].filter(b => b.disabled).length") == 2
        assert session.evaluate("[...document.querySelectorAll('#page .action-stack .btn')].every(b => b.disabled)") is True
        assert "Send payment" in portfolio and "Receive" in portfolio
        # Assets held table on Portfolio: genuine single asset.
        rows = session.evaluate("[...document.querySelectorAll('#page table tbody tr')].map(tr => tr.innerText.replace(/\\s+/g, ' ').trim())")
        assert len(rows) >= 1 and any("ZEC" in row and "zcash-testnet" in row for row in rows), rows
        # Technical wallet details contain safe backend reasons only after expansion.
        assert "wallet_backend_not_configured" not in portfolio
        session.evaluate("[...document.querySelectorAll('#page .tech-details')].find(d => d.innerText.includes('Technical wallet details')).open = true; true")
        technical = session.text("#page")
        assert "wallet_backend_not_configured" in technical and "Wallet visibility endpoint" in technical
        assert "seed phrase" not in technical.lower() or "never" in technical.lower()

        # Assets page
        _open(session, base, "assets", "Assets", "Supported assets")
        assets_text = session.text("#page")
        asset_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        assert asset_headers == ["Asset", "Network", "Available balance", "Asset status"], asset_headers
        asset_rows = session.evaluate("[...document.querySelectorAll('#page table tbody tr')].map(tr => tr.innerText.replace(/\\s+/g, ' ').trim())")
        assert len(asset_rows) == 1 and "ZEC" in asset_rows[0] and "zcash-testnet" in asset_rows[0] and "Not connected" in asset_rows[0], asset_rows
        for fake in ("BTC", "Bitcoin", "ETH", "Ethereum", "USDT", "SOL", "BNB"):
            assert fake not in assets_text, fake
        for phrase in ("Supported asset", "Zcash (ZEC)", "Trading, swaps, staking", "Not available", "Wallet not connected"):
            assert phrase in assets_text, phrase
        assert "No market data" not in assets_text
        session.evaluate("document.querySelector('#page .tech-details').open = true; true")
        assets_tech = session.text("#page")
        assert "Wallet visibility reason" in assets_tech and "No market data" in assets_tech and "wallet_backend_not_configured" in assets_tech
        assert _serious_errors(session) == []

        # Activity page: real payment activity, filters/reset, contextual detail drawer.
        _open(session, base, "activity", "Activity", "Transaction activity")
        activity_text = session.text("#page")
        for phrase in ("Transaction activity", "Payments on record", "Completed", "INV-M008-1", "Activity scope"):
            assert phrase in activity_text, phrase
        activity_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        assert activity_headers[:5] == ["Transaction", "Recipient", "Amount", "Status", "Date"], activity_headers
        assert "confirmed" not in session.text("#page table").lower()
        session.evaluate("""(() => { const i = document.querySelector('#page input[name=q]'); i.value = 'no-such-activity-xyz'; document.querySelector('#page form.filters').requestSubmit(); return true; })()""")
        session.wait_for("document.querySelector('#page')?.innerText.includes('No activity matches')", timeout=12)
        session.evaluate("[...document.querySelectorAll('#page button')].find(b => b.textContent.includes('Reset')).click(); true")
        session.wait_for("document.querySelectorAll('#page table tbody tr').length >= 1", timeout=12)
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer = session.text(".drawer")
        assert "Overview" in drawer and "Progress" in drawer and "Technical details" in drawer
        assert session.evaluate("document.querySelector('.drawer .tech-details').open") is None or session.evaluate("document.querySelector('.drawer .tech-details').open") is False
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        session.wait_for("document.querySelector('.drawer') === null", timeout=8)
        assert session.text(".page-title") == "Activity"
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_m018_supporting_pages_finance_security_operations_and_copilot(m018_env):
    base = m018_env["base"]
    session = ChromeSession(url=base + "/#/payments", width=1440, height=1050)
    try:
        # Payments: new Overview/Progress labels and technical reconciliation evidence hidden until expanded.
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Payments'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Payment history')", timeout=15)
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer = session.text(".drawer")
        step_titles = session.evaluate("[...document.querySelectorAll('.drawer .lifecycle-step__title')].map(el => el.textContent)")
        assert step_titles == ["Intent created", "Policy evaluated", "Approval completed", "Broadcast", "Confirmation"], step_titles
        assert "TxID" not in drawer and "Internal lifecycle state" not in drawer and "Reconciliation evidence" not in drawer
        session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
        tech = session.text(".drawer")
        for phrase in ("TxID", "Fee", "Network", "Internal lifecycle state", "Reconciliation evidence", "confirmed"):
            assert phrase.lower() in tech.lower(), phrase
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

        # Treasury: professional workspace with recipient restrictions and approval requirements.
        _open(session, base, "treasury", "Treasury & Policies", "Active treasury policy")
        treasury = session.text("#page")
        for phrase in ("Spending overview", "payment limits", "Recipient restrictions", "Transparent recipients", "Blocked", "Trusted recipients", "Approval requirements", "Approval tiers", "Roles allowed to approve", "ALLOW", "REQUIRES APPROVAL", "BLOCKED"):
            assert phrase in treasury, phrase
        assert "07433633bfaa" not in treasury
        assert not any("edit" in item.lower() or "save" in item.lower() for item in session.evaluate("[...document.querySelectorAll('#page button')].map(b => b.textContent)"))
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        assert "Decision summary" in session.text(".drawer") and "pd_" not in session.text(".drawer")
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

        # Approvals: policy binding visible in the workspace and drawer.
        _open(session, base, "approvals", "Approvals", "Approval requirements")
        approvals = session.text("#page")
        assert "Policy cipherus-treasury v1" in approvals and "Why approval is needed" in approvals
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        adrawer = session.text(".drawer")
        assert "Policy binding" in adrawer and "cipherus-treasury v1" in adrawer
        assert "Policy version binding" not in adrawer
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

        # Risk: what was detected / deterministic rules / AI assessment / recommended action; feature evidence hidden.
        _open(session, base, "risk", "Risk Intelligence", "Fraud assessments")
        risk_headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        for header in ("Deterministic rules", "AI assessment", "Overall risk", "Recommended action"):
            assert header in risk_headers, risk_headers
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        rdrawer = session.text(".drawer")
        for phrase in ("What was detected", "Deterministic rules triggered", "What the AI assessed", "Recommended action", "Combined risk", "not a probability of fraud"):
            assert phrase in rdrawer, phrase
        assert "Feature contributions (model evidence)" not in rdrawer and "Assessment ID" not in rdrawer
        session.evaluate("document.querySelector('.drawer .tech-details').open = true; true")
        rtech = session.text(".drawer")
        assert "Feature contributions (model evidence)" in rtech and "Assessment ID" in rtech
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")

        # Audit & Trust: readable timeline, local checkpoint status / external verification, raw log in details.
        _open(session, base, "audit", "Audit & Trust", "Audit events")
        audit = session.text("#page")
        assert session.evaluate("document.querySelectorAll('#page .activity-timeline__item').length >= 1 && document.querySelectorAll('#page .activity-timeline__item').length <= 12") is True
        for phrase in ("Local checkpoint", "External trust anchor", "External verification", "Independent external verification", "What is verified", "NOT DEPLOYED", "NOT PERFORMED"):
            assert phrase in audit, phrase
        assert "Session / request" not in audit and "Records checked" not in audit
        session.evaluate("[...document.querySelectorAll('#page .tech-details')].forEach(d => { d.open = true; }); true")
        audit_full = session.text("#page")
        assert "Session / request" in audit_full and "Records checked" in audit_full

        # Operations: connectivity/readiness matrix including wallet, RPC and Copilot provider availability.
        _open(session, base, "operations", "Operations", "Operational lifecycle")
        ops = session.text("#page")
        cells = session.evaluate("[...document.querySelectorAll('#page .ops-readiness__label')].map(el => el.textContent)")
        for label in ("Backend API", "Wallet connectivity", "Zcash RPC", "Infrastructure readiness", "Copilot provider", "Network", "Local integrity"):
            assert label in cells, (label, cells)
        for phrase in ("Advanced tools", "Infrastructure diagnostics", "Trust & Checkpoints", "Audit & Trust", "Settings & connection", "Operational lifecycle", "CONFIRMED", "REQUIRE_APPROVAL"):
            assert phrase in ops, phrase
        session.evaluate("document.querySelector('#page .tech-details').open = true; true")
        assert "Wallet visibility endpoint" in session.text("#page") and "Copilot mock available" in session.text("#page")

        # Copilot: product-like workspace, suggestions and structured advisory answer.
        _open(session, base, "copilot", "AI Copilot", "Copilot conversation")
        session.wait_for("document.querySelector('.suggestion-card') !== null", timeout=15)
        copilot = session.text("#page")
        for phrase in ("How can I help with your treasury?", "CIPHERUS Copilot", "Suggested questions", "REAL INFERENCE BLOCKED", "MOCK AVAILABLE", "Advisory answers"):
            assert phrase in copilot, phrase
        assert session.evaluate("Boolean(document.querySelector('.copilot-composer__box'))") is True
        session.evaluate("[...document.querySelectorAll('.suggestion-card')].find(b => b.innerText.includes('Explain my recent payments')).click(); true")
        session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('TREASURY_SUMMARY')", timeout=25)
        thread = session.text("#copilot-thread")
        for phrase in ("What happened", "What it means", "Why it matters", "Recommended next step", "Verified facts", "AI interpretation · advisory", "Payments on record"):
            assert phrase in thread, phrase
        assert "Provider metadata" not in thread
        session.evaluate("document.querySelector('#copilot-thread .answer-card__tech').open = true; true")
        assert "Provider metadata" in session.text("#copilot-thread")
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_m018_responsive_1920_1440_1280_and_mobile_390(m018_env):
    base = m018_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1920, height=1080)
    try:
        for width, height in ((1920, 1080), (1440, 1000), (1280, 900)):
            session.set_viewport(width, height, mobile=False)
            for route, title, marker in (
                ("overview", "Overview", "Recent payments"),
                ("portfolio", "Portfolio", "Total wallet balance"),
                ("assets", "Assets", "Supported assets"),
                ("activity", "Activity", "Transaction activity"),
                ("payments", "Payments", "Payment history"),
                ("treasury", "Treasury & Policies", "Active treasury policy"),
                ("approvals", "Approvals", "Approval requirements"),
                ("risk", "Risk Intelligence", "Fraud assessments"),
                ("audit", "Audit & Trust", "Audit events"),
                ("copilot", "AI Copilot", "Copilot conversation"),
                ("operations", "Operations", "Operational lifecycle"),
            ):
                _open(session, base, route, title, marker)
                overflow = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                assert overflow <= 2, (width, route, overflow)
                assert _serious_errors(session) == [], (width, route, _serious_errors(session))
        # At 1280px the portfolio layout still keeps the primary balance visible without clipped controls.
        session.set_viewport(1280, 900, mobile=False)
        _open(session, base, "overview", "Overview", "Recent payments")
        assert session.evaluate("document.querySelector('.balance-panel').getBoundingClientRect().width > 500 && document.querySelector('.folio-summary').getBoundingClientRect().width > 250") is True

        # Mobile 390: all main pages including the new Wallet views have no horizontal overflow.
        session.set_viewport(390, 844, mobile=True)
        for route, title, marker in (
            ("overview", "Overview", "Recent payments"),
            ("portfolio", "Portfolio", "Total wallet balance"),
            ("assets", "Assets", "Supported assets"),
            ("activity", "Activity", "Transaction activity"),
            ("payments", "Payments", "Payment history"),
            ("invoices", "Invoices", "Invoice records"),
            ("treasury", "Treasury & Policies", "Active treasury policy"),
            ("approvals", "Approvals", "Approval requirements"),
            ("risk", "Risk Intelligence", "Fraud assessments"),
            ("audit", "Audit & Trust", "Audit events"),
            ("copilot", "AI Copilot", "Copilot conversation"),
            ("operations", "Operations", "Operational lifecycle"),
        ):
            _open(session, base, route, title, marker)
            overflow = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            assert overflow <= 2, (route, overflow)
            assert _serious_errors(session) == [], (route, _serious_errors(session))
        # Mobile navigation works to a new Wallet page.
        session.evaluate("document.querySelector('.topbar__menu').click(); true")
        session.wait_for("document.querySelector('.app-shell').classList.contains('is-mobile-open')", timeout=5)
        session.evaluate("document.querySelector('.nav-item[data-path=\"/portfolio\"]').click(); true")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Portfolio'", timeout=12)
        session.wait_for("!document.querySelector('.app-shell').classList.contains('is-mobile-open')", timeout=8)
        assert session.evaluate("document.querySelector('.wallet-balance-panel').getBoundingClientRect().width <= 390") is True
        assert _serious_errors(session) == []
    finally:
        session.close()
