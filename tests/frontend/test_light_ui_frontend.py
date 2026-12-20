"""Current light-UI regression tests (PR #1 redesign, merged as df6043e).

These headless-Chrome checks replace the superseded M016-M018 dark-sidebar layout suites. They exercise the
real judge-facing demo flow (scripts/demo_seed.py data + loopback server), read-only payment/invoice drawers,
ZIP 321 payment requests, the advisory Copilot workspace, local-dev login/logout, truthful empty states and
responsive layouts at 1440px and 390px.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from cipherus.copilot.auth import AuthConfig, LocalDevAuthService
from tests.frontend.cdp import ChromeSession, find_chrome
from tests.frontend.fixtures import empty_core, full_state_and_core, start_server

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(find_chrome() is None, reason="Chrome/Edge binary not available for headless UI tests")

REAL_TXID_TWO_WALLET = "259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef"
REAL_TXID_SINGLE = "1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8"
OPERATOR_PASSWORD = "light-ui-operator-password-123"
FORBIDDEN_BUTTON_WORDS = ("execute payment", "approve payment", "sign payment", "broadcast payment", "rebroadcast", "send payment", "reconcile now")


def _serious_errors(session: ChromeSession) -> list[dict]:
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


def _open(session: ChromeSession, base: str, route: str, marker: str, timeout: float = 15):
    session.navigate(base + f"/#/{route}")
    session.wait_for(f"document.querySelector('#page')?.innerText.includes({marker!r})", timeout=timeout)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _load_demo_seed():
    spec = importlib.util.spec_from_file_location("cipherus_demo_seed_for_tests", ROOT / "scripts" / "demo_seed.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def light_demo_env(tmp_path_factory):
    """Build demo databases through scripts/demo_seed.py and serve them like `demo_seed.py --serve`."""
    root = tmp_path_factory.mktemp("light-ui-demo")
    demo_seed = _load_demo_seed()
    seeded = demo_seed.build(root / "data", now=1_800_000_000)
    paths = seeded["paths"]
    port = _free_port()
    env = dict(os.environ, CIPHERUS_UI_ENV_LABEL="DEMO DATA", PYTHONIOENCODING="utf-8")
    command = [
        sys.executable, "-m", "cipherus", "copilot", "ui",
        "--config", str(ROOT / "docs" / "examples" / "copilot-m013.example.json"),
        "--audit-db", str(root / "data" / "copilot_audit.sqlite3"),
        "--policy-db", paths["policy"], "--payments-db", paths["payments"], "--invoice-db", paths["invoice"],
        "--host", "127.0.0.1", "--port", str(port),
    ]
    proc = subprocess.Popen(command, cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    try:
        while True:
            try:
                urllib.request.urlopen(base + "/", timeout=1).read(1)
                break
            except Exception:
                if time.time() > deadline:
                    raise RuntimeError("light-UI demo server did not start")
                time.sleep(0.2)
        yield {"base": base, "paths": paths, "log": seeded["log"]}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture(scope="module")
def light_auth_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("light-ui-auth")
    fixture = full_state_and_core(root)
    core = fixture["core"]
    service = LocalDevAuthService(
        root / "auth.sqlite3",
        config=AuthConfig(db_path=str(root / "auth.sqlite3"), pbkdf2_iterations=50_000, session_ttl_seconds=300),
        clock=lambda: fixture["now"],
    )
    service.create_operator(operator_id="operator1", display_name="Alice Operator", role="operator", password=OPERATOR_PASSWORD, now=fixture["now"])
    core.auth_service = service
    server, base = start_server(core)
    yield {"base": base, "core": core, "fixture": fixture}
    server.stop()


@pytest.fixture(scope="module")
def light_empty_env(tmp_path_factory):
    server, base = start_server(empty_core(tmp_path_factory.mktemp("light-ui-empty-core")))
    yield {"base": base}
    server.stop()


def test_light_demo_home_shell_fonts_navigation_and_explorer_links(light_demo_env):
    base = light_demo_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.topnav') !== null && document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=20)
        assert "DEMO DATA" in " ".join(light_demo_env["log"]).upper() or light_demo_env["paths"]["payments"]
        identity = session.evaluate("""(async () => {
          await document.fonts.ready;
          const nav = [...document.querySelectorAll('.topnav > .nav-pill, .topnav .topnav__more > summary')].map(el => el.textContent.trim());
          return {
            onest: document.fonts.check('400 15px Onest'), plex: document.fonts.check('400 12px "IBM Plex Mono"'),
            bodyFont: getComputedStyle(document.body).fontFamily, bodyBg: getComputedStyle(document.body).backgroundColor,
            nav, demoPill: document.querySelector('.top-pill--demo')?.innerText || null,
            testnetPill: document.querySelector('#topbar-connection')?.innerText || null,
            externalResources: [...document.querySelectorAll('link[href],script[src],img[src]')].map(el => el.href || el.src).filter(u => !u.startsWith(location.origin)),
            explorer: [...document.querySelectorAll('a.ext-link')].map(a => ({ href: a.getAttribute('href'), text: a.textContent.trim(), target: a.target, rel: a.rel })),
          };
        })()""")
        assert identity["onest"] is True and identity["plex"] is True, identity
        assert "Onest" in identity["bodyFont"], identity["bodyFont"]
        # Light cream canvas (rgb values all high) rather than the removed dark sidebar theme.
        rgb = [int(part) for part in identity["bodyBg"].replace("rgb(", "").replace(")", "").split(",")[:3]]
        assert min(rgb) > 180, identity["bodyBg"]
        assert identity["nav"] == ["Home", "Payments", "Payment path", "Invoices", "Approvals", "Rules", "Copilot", "More"], identity["nav"]
        assert identity["demoPill"] == "Demo data" and "Testnet" in identity["testnetPill"]
        assert identity["externalResources"] == []
        assert len(identity["explorer"]) >= 2
        by_href = {item["href"]: item for item in identity["explorer"]}
        assert f"https://testnet.zecblock.com/tx/{REAL_TXID_TWO_WALLET}" in by_href
        assert f"https://testnet.zecblock.com/tx/{REAL_TXID_SINGLE}" in by_href
        assert all(item["target"] == "_blank" and "noopener" in item["rel"] for item in identity["explorer"])

        home = session.text("#page")
        for phrase in ("Treasury", "Balance", "Wallet not connected", "In flight", "Awaiting approval", "Recent payments", "Daily limit", "Needs attention"):
            assert phrase in home, phrase
        headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        assert headers[:5] == ["Invoice", "Amount, TAZ", "Status", "Transaction", "Time"], headers
        # "More" exposes the secondary pages without a sidebar.
        session.evaluate("document.querySelector('.topnav__more summary').click(); true")
        session.wait_for("document.querySelector('.topnav__more').open === true", timeout=5)
        more = session.evaluate("[...document.querySelectorAll('.topnav__menu .nav-pill')].map(a => a.textContent.trim())")
        for label in ("Risk Intelligence", "Activity", "Portfolio", "Assets", "Audit & Trust", "Operations", "Trust & Checkpoints", "Settings"):
            assert label in more, (label, more)
        assert session.evaluate("document.querySelector('.sidebar') === null") is True
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_light_demo_payments_statuses_explorer_and_read_only_drawers(light_demo_env):
    base = light_demo_env["base"]
    session = ChromeSession(url=base + "/#/payments", width=1440, height=1000)
    try:
        _open(session, base, "payments", "4 on record")
        text = session.text("#page")
        for phrase in ("All", "In progress", "Completed", "Problems", "Needs investigation", "Approved", "Completed", "Shielded · Ironwood"):
            assert phrase in text, phrase
        headers = session.evaluate("[...document.querySelectorAll('#page table thead th')].map(th => th.textContent.trim())")
        assert headers == ["Invoice", "Recipient", "Amount, TAZ", "Status", "Privacy", "Created"], headers

        # Ambiguous broadcast: explicit "do not resend" guidance, raw state only under Technical details.
        session.evaluate("[...document.querySelectorAll('#page table tbody tr')].find(tr => tr.innerText.includes('INV-2407')).click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer = session.text(".drawer")
        for phrase in ("INV-2407", "Needs investigation", "Don't send this payment again", "Check the wallet history first", "never resends it automatically", "Privacy", "Shielded · Ironwood", "Recipient", "Memo", "Network"):
            assert phrase in drawer, phrase
        assert "broadcast_unknown" not in drawer
        session.evaluate("[...document.querySelectorAll('.drawer details')].find(d => d.innerText.includes('Technical details')).open = true; true")
        assert "broadcast_unknown" in session.text(".drawer")
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        session.wait_for("document.querySelector('.drawer') === null", timeout=8)

        # Completed real-testnet payment: explorer link + copy only, no financial action buttons.
        session.evaluate("[...document.querySelectorAll('#page table tbody tr')].find(tr => tr.innerText.includes('CIPHERUS-2W-1797274293')).click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        completed = session.text(".drawer")
        for phrase in ("CIPHERUS-2W-1797274293", "Completed", "Shielded · Ironwood", "Memo", "Network"):
            assert phrase in completed, phrase
        assert session.evaluate("document.querySelector('.drawer a.ext-link')?.getAttribute('href')") == f"https://testnet.zecblock.com/tx/{REAL_TXID_TWO_WALLET}"
        button_texts = [t.lower() for t in session.evaluate("[...document.querySelectorAll('#page button, .drawer button')].map(b => b.textContent.trim())")]
        for forbidden in FORBIDDEN_BUTTON_WORDS:
            assert not any(forbidden in item for item in button_texts), (forbidden, button_texts)
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_light_demo_invoices_zip321_qr_blocked_and_payable(light_demo_env):
    base = light_demo_env["base"]
    session = ChromeSession(url=base + "/#/invoices", width=1440, height=1000)
    try:
        _open(session, base, "invoices", "Invoices")
        rows = session.evaluate("[...document.querySelectorAll('#page table tbody tr')].map(tr => tr.innerText.replace(/\\s+/g, ' ').trim())")
        assert any("INV-2403" in row and "Duplicate" in row for row in rows), rows
        # Flagged duplicate invoice: warning shown, QR still rendered for review, no "Open in wallet" link.
        session.evaluate("[...document.querySelectorAll('#page table tbody tr')].find(tr => tr.innerText.includes('INV-2403') && tr.innerText.includes('Duplicate')).click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        blocked = session.text(".drawer")
        for phrase in ("INV-2403", "Duplicate", "Critical risk", "Payment request (ZIP 321)", "Don't pay this invoice", "The checks flagged it"):
            assert phrase in blocked, phrase
        uri = session.evaluate("document.querySelector('.pay-request__uri')?.textContent || ''")
        assert uri.startswith("zcash:utest1") and "amount=3.25" in uri and "memo=" in uri, uri
        assert session.evaluate("Boolean(document.querySelector('.pay-request svg'))") is True
        assert session.evaluate("document.querySelector('.pay-request a.copy-btn') === null") is True
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        session.wait_for("document.querySelector('.drawer') === null", timeout=8)

        # Payable invoice (not flagged): QR + zcash: link in "Open in wallet" (no payment is sent by the console).
        session.evaluate("[...document.querySelectorAll('#page table tbody tr')].find(tr => tr.innerText.includes('INV-2406')).click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        payable = session.text(".drawer")
        for phrase in ("INV-2406", "Payment request (ZIP 321)", "Copy link"):
            assert phrase in payable, phrase
        assert "Don't pay this invoice" not in payable
        link = session.evaluate("(() => { const a = document.querySelector('.pay-request a.copy-btn'); return a ? { href: a.getAttribute('href'), text: a.textContent.trim() } : null; })()")
        assert link and link["text"] == "Open in wallet" and link["href"].startswith("zcash:") and "memo=" in link["href"], link
        button_texts = [t.lower() for t in session.evaluate("[...document.querySelectorAll('#page button, .drawer button')].map(b => b.textContent.trim())")]
        for forbidden in FORBIDDEN_BUTTON_WORDS + ("pay invoice", "upload invoice"):
            assert not any(forbidden in item for item in button_texts), (forbidden, button_texts)
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_light_demo_approvals_rules_journey_copilot_and_honest_risk_state(light_demo_env):
    base = light_demo_env["base"]
    session = ChromeSession(url=base + "/#/approvals", width=1440, height=1000)
    try:
        # Approvals: read-only queue with signature progress.
        _open(session, base, "approvals", "waiting for signatures")
        approvals = session.text("#page")
        for phrase in ("INV-2406", "INV-2405", "Waiting for signatures", "Signed", "Not needed"):
            assert phrase in approvals, phrase
        assert session.evaluate("document.querySelectorAll('#page table tbody tr').length >= 2") is True

        # Payment path: seven-step explanation with real demo payments, no action buttons.
        _open(session, base, "journey", "Every payment goes through the same seven steps")
        journey = session.text("#page")
        for phrase in ("Payment path", "Open payment", "CIPHERUS-2W-1797274293", "Real testnet transaction", "Completed"):
            assert phrase in journey, phrase

        # Rules (Treasury): plain-language policy limits, no edit controls.
        _open(session, base, "treasury", "Active treasury policy")
        rules = session.text("#page")
        for phrase in ("ALLOW", "REQUIRES APPROVAL", "BLOCKED", "Maximum per payment", "10 ZEC", "Daily spending limit", "100 ZEC", "Monthly spending limit", "500 ZEC", "Transparent recipients", "Blocked"):
            assert phrase in rules, phrase
        assert not any(word in t.lower() for t in session.evaluate("[...document.querySelectorAll('#page button')].map(b => b.textContent)") for word in ("edit", "save", "update policy"))

        # Copilot: deterministic mock, advisory only, structured answer through the real existing action.
        _open(session, base, "copilot", "Advisory intelligence")
        session.wait_for("document.querySelector('#copilot-text') !== null", timeout=12)
        copilot = session.text("#page")
        assert "REAL INFERENCE BLOCKED" in copilot and "MOCK AVAILABLE" in copilot
        assert session.evaluate("Boolean(document.querySelector('#page select[aria-label=\\\"Copilot action\\\"]'))") is True
        session.evaluate("""(() => {
          const select = document.querySelector('#page select[aria-label="Copilot action"]');
          select.value = 'treasury-summary';
          select.dispatchEvent(new Event('change', { bubbles: true }));
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Send to Copilot')).click();
          return true;
        })()""")
        session.wait_for("document.querySelector('#copilot-thread')?.innerText.includes('TREASURY_SUMMARY')", timeout=25)
        thread = session.text("#copilot-thread")
        for phrase in ("Verified facts", "AI interpretation", "TREASURY_SUMMARY"):
            assert phrase in thread, phrase
        assert not any(word in t.lower() for t in session.evaluate("[...document.querySelectorAll('#page button')].map(b => b.textContent)") for word in ("approve payment", "sign payment", "broadcast payment", "execute payment"))

        # Risk: demo_seed does not configure a fraud DB, so the page must state that honestly.
        _open(session, base, "risk", "No risk findings yet")
        risk = session.text("#page")
        assert "risk database is not connected yet" in risk
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_light_auth_login_logout_session_storage_and_more_menu(light_auth_env):
    base = light_auth_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.login-card') !== null", timeout=15)
        session.evaluate("""(() => {
          document.querySelector('#login-operator-id').value = 'operator1';
          document.querySelector('#login-password').value = 'wrong-password';
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        })()""")
        session.wait_for("document.querySelector('#login-message')?.innerText.includes('Invalid operator credentials.')", timeout=12)
        assert session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')") is None
        assert "wrong-password" not in session.evaluate("document.documentElement.outerHTML")
        session.evaluate(f"""(() => {{
          document.querySelector('#login-operator-id').value = 'operator1';
          document.querySelector('#login-password').value = {OPERATOR_PASSWORD!r};
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        }})()""")
        session.wait_for("document.querySelector('.topnav') !== null", timeout=20)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=15)
        token = session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')")
        assert isinstance(token, str) and len(token) > 20
        storage = session.evaluate("({localKeys: Object.keys(localStorage), localValues: Object.values(localStorage), html: document.documentElement.outerHTML, body: document.body.innerText})")
        assert token not in str(storage["localKeys"]) and token not in str(storage["localValues"])
        assert token not in storage["html"] and token not in storage["body"]
        assert "Alice Operator" in session.evaluate("document.querySelector('.topbar__account')?.getAttribute('aria-label') || ''")
        # Account menu works and contains Settings / Help / Log out.
        session.evaluate("document.querySelector('.topbar__account').click(); true")
        session.wait_for("document.querySelector('.account-menu__pop') !== null", timeout=8)
        menu = session.text(".account-menu__pop")
        for phrase in ("Alice Operator", "Settings", "Help", "Log out"):
            assert phrase in menu, phrase
        session.evaluate("[...document.querySelectorAll('.account-menu__pop button')].find(b => b.textContent.includes('Log out')).click(); true")
        session.wait_for("document.querySelector('.login-card') !== null", timeout=15)
        assert session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')") is None
        assert session.evaluate("document.querySelector('.app-shell') === null") is True
        assert _serious_errors(session) == []
    finally:
        session.close()


def test_light_empty_states_truthful_and_mobile_390_navigation(light_demo_env, light_empty_env):
    # Empty stores: every page shows the shared "not connected" panel with technical reason, never fake data.
    base = light_empty_env["base"]
    session = ChromeSession(url=base + "/#/invoices", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.empty-panel') !== null", timeout=15)
        text = session.text("#page")
        assert "not connected yet" in text.lower()
        assert "Technical details" in text
        session.navigate(base + "/#/payments")
        session.wait_for("document.querySelector('.empty-panel') !== null", timeout=15)
        assert "not connected yet" in session.text("#page").lower()
        assert "0.00000000" not in session.text("#page") and "INV-" not in session.text("#page")
        assert _serious_errors(session) == []

        # Demo at 390px: all main navigation pages fit without horizontal page overflow; More menu works.
        demo_base = light_demo_env["base"]
        session.set_viewport(390, 844, mobile=True)
        overflow = {}
        for route, marker in (
            ("overview", "Recent payments"), ("payments", "4 on record"), ("journey", "Every payment goes through the same seven steps"),
            ("invoices", "Invoices"), ("approvals", "waiting for signatures"), ("treasury", "Active treasury policy"), ("copilot", "Advisory intelligence"),
        ):
            _open(session, demo_base, route, marker)
            overflow[route] = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            assert overflow[route] <= 2, (route, overflow[route])
            assert _serious_errors(session) == [], route
        session.evaluate("document.querySelector('.topnav__more summary').click(); true")
        session.wait_for("document.querySelector('.topnav__more').open === true", timeout=5)
        session.evaluate("[...document.querySelectorAll('.topnav__menu .nav-pill')].find(a => a.textContent.trim() === 'Settings').click(); true")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Settings'", timeout=12)
        assert session.evaluate("document.querySelector('.topnav__more').open") is False
        assert session.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 2
        assert _serious_errors(session) == []
    finally:
        session.close()
