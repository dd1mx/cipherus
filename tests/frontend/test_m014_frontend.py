"""M014 frontend tests: local-dev login/session/logout, operational lifecycle, infrastructure, trust and unavailable states."""
from __future__ import annotations

import pytest

from cipherus.copilot.auth import AuthConfig, LocalDevAuthService
from cipherus.copilot.operational_visibility import OperationalVisibilityService
from cipherus.zcash_backend import BackendBalance, BackendCapabilities, NetworkInfo
from tests.frontend.cdp import ChromeSession, find_chrome
from tests.frontend.fixtures import full_state_and_core, start_server

pytestmark = pytest.mark.skipif(find_chrome() is None, reason="Chrome/Edge binary not available for headless UI tests")
LEGACY_DARK_UI = (
    "Historical dark-sidebar layout assertion; PR #1 (df6043e) replaced that interface with the light top-navigation redesign. "
    "Current login/logout and empty-state browser coverage lives in tests/frontend/test_light_ui_frontend.py."
)

OPERATOR_PASSWORD = "operator-password-123"


class _FakeVisibilityWallet:
    def get_capabilities(self):
        return BackendCapabilities(
            api_version="cipherus-zcash-backend-v1", backend_id="ui-fake-backend", provider_type="test_fake_readonly",
            network="zcash-testnet", supports_send=False, supports_shielded=True, supports_transparent=False,
            supports_orchard=True, supports_sapling=True, supports_ironwood=None, supports_memo=True,
            supports_history=True, supports_transaction_details=True, supports_address_validation=True,
            supports_balance=True, supports_network_info=True, fee_reporting=False, pool_selection_control=False,
        )

    def get_network_info(self):
        return NetworkInfo(network="zcash-testnet", chain="test", block_height=4_745_361, backend_id="ui-fake-backend", backend_version="test", protocol_version=170100, subversion="/fake/", connections=1)

    def get_balance(self):
        return BackendBalance(spendable_zats=125_000_000, trusted_zats=125_000_000, untrusted_pending_zats=0, immature_zats=0)


@pytest.fixture(scope="module")
def m014_auth_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("m014-ui-auth")
    fixture = full_state_and_core(root)
    core = fixture["core"]
    service = LocalDevAuthService(root / "auth.sqlite3", config=AuthConfig(db_path=str(root / "auth.sqlite3"), pbkdf2_iterations=50_000, session_ttl_seconds=300), clock=lambda: fixture["now"])
    service.create_operator(operator_id="operator1", display_name="Alice Operator", role="operator", password=OPERATOR_PASSWORD, now=fixture["now"])
    service.create_operator(operator_id="viewer1", display_name="Victor Viewer", role="viewer", password="viewer-password-123", now=fixture["now"])
    core.auth_service = service
    core.operations_service = OperationalVisibilityService(core, clock=lambda: fixture["now"], wallet_backend=_FakeVisibilityWallet())
    server, base = start_server(core)
    yield {"base": base, "core": core, "fixture": fixture}
    server.stop()


@pytest.fixture(scope="module")
def m014_visibility_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("m014-ui-vis")
    fixture = full_state_and_core(root)
    core = fixture["core"]
    core.operations_service = OperationalVisibilityService(core, clock=lambda: fixture["now"], wallet_backend=_FakeVisibilityWallet())
    server, base = start_server(core)
    yield {"base": base, "core": core, "fixture": fixture}
    server.stop()


@pytest.fixture(scope="module")
def m014_empty_env(tmp_path_factory):
    from tests.frontend.fixtures import empty_core
    server, base = start_server(empty_core(tmp_path_factory.mktemp("m014-ui-empty")))
    yield {"base": base}
    server.stop()


def _errors(session: ChromeSession):
    serious = []
    for item in session.errors():
        text = item.get("text", "")
        if item["kind"] == "exception" or (item["kind"] == "log_error" and ("Content Security Policy" in text or "Refused to" in text)):
            serious.append(item)
    return serious


@pytest.mark.skip(reason=LEGACY_DARK_UI)
def test_local_dev_login_invalid_credentials_session_rbac_ui_and_logout(m014_auth_env):
    base = m014_auth_env["base"]
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.login-card') !== null", timeout=12)
        text = session.text("body")
        assert "Operator sign-in" in text and "Local-development authentication adapter" in text
        assert "production identity provider" in text.lower() and "not configured" in text.lower()
        assert session.evaluate("document.querySelector('.app-shell') === null") is True
        # Invalid credentials: generic error, no token stored, no operator session in DOM.
        session.evaluate("""(() => {
          document.querySelector('#login-operator-id').value = 'operator1';
          document.querySelector('#login-password').value = 'wrong-password';
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        })()""")
        session.wait_for("document.querySelector('#login-message')?.innerText.includes('Invalid operator credentials.')", timeout=12)
        assert session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')") is None
        assert "wrong-password" not in session.evaluate("document.documentElement.outerHTML")
        # Successful login renders the app shell and Overview; session token is sessionStorage-only.
        session.evaluate(f"""(() => {{
          document.querySelector('#login-operator-id').value = 'operator1';
          document.querySelector('#login-password').value = {OPERATOR_PASSWORD!r};
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        }})()""")
        session.wait_for("document.querySelector('.app-shell') !== null", timeout=15)
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=15)
        session.wait_for("document.querySelector('#connection-status')?.innerText.includes('Backend connected')", timeout=12)
        token = session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')")
        assert isinstance(token, str) and len(token) > 20
        storage = session.evaluate("({localKeys: Object.keys(localStorage), localValues: Object.values(localStorage), body: document.body.innerText, html: document.documentElement.outerHTML})")
        assert token not in str(storage["localKeys"]) and token not in str(storage["localValues"])
        assert token not in storage["html"] and token not in storage["body"]
        assert all("token" not in key.lower() for key in storage["localKeys"])
        assert session.text("#account-name") == "Alice Operator"
        assert "operator" in session.text("#account-sub").lower()
        # Settings shows the operator session/RBAC status and logout, not the legacy bearer-token form.
        session.navigate(base + "/#/settings")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Settings'", timeout=12)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Backend connection & operator session')", timeout=12)
        settings_text = session.text().lower()
        assert "local-development operator sessions" in settings_text and "alice operator" in settings_text
        assert "not configured - local-dev adapter only" in settings_text
        assert "log out" in settings_text
        assert session.evaluate("document.querySelector('input[name=api_token]') === null") is True
        # Logout revokes session server-side, clears sessionStorage, returns to login.
        session.evaluate("[...document.querySelectorAll('button')].find(b => b.textContent.includes('Log out')).click(); true")
        session.wait_for("document.querySelector('.login-card') !== null", timeout=15)
        session.wait_for("document.querySelector('#login-message')?.innerText.includes('Signed out.')", timeout=10)
        assert session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')") is None
        assert session.evaluate("document.querySelector('.app-shell') === null") is True
        assert _errors(session) == []
    finally:
        session.close()


def test_viewer_role_is_limited_in_frontend_and_api_session_status_visible(m014_auth_env):
    base = m014_auth_env["base"]
    session = ChromeSession(url=base + "/#/settings", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.login-card') !== null", timeout=12)
        session.evaluate("""(() => {
          document.querySelector('#login-operator-id').value = 'viewer1';
          document.querySelector('#login-password').value = 'viewer-password-123';
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        })()""")
        session.wait_for("document.querySelector('.app-shell') !== null", timeout=15)
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Settings'", timeout=12)
        session.wait_for("document.querySelector('#page')?.innerText.includes('viewer')", timeout=12)
        text = session.text().lower()
        assert "victor viewer" in text and "viewer" in text
        assert "operations.read" in text and "copilot.use" not in text
        # Navigating to Copilot as viewer: API 403 results in a truthful error state, not a fabricated workspace/session.
        session.navigate(base + "/#/copilot")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'AI Copilot'", timeout=12)
        session.wait_for("document.querySelector('.state--error') !== null", timeout=12)
        assert "forbidden_role" in session.text().lower()
        assert "response-stack" not in session.evaluate("document.querySelector('#page').innerHTML")
        assert _errors(session) == []
    finally:
        session.close()


def test_new_operations_infrastructure_trust_pages_render_real_injected_visibility(m014_visibility_env):
    base = m014_visibility_env["base"]
    fixture = m014_visibility_env["fixture"]
    session = ChromeSession(url=base + "/#/operations", width=1440, height=1100)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Operations'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Operational lifecycle')", timeout=15)
        text = session.text()
        assert "Derived lifecycle" in text and "READ ONLY" in text
        assert "Automatic rebroadcast" in text or "never automatically rebroadcast" in text.lower()
        assert "CONFIRMED" in text
        assert session.evaluate("document.querySelectorAll('#page table tbody tr').length >= 1") is True
        # Row click navigates to detail and opens read-only lifecycle drawer.
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer_text = session.text(".drawer")
        drawer_lower = drawer_text.lower()
        assert "derived lifecycle" in drawer_lower and "reconciliation evidence" in drawer_lower and "disabled" in drawer_lower
        assert "broadcast outcome unknown" not in drawer_lower  # current fixture payment is confirmed, not ambiguous
        assert "derived read-only view" in drawer_lower or "read-only" in drawer_lower
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        # Infrastructure page shows wallet balance from injected read-only backend and unavailable components honestly.
        session.navigate(base + "/#/infrastructure")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Infrastructure'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Wallet visibility')", timeout=15)
        infra_text = session.text()
        assert "Connected" in infra_text and "1.25000000 ZEC" in infra_text and "125,000,000 zats" in infra_text
        assert "ui-fake-backend" in infra_text and "NOT PRODUCTION READY" in infra_text
        assert "Operational components" in infra_text and "Capability matrix" in infra_text
        assert "rpc_password" not in infra_text.lower() and "fake-password" not in infra_text.lower()
        assert "NOT AVAILABLE" in infra_text
        # Trust page separates local integrity/checkpoint from external deployment; local/fake is never external trust.
        session.navigate(base + "/#/trust")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Trust & Checkpoints'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Trust scope summary')", timeout=15)
        trust_text = session.text()
        trust_lower = trust_text.lower()
        assert "local integrity" in trust_lower and "VERIFIED" in trust_text
        assert "external anchor deployment" in trust_lower and "NOT_DEPLOYED" in trust_text
        assert "local checkpoint is external trust" in trust_lower and "No" in trust_text
        assert "independent external verification" in trust_lower and ("NOT PERFORMED" in trust_text or "NOT_PERFORMED" in trust_text)
        assert "trustgate" in trust_lower and "recovery status" in trust_lower
        assert "M011" in trust_text and "BLOCKED" in trust_text
        assert _errors(session) == []
        # Mobile responsiveness of the new infrastructure page (no page-level horizontal overflow).
        session.set_viewport(390, 844, mobile=True)
        session.navigate(base + "/#/infrastructure")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Infrastructure'", timeout=15)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Wallet visibility')", timeout=15)
        overflow = session.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 2, overflow
        assert _errors(session) == []
    finally:
        session.close()


@pytest.mark.skip(reason=LEGACY_DARK_UI)
def test_new_pages_show_explicit_unavailable_states_without_fake_data(m014_empty_env):
    base = m014_empty_env["base"]
    session = ChromeSession(url=base + "/#/operations", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Operations'", timeout=12)
        session.wait_for("document.querySelector('.state--unavailable') !== null", timeout=12)
        assert "payment_and_policy_stores_not_configured" in session.text()
        session.navigate(base + "/#/infrastructure")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Infrastructure'", timeout=12)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Wallet visibility')", timeout=12)
        text = session.text().lower()
        assert "not available" in text and "wallet_backend_not_configured" in text
        assert "125.00000000" not in text and "0.00000000 zec · 0 zats" not in text
        assert "production ready" in text and "false" in text or "not production ready" in text
        session.navigate(base + "/#/trust")
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Trust & Checkpoints'", timeout=12)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Trust scope summary')", timeout=12)
        text = session.text()
        assert "NOT_DEPLOYED" in text and ("NOT_PERFORMED" in text or "NOT PERFORMED" in text) and "M011" in text
        assert "External anchor deployment" in text and "NOT_DEPLOYED" in text
        assert _errors(session) == []
    finally:
        session.close()
