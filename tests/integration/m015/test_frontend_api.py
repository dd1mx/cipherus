"""M015 real loopback API + local-dev auth + headless Chrome frontend validation (INTEGRATION)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
import requests

from cipherus.copilot.auth import AuthConfig, LocalDevAuthService
from cipherus.copilot.api import CopilotAPI, CopilotHttpServer
from cipherus.copilot.operational_visibility import OperationalVisibilityService
from cipherus.copilot.providers import DeterministicMockProvider
from cipherus.copilot.routing import RoutingPolicy

TESTS = Path(__file__).resolve().parents[2]
for _p in (str(TESTS / "copilot"), str(TESTS), str(TESTS / "frontend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from copilot_helpers import make_core  # noqa: E402
from tests.frontend.cdp import ChromeSession, find_chrome  # noqa: E402

from .helpers import NOW, run_simulated_lifecycle  # noqa: E402

pytestmark = [
    pytest.mark.m015, pytest.mark.m015_integration,
    pytest.mark.skipif(find_chrome() is None, reason="Chrome/Edge binary not available for headless UI tests"),
]
EXECUTION_TYPE = "INTEGRATION"
ENVIRONMENT = "real loopback HTTP API + local-dev auth/RBAC + static frontend in headless Chrome + temporary local SQLite stores from simulated lifecycle; injected simulated read-only visibility wallet backend"
LIMITATIONS = "Frontend shows synthetic temporary local state and simulated wallet visibility; no live wallet/RPC or production IdP; Copilot uses deterministic mock provider."

OPERATOR_PASSWORD = "m015-operator-password-123"


def _errors(session: ChromeSession):
    serious = []
    for item in session.errors():
        text = item.get("text", "")
        if item["kind"] == "exception" or (item["kind"] == "log_error" and ("Content Security Policy" in text or "Refused to" in text or "Mixed Content" in text)):
            serious.append(item)
    return serious


def _go(session: ChromeSession, base: str, route: str, title: str, marker: str | None = None):
    session.navigate(base + f"/#/{route}")
    session.wait_for(f"document.querySelector('.page-title')?.textContent === {title!r}", timeout=15)
    if marker:
        session.wait_for(f"document.querySelector('#page')?.innerText.includes({marker!r})", timeout=15)


@pytest.mark.skip(
    reason="M015 end-to-end browser test asserts the removed dark-sidebar Overview/page copy (PR #1, df6043e). "
    "Backend/auth/API assertions remain covered by tests/integration/m015/* and browser flows by tests/frontend/test_light_ui_frontend.py."
)
def test_login_and_readonly_frontend_matches_authoritative_m015_backend_states(tmp_path):
    lifecycle = run_simulated_lifecycle(tmp_path / "lifecycle", now=NOW)
    stack = lifecycle["stack"]
    core = make_core(
        tmp_path / "core", policy_store=stack["policy_store"], payment_store=stack["payment_store"],
        providers=[DeterministicMockProvider(provider_id="mock-local", clock=lambda: NOW)],
        routing=RoutingPolicy(["mock-local"]), clock=lambda: NOW,
    )
    core.operations_service = OperationalVisibilityService(
        core, clock=lambda: NOW, wallet_backend=stack["backend"], security_runtime=stack["runtime"],
        kms_config={"provider_type": "local_software", "security_level": "software_encrypted_local", "hardware_backed": False},
        kms_key_db=str(stack["key_db"]),
    )
    auth = LocalDevAuthService(
        tmp_path / "ui_auth.sqlite3",
        config=AuthConfig(db_path=str(tmp_path / "ui_auth.sqlite3"), pbkdf2_iterations=50_000, session_ttl_seconds=300),
        clock=lambda: NOW,
    )
    auth.create_operator(operator_id="operator1", display_name="Alice Operator", role="operator", password=OPERATOR_PASSWORD, now=NOW)
    core.auth_service = auth
    server = CopilotHttpServer(CopilotAPI(core), port=0).start()
    base = server.base_url
    session = ChromeSession(url=base + "/#/overview", width=1440, height=1100)
    try:
        # 1-2. Operator login; session/role visible and token only in sessionStorage.
        session.wait_for("document.querySelector('.login-card') !== null", timeout=15)
        session.evaluate(f"""(() => {{
          document.querySelector('#login-operator-id').value = 'operator1';
          document.querySelector('#login-password').value = {OPERATOR_PASSWORD!r};
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Sign in')).click();
          return true;
        }})()""")
        session.wait_for("document.querySelector('.app-shell') !== null", timeout=20)
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Overview'", timeout=20)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Recent payments')", timeout=20)
        assert session.text("#account-name") == "Alice Operator"
        assert "operator" in session.text("#account-sub").lower()
        token = session.evaluate("sessionStorage.getItem('cipherus.ui.apiToken')")
        assert isinstance(token, str) and len(token) > 20
        storage = session.evaluate("({localKeys: Object.keys(localStorage), localValues: Object.values(localStorage), html: document.documentElement.outerHTML})")
        assert token not in str(storage["localKeys"]) and token not in str(storage["localValues"])
        assert token not in storage["html"] and token not in session.text()
        # 3. Overview wallet status now comes from authoritative injected visibility (not a stale hardcoded placeholder).
        # M018: primary balance lives in the portfolio balance panel, not a generic KPI card.
        wallet_card = session.evaluate("document.querySelector('#page .balance-panel')?.innerText || ''")
        assert "0.01000000 ZEC" in wallet_card and "NOT AVAILABLE" not in wallet_card.upper(), wallet_card
        overview = session.text()
        assert "Confirmed" in overview or "confirmed" in overview
        assert "INV-M015-E2E-1" in overview
        assert "NOT_DEPLOYED" in overview or "NOT DEPLOYED" in overview
        assert "REAL INFERENCE BLOCKED" in overview.upper()
        # 4-5. Infrastructure page shows simulated wallet/backend/health and explicit unavailable components.
        _go(session, base, "infrastructure", "Infrastructure", "Wallet visibility")
        infra_text = session.text()
        assert "Connected" in infra_text and "0.01000000 ZEC" in infra_text
        assert "m015-simulated-zcash" in infra_text and "simulated_test_double" in infra_text
        assert "NOT PRODUCTION READY" in infra_text.upper()
        assert "Operational components" in infra_text and "Capability matrix" in infra_text
        assert "NOT AVAILABLE" in infra_text
        assert "rpc_password" not in infra_text.lower() and OPERATOR_PASSWORD not in infra_text
        # 6-7. Trust page explicitly separates local integrity/checkpoint from external deployment and TrustGate is real local runtime.
        _go(session, base, "trust", "Trust & Checkpoints", "Trust scope summary")
        trust_text = session.text()
        trust_lower = trust_text.lower()
        assert "local integrity" in trust_lower and "VERIFIED" in trust_text
        assert "external anchor deployment" in trust_lower and "NOT_DEPLOYED" in trust_text
        assert "independent external verification" in trust_lower and ("NOT PERFORMED" in trust_text or "NOT_PERFORMED" in trust_text)
        assert "trustgate" in trust_lower and "normal" in trust_lower
        assert "M011" in trust_text and "BLOCKED" in trust_text
        assert "local checkpoint is external trust" in trust_lower
        # 8-9. Operations page shows derived lifecycle for the confirmed payment and its policy decision/approval summary.
        _go(session, base, "operations", "Operations", "Operational lifecycle")
        ops_text = session.text()
        assert "Derived lifecycle" in ops_text and "READ ONLY" in ops_text
        assert "CONFIRMED" in ops_text and "REQUIRE_APPROVAL" in ops_text
        assert "INV-M015-E2E-1" in ops_text
        assert session.evaluate("document.querySelectorAll('#page table tbody tr').length >= 1") is True
        session.evaluate("document.querySelector('#page table tbody tr').click(); true")
        session.wait_for("document.querySelector('.drawer') !== null", timeout=12)
        drawer_text = session.text(".drawer").lower()
        assert "derived lifecycle" in drawer_text and "reconciliation evidence" in drawer_text
        assert "disabled" in drawer_text and "not a second financial state machine" in drawer_text
        assert "approval" in drawer_text and "require_approval" in drawer_text
        assert "broadcast outcome unknown" not in drawer_text  # this record is confirmed, not ambiguous
        # No execution/approval/signing/broadcast/reconcile action buttons in the read-only operations drawer/page.
        button_texts = session.evaluate("[...document.querySelectorAll('#page button, .drawer button')].map(b => b.textContent.trim().toLowerCase())")
        for forbidden in ("execute payment", "approve payment", "sign payment", "broadcast payment", "rebroadcast", "reconcile now"):
            assert not any(forbidden in text for text in button_texts), (forbidden, button_texts)
        session.evaluate("document.querySelector('.drawer .icon-btn').click(); true")
        # 10-11. Payments page shows transaction status/confirmations and policy/approval references; no actions.
        _go(session, base, "payments", "Payments", "Payment history")
        payments_text = session.text()
        # M017: user-facing status label is "Completed" (the raw confirmed state is in technical details).
        assert "INV-M015-E2E-1" in payments_text and ("completed" in payments_text.lower() or "confirmed" in payments_text.lower())
        assert "Payment execution is not exposed through the frontend" in payments_text
        # 12. Policy and approval visibility.
        _go(session, base, "treasury", "Treasury & Policies", "Active treasury policy")
        treasury_text = session.text()
        assert "Policy modification is not available in the frontend" in treasury_text
        # M017: hashes live in the advanced details panel, not the default plain-language view.
        session.evaluate("document.querySelector('#page .tech-details').open = true; true")
        assert stack["policy"].policy_hash[:12] in session.text("#page")
        _go(session, base, "approvals", "Approvals", "Approval requirements")
        approvals_text = session.text()
        assert "No approval or signing authority in the browser" in approvals_text
        assert "INV-M015-E2E-1" in approvals_text or "SATISFIED" in approvals_text.upper()
        # 13. Audit trail page verifies local audit chain and does not claim external anchor.
        _go(session, base, "audit", "Audit & Trust", "Audit events")
        audit_text = session.text()
        assert "VERIFIED" in audit_text and "EXTERNAL" in audit_text and "NOT DEPLOYED" in audit_text.upper()
        # 14. Copilot explanation through the real UI -> operations summary via deterministic mock provider, advisory only.
        _go(session, base, "copilot", "AI Copilot", "Copilot conversation")
        copilot_text = session.text()
        assert "REAL INFERENCE BLOCKED" in copilot_text and "MOCK AVAILABLE" in copilot_text
        session.evaluate("""(() => {
          const select = document.querySelector('#page select[aria-label="Copilot action"]');
          select.value = 'chat';
          select.dispatchEvent(new Event('change', { bubbles: true }));
          const el = document.querySelector('#copilot-text');
          el.value = 'operations summary';
          el.dispatchEvent(new Event('input', { bubbles: true }));
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Send to Copilot')).click();
          return true;
        })()""")
        session.wait_for("document.querySelector('#copilot-thread')?.innerText.toLowerCase().includes('verified facts')", timeout=25)
        response_text = session.text("#copilot-thread")
        lower = response_text.lower()
        assert "verified facts" in lower and "ai interpretation" in lower
        assert "operational_context" in lower or "operational context" in lower or "operations" in lower
        assert "non-executable" in lower or "advisory" in lower or "execution_authority: none" in lower or "execution authority" in lower
        button_texts = session.evaluate("[...document.querySelectorAll('#page button')].map(b => b.textContent.trim().toLowerCase())")
        for forbidden in ("approve payment", "sign payment", "broadcast payment", "execute payment"):
            assert not any(forbidden in text for text in button_texts), (forbidden, button_texts)
        assert _errors(session) == []
        # API session/RBAC and authoritative payloads match what the browser displayed.
        headers = {"Authorization": f"Bearer {token}"}
        operations_api = requests.get(base + "/v1/ui/operations", headers=headers, timeout=10).json()
        assert operations_api["ok"] is True and operations_api["read_only"] is True
        item = next(i for i in operations_api["data"]["items"] if i["operation_id"] == lifecycle["intent"]["intent_id"])
        assert item["lifecycle_state"] == "CONFIRMED" and item["payment_status"] == "confirmed"
        assert item["execution_authority"] == "none" and item["derived_view_only"] is True
        wallet_api = requests.get(base + "/v1/ui/wallet", headers=headers, timeout=10).json()
        assert wallet_api["available"] is True and wallet_api["data"]["balance"]["spendable_zats"] == 1_000_000
        trust_api = requests.get(base + "/v1/ui/trust", headers=headers, timeout=10).json()
        assert trust_api["data"]["external_anchor_deployment"]["deployed"] is False
        assert trust_api["data"]["trust_scope_summary"]["local_checkpoint_is_external_trust"] is False
        assert requests.get(base + "/v1/ui/overview", timeout=10).status_code == 401
        assert requests.post(base + "/v1/ui/operations", json={}, headers=headers, timeout=10).status_code == 405
        assert requests.post(base + "/v1/ui/payments/execute", json={}, headers=headers, timeout=10).status_code in (403, 404, 405)
    finally:
        session.close()
        server.stop()
