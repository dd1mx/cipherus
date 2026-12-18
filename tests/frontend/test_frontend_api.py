"""M013 frontend API/static-serving integration tests (loopback + temporary synthetic state)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import requests

from tests.frontend.fixtures import empty_core, full_state_and_core, seed_copilot_activity, start_server


def test_static_ui_serving_csp_path_confinement_and_environment_config(tmp_path, monkeypatch):
    server, base = start_server(empty_core(tmp_path))
    try:
        index = requests.get(base + "/", timeout=5)
        assert index.status_code == 200
        assert index.headers["Content-Type"].startswith("text/html")
        csp = index.headers.get("Content-Security-Policy", "")
        for directive in ("default-src 'self'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "object-src 'none'"):
            assert directive in csp, (directive, csp)
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
        assert index.headers.get("X-Content-Type-Options") == "nosniff"
        assert index.headers.get("X-Frame-Options") == "DENY"
        html = index.text
        assert '<script src="/ui-config.js"></script>' in html
        assert '<script type="module" src="/assets/js/app.js"></script>' in html
        assert "onclick=" not in html.lower() and "style=" not in html.lower()
        # Static assets have safe MIME types.
        for path, mime in (
            ("/assets/styles.css", "text/css"),
            ("/assets/js/app.js", "application/javascript"),
            ("/assets/js/pages/copilot.js", "application/javascript"),
            ("/assets/favicon.svg", "image/svg+xml"),
        ):
            response = requests.get(base + path, timeout=5)
            assert response.status_code == 200 and response.headers["Content-Type"].startswith(mime), path
        # Path traversal / non-UI files are never served.
        for path in ("/assets/../api.py", "/assets/%2e%2e/api.py", "/assets/..%2fapi.py", "/cipherus/copilot/api.py", "/api.py", "/assets/does-not-exist.js"):
            response = requests.get(base + path, timeout=5)
            assert response.status_code == 404, (path, response.status_code)
            assert "class CopilotAPI" not in response.text
        # Environment-based config only accepts same-origin default or explicit loopback API base.
        monkeypatch.setenv("CIPHERUS_UI_API_BASE", "https://evil.example.invalid")
        cfg = requests.get(base + "/ui-config.js", timeout=5).text
        assert '"apiBase": ""' in cfg and "evil" not in cfg
        monkeypatch.setenv("CIPHERUS_UI_API_BASE", "http://127.0.0.1:8787")
        monkeypatch.setenv("CIPHERUS_UI_ENV_LABEL", "LOCAL REVIEW")
        cfg2 = requests.get(base + "/ui-config.js", timeout=5).text
        assert '"apiBase": "http://127.0.0.1:8787"' in cfg2 and "LOCAL REVIEW" in cfg2
        csp2 = requests.get(base + "/", timeout=5).headers.get("Content-Security-Policy", "")
        assert "connect-src 'self' http://127.0.0.1:8787" in csp2
    finally:
        server.stop()


def test_read_only_ui_views_expose_minimized_real_state_and_invariants(tmp_path):
    fixture = full_state_and_core(tmp_path)
    state, core, now = fixture["state"], fixture["core"], fixture["now"]
    server, base = start_server(core)
    try:
        seed = seed_copilot_activity(base, state, now=now)
        assert seed["parsed"]["status"] == "DRAFT_READY"
        assert seed["policy"]["status"] == "OK" and seed["invoice"]["status"] == "OK"

        overview = requests.get(base + "/v1/ui/overview", timeout=10).json()
        assert overview["ok"] is True and overview["available"] is True and overview["read_only"] is True
        assert overview["execution_authority"] == "none" and overview["secrets_included"] is False
        assert overview["authentication_mode"] == "loopback_none"
        data = overview["data"]
        assert data["network"]["name"] == "zcash-testnet" and data["network"]["live_rpc_status"] is None
        assert data["wallet_balance"]["available"] is False and "no_authorized_wallet_balance_endpoint" in data["wallet_balance"]["reason"]
        assert data["payments"]["available"] is True and data["payments"]["total"] == 1
        assert data["payments"]["status_counts"].get("confirmed") == 1
        assert data["policy"]["available"] is True and data["policy"]["active_policy"]["policy_hash"] == "07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687"
        assert data["risk"]["available"] is True and data["risk"]["assessment_count"] >= 1
        assert data["invoices"]["available"] is True and data["invoices"]["record_count"] >= 1
        assert data["audit"]["available"] is True and data["audit"]["chain_valid"] is True and data["audit"]["event_count"] >= 3
        assert data["trust"]["local_verification"]["status"] == "VERIFIED" and data["trust"]["local_verification"]["scope"] == "local"
        assert data["trust"]["external_anchor"]["deployed"] is False and data["trust"]["external_anchor"]["status"] == "NOT_DEPLOYED"
        assert data["trust"]["trust_gate"]["available"] is False and data["trust"]["recovery"]["available"] is False
        capability_map = {c["id"]: c for c in data["capabilities"]}
        for blocked in ("payment_creation_execution", "wallet_balance_rpc", "invoice_upload", "policy_modification", "approval_signing", "external_anchor", "trust_gate_status", "recovery", "key_management"):
            assert capability_map[blocked]["available"] is False, blocked
        assert capability_map["copilot_chat_and_explanations"]["available"] is True

        payments = requests.get(base + "/v1/ui/payments", timeout=10).json()
        assert payments["available"] is True and len(payments["data"]["items"]) == 1
        item = payments["data"]["items"][0]
        assert item["intent_id"] == state["env"].intent["intent_id"]
        assert item["amount_zatoshis"] == state["env"].intent["amount"] if "amount" in state["env"].intent else isinstance(item["amount_zatoshis"], int)
        assert item["fee"]["available"] is False and item["asset"] == "ZEC" and item["network"] == "zcash-testnet"
        assert "password" not in json.dumps(payments).lower()
        detail = requests.get(base + f"/v1/ui/payments/{item['intent_id']}", timeout=10).json()
        assert detail["available"] is True and detail["data"]["found"] is True
        assert detail["data"]["record"]["context_summary"]["status"] == "confirmed"
        missing = requests.get(base + "/v1/ui/payments/intent-does-not-exist", timeout=10).json()
        assert missing["available"] is True and missing["data"]["found"] is False

        invoices = requests.get(base + "/v1/ui/invoices", timeout=10).json()
        assert invoices["available"] is True and len(invoices["data"]["items"]) == 1
        inv_item = invoices["data"]["items"][0]
        assert inv_item["record_id"] == state["invoice_record_id"]
        assert inv_item["verification"]["valid"] is not None and inv_item["risk"]["score_is_probability"] is False
        assert "source_text" not in json.dumps(inv_item)
        inv_detail = requests.get(base + f"/v1/ui/invoices/{state['invoice_record_id']}", timeout=10).json()
        assert inv_detail["data"]["found"] is True and inv_detail["data"]["record"]["verification"]["status"]
        assert requests.get(base + "/v1/ui/invoices/inv_missing", timeout=10).json()["data"]["found"] is False

        risk = requests.get(base + "/v1/ui/risk", timeout=10).json()
        assert risk["available"] is True and len(risk["data"]["items"]) >= 1
        risk_item = risk["data"]["items"][0]
        assert risk_item["assessment_id"] == state["fraud_assessment_id"]
        assert risk_item["score_is_probability"] is False and risk_item["combined_risk"]["score_is_probability"] is False
        assert "features" not in risk_item  # raw feature vectors are not exposed by the context summary
        risk_detail = requests.get(base + f"/v1/ui/risk/{state['fraud_assessment_id']}", timeout=10).json()
        assert risk_detail["data"]["found"] is True and "deterministic_risk" in risk_detail["data"]["record"]

        treasury = requests.get(base + "/v1/ui/treasury", timeout=10).json()
        assert treasury["available"] is True
        policy = treasury["data"]["active_policy"]
        assert policy["policy_hash"] == "07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687"
        assert policy["allowed_networks"] == ["zcash-testnet"] and policy["allowed_assets"] == ["ZEC"]
        assert treasury["data"]["policy_modification"]["available"] is False
        assert len(treasury["data"]["decisions"]) >= 1 and len(treasury["data"]["reservations"]) >= 1
        assert treasury["data"]["integrity"]["status"] == "VERIFIED"

        approvals = requests.get(base + "/v1/ui/approvals", timeout=10).json()
        assert approvals["available"] is True and len(approvals["data"]["items"]) >= 1
        assert approvals["data"]["items"][0]["can_approve"] is False
        assert approvals["data"]["approval_action"]["available"] is False

        audit = requests.get(base + "/v1/ui/audit", timeout=10).json()
        assert audit["available"] is True and audit["data"]["chain"]["valid"] is True
        assert audit["data"]["raw_prompt_text_included"] is False
        assert audit["data"]["trust"]["external_anchor"]["deployed"] is False
        assert audit["data"]["store_integrity"]["payments"]["status"] == "VERIFIED"
        audit_json = json.dumps(audit)
        assert "Pay 15 TAZ to" not in audit_json and "seed phrase" not in audit_json.lower()

        settings = requests.get(base + "/v1/ui/settings", timeout=10).json()
        assert settings["available"] is True and settings["data"]["environment"] == "local_development"
        safety = settings["data"]["safety"]
        assert safety["browser_side_signing"] is False and safety["direct_wallet_rpc"] is False
        assert safety["private_keys_in_browser"] is False and safety["api_keys_in_settings"] is False
        assert safety["payment_execution_endpoints"] == [] and safety["policy_editor"] is False
        assert settings["data"]["network"] == "zcash-testnet"
    finally:
        server.stop()


def test_empty_core_ui_views_report_unavailable_not_fake_data(tmp_path):
    server, base = start_server(empty_core(tmp_path))
    try:
        overview = requests.get(base + "/v1/ui/overview", timeout=10).json()
        assert overview["available"] is True
        data = overview["data"]
        for key in ("payments", "policy", "risk", "invoices"):
            assert data[key]["available"] is False, key
            assert data[key]["reason"].endswith("not_configured") or "not_configured" in data[key]["reason"]
        assert data["wallet_balance"]["available"] is False
        assert data["audit"]["available"] is True and data["audit"]["chain_valid"] is True
        assert data["copilot"]["real_inference_available"] is False
        assert data["copilot"]["real_inference_status"] == "BLOCKED_NO_REAL_PROVIDER_CONFIGURED"
        for path, capability in (
            ("/v1/ui/payments", "payments"), ("/v1/ui/invoices", "invoices"), ("/v1/ui/risk", "risk"),
            ("/v1/ui/treasury", "treasury"), ("/v1/ui/approvals", "approvals"),
        ):
            payload = requests.get(base + path, timeout=10).json()
            assert payload["ok"] is True and payload["available"] is False, path
            assert payload["capability"] == capability and "not_configured" in payload["reason"], payload
            if "items" in payload["data"]:
                assert payload["data"]["items"] == []
            assert payload["secrets_included"] is False
        # Audit works even when no business stores are configured.
        audit = requests.get(base + "/v1/ui/audit", timeout=10).json()
        assert audit["available"] is True and audit["data"]["events"] == []
        assert audit["data"]["store_integrity"]["payments"]["status"] == "NOT_CONFIGURED"
        # Detail endpoints for unconfigured stores report capability unavailable.
        assert requests.get(base + "/v1/ui/payments/x", timeout=10).json()["available"] is False
        assert requests.get(base + "/v1/ui/invoices/x", timeout=10).json()["available"] is False
        assert requests.get(base + "/v1/ui/risk/x", timeout=10).json()["available"] is False
        # Invalid query params are rejected.
        assert requests.get(base + "/v1/ui/payments?limit=9999", timeout=10).status_code == 400
        assert requests.get(base + "/v1/ui/audit?source=bad", timeout=10).status_code == 400
    finally:
        server.stop()


def test_ui_views_are_get_only_and_do_not_add_execution_endpoints(tmp_path):
    server, base = start_server(empty_core(tmp_path))
    try:
        for method in (requests.post, requests.put, requests.delete):
            response = method(base + "/v1/ui/payments", json={"intent_id": "x"}, timeout=5)
            assert response.status_code == 405, (method.__name__, response.status_code)
            assert response.json()["error"]["code"] == "method_not_allowed"
        # Existing Copilot execution/admin paths remain forbidden.
        for path in ("/v1/copilot/execute", "/v1/copilot/payments/execute", "/v1/copilot/approve", "/v1/copilot/sign", "/v1/copilot/broadcast", "/v1/copilot/keys/rotate", "/v1/copilot/recovery/execute"):
            response = requests.post(base + path, json={}, timeout=5)
            assert response.status_code == 403 and response.json()["error"]["code"] == "endpoint_not_available", path
    finally:
        server.stop()


def test_ui_auth_token_protects_api_but_not_static_shell_and_never_leaks(tmp_path):
    secret = "m013-loopback-test-token-not-real"
    server, base = start_server(empty_core(tmp_path), token=secret)
    try:
        assert requests.get(base + "/", timeout=5).status_code == 200
        assert requests.get(base + "/ui-config.js", timeout=5).status_code == 200
        assert requests.get(base + "/assets/js/app.js", timeout=5).status_code == 200
        for path in ("/v1/ui/overview", "/v1/ui/settings", "/v1/ui/payments", "/v1/copilot/status"):
            response = requests.get(base + path, timeout=5)
            assert response.status_code == 401 and secret not in response.text
        wrong = requests.get(base + "/v1/ui/overview", headers={"Authorization": "Bearer wrong"}, timeout=5)
        assert wrong.status_code == 401 and secret not in wrong.text
        ok = requests.get(base + "/v1/ui/overview", headers={"Authorization": f"Bearer {secret}"}, timeout=5)
        assert ok.status_code == 200 and ok.json()["authentication_mode"] == "bearer_token"
        assert secret not in ok.text
        settings = requests.get(base + "/v1/ui/settings", headers={"Authorization": f"Bearer {secret}"}, timeout=5)
        assert settings.status_code == 200 and settings.json()["authentication_mode"] == "bearer_token" and secret not in settings.text
    finally:
        server.stop()


def test_broadcast_unknown_payment_is_flagged_requires_reconciliation_and_fee_unavailable(tmp_path):
    fixture = full_state_and_core(tmp_path)
    core = fixture["core"]
    record = SimpleNamespace(
        intent_id="intent-broadcast-unknown", invoice_id="INV-BU-1", recipient_address="utest1example",
        amount_zatoshis=150_000_000, memo="ambiguous", status="broadcast_unknown", txid=None, confirmations=0,
        confirmed=False, terminal=False, created_at=fixture["now"], updated_at=fixture["now"],
        approved_at=fixture["now"], broadcast_at=None, confirmed_at=None, expires_at=fixture["now"] + 900,
        block_height=None, block_hash=None, policy_decision_id=None, policy_id=None, policy_version=None,
        policy_hash=None, approvals_count=1, approval_roles=("treasury",), required_approvals=1,
        last_error="broadcast_outcome_unknown", review_note=None,
    )
    from cipherus.copilot.ui_views import UiViewService
    ui = UiViewService(core)
    item = ui._payment_item(record, fixture["now"])
    assert item["ambiguous_broadcast"] is True and item["requires_reconciliation"] is True
    assert item["requires_confirmation"] is False
    assert item["fee"]["available"] is False
    approvals = ui.approvals(now=fixture["now"])
    assert approvals["data"]["signing_note"].lower().startswith("browser-side signing is not implemented")
    # Frontend source carries the explicit reconciliation warning and never offers an auto-rebroadcast action.
    payments_js = (__import__("pathlib").Path(__file__).resolve().parents[2] / "cipherus" / "copilot" / "ui" / "assets" / "js" / "pages" / "payments.js").read_text(encoding="utf-8")
    assert "Reconciliation required — broadcast outcome unknown" in payments_js
    assert "never rebroadcasts automatically" in payments_js
    assert "rebroadcast" in payments_js.lower()
