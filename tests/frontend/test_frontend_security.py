"""M013 frontend security tests: static bundle policy, CSP runtime enforcement, token storage and capability boundaries."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from cipherus.copilot.ui_build import UI_ROOT, build_frontend, validate_ui_sources
from tests.frontend.cdp import ChromeSession, find_chrome
from tests.frontend.fixtures import empty_core, start_server

pytestmark = [pytest.mark.skipif(find_chrome() is None, reason="Chrome/Edge binary not available for headless UI tests")]


def test_static_asset_validation_and_build_manifest(tmp_path):
    validation = validate_ui_sources()
    assert validation["ok"] is True, validation["findings"]
    assert validation["findings"] == []
    assert validation["file_count"] >= 14 and validation["total_bytes"] > 100000
    assert {"index.html", "assets/styles.css", "assets/js/app.js", "assets/js/api.js", "assets/js/pages/copilot.js"}.issubset({a["path"] for a in validation["files"]})
    dist = tmp_path / "dist-ui"
    build = build_frontend(dist)
    assert build["ok"] is True and build["findings"] == [] and build["node_toolchain_available"] is False
    manifest = json.loads((dist / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "cipherus-frontend-manifest-m013-v1" and manifest["file_count"] == validation["file_count"]
    for item in manifest["files"]:
        built = dist / item["path"]
        assert built.is_file()
        assert hashlib.sha256(built.read_bytes()).hexdigest() == item["sha256"]
    assert build["manifest_sha256"] == hashlib.sha256((dist / "manifest.json").read_bytes()).hexdigest()
    assert all(a["path"] not in ("../api.py",) for a in manifest["files"])


def test_bundle_has_no_execution_endpoints_browser_signing_sinks_or_hardcoded_secrets():
    sources = {}
    for path in sorted(UI_ROOT.rglob("*")):
        if path.is_file() and path.suffix in (".js", ".html", ".css"):
            sources[path.relative_to(UI_ROOT).as_posix()] = path.read_text(encoding="utf-8")
    all_js = "\n".join(text for name, text in sources.items() if name.endswith(".js"))
    api_js = sources["assets/js/api.js"]
    # Only the API client module calls fetch; no page/component bypasses it.
    assert [name for name, text in sources.items() if name.endswith(".js") and "fetch(" in text] == ["assets/js/api.js"]
    assert api_js.count("fetch(") == 1
    for forbidden in ("/v1/copilot/execute", "/v1/copilot/approve", "/v1/copilot/sign", "/v1/copilot/broadcast", "/v1/copilot/send", "/v1/copilot/transfer", "/v1/copilot/withdraw", "/v1/copilot/payments", "/v1/copilot/policies", "/v1/copilot/keys", "/v1/copilot/recovery", "/v1/copilot/trustgate"):
        assert forbidden not in all_js, forbidden
    for forbidden_identifier in ("signTransaction", "broadcastTransaction", "executePayment", "approvePayment", "signPayment", "sendRawTransaction", "exportPrivateKey", "privateKeyFromSeed"):
        assert forbidden_identifier not in all_js, forbidden_identifier
    for sink in ("eval(", "new Function(", "document.write(", ".innerHTML", ".outerHTML", "insertAdjacentHTML"):
        assert sink not in all_js, sink
    assert "sqlite" not in all_js.lower() or "no-build" in all_js.lower()
    # Token stays in sessionStorage only; localStorage use is limited to the non-sensitive sidebar key.
    app_js = sources["assets/js/app.js"]
    assert 'sessionStorage.setItem(SESSION_TOKEN_KEY' in app_js and 'sessionStorage.removeItem(SESSION_TOKEN_KEY' in app_js
    assert "localStorage" not in all_js.replace(app_js, "")
    app_local_storage_lines = [line.strip() for line in app_js.splitlines() if "localStorage" in line]
    assert app_local_storage_lines and all("SIDEBAR_KEY" in line for line in app_local_storage_lines), app_local_storage_lines
    # No external resource references and no inline HTML script/style/handler.
    index = sources["index.html"]
    assert not re.search(r"<script(?![^>]*\bsrc=)", index, re.IGNORECASE)
    assert "<style" not in index.lower() and "onclick=" not in index.lower() and "style=" not in index.lower()
    assert not re.search(r"https?://", index)
    assert not re.search(r"url\(\s*[\"']?https?://", sources["assets/styles.css"], re.IGNORECASE)
    # No literal credentials/key material.
    for pattern in (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\bsk-[A-Za-z0-9_-]{16,}\b", r"Bearer\s+[A-Za-z0-9._~+/-]{12,}"):
        assert not re.search(pattern, all_js), pattern
    # Copilot draft UI visibly displays all non-executable flags and no execution controls.
    copilot_js = sources["assets/js/pages/copilot.js"]
    for flag in ('text: "executable"', 'text: "approved"', 'text: "signed"', 'text: "broadcast"', "NON-EXECUTABLE DRAFT", "execution_authority"):
        assert flag in copilot_js, flag
    assert "Payments" in sources["assets/js/pages/payments.js"] and "never rebroadcasts automatically" in sources["assets/js/pages/payments.js"]


def test_browser_csp_blocks_inline_scripts_handlers_and_settings_accepts_only_optional_local_token(tmp_path):
    server, base = start_server(empty_core(tmp_path))
    session = ChromeSession(url=base + "/#/settings", width=1440, height=1000)
    try:
        session.wait_for("document.querySelector('.page-title')?.textContent === 'Settings'", timeout=12)
        session.wait_for("document.querySelector('#page')?.innerText.includes('Backend connection')", timeout=12)
        # No inline event handler attributes are created by the app; CSP would block them anyway.
        inline_handlers = session.evaluate("[...document.querySelectorAll('*')].flatMap(el => [...el.attributes].filter(a => /^on/i.test(a.name)).map(a => a.name))")
        assert inline_handlers == []
        # Dynamic inline script and inline handler are blocked by CSP (no unsafe-inline).
        csp_result = session.evaluate("""(async () => {
          window.__cipherusInlineRan = false;
          const s = document.createElement('script');
          s.textContent = 'window.__cipherusInlineRan = true;';
          document.body.appendChild(s);
          const b = document.createElement('button');
          b.setAttribute('onclick', 'window.__cipherusInlineRan = true');
          document.body.appendChild(b);
          b.click();
          await new Promise(r => setTimeout(r, 80));
          return window.__cipherusInlineRan;
        })()""")
        assert csp_result is False
        # Settings exposes exactly one password input: optional local API bearer token, not provider/wallet keys.
        inputs = session.evaluate("[...document.querySelectorAll('input')].map(el => ({name: el.name, type: el.type, id: el.id}))")
        password_inputs = [item for item in inputs if item["type"] == "password"]
        assert len(password_inputs) == 1 and password_inputs[0]["name"] == "api_token"
        names = {item["name"] for item in inputs}
        for forbidden in ("api_key", "openai_api_key", "private_key", "seed_phrase", "mnemonic", "wallet_password", "rpc_password", "passphrase", "viewing_key", "spending_key"):
            assert forbidden not in names
        page_text = session.text().lower()
        assert "no secret entry for provider/wallet credentials" in page_text
        assert "browser-side signing" in page_text and "disabled" in page_text
        # Optional local bearer token is stored only in sessionStorage, never localStorage or DOM text.
        synthetic = "synthetic-session-only-token"
        session.evaluate(f"""(() => {{
          const input = document.querySelector('input[name="api_token"]');
          input.value = {synthetic!r};
          [...document.querySelectorAll('button')].find(b => b.textContent.includes('Save token')).click();
          return true;
        }})()""")
        session.wait_for(f"sessionStorage.getItem('cipherus.ui.apiToken') === {synthetic!r}", timeout=10)
        storage = session.evaluate("({session: sessionStorage.getItem('cipherus.ui.apiToken'), localKeys: Object.keys(localStorage), localValues: Object.values(localStorage), body: document.body.innerText})")
        assert storage["session"] == synthetic
        assert synthetic not in json.dumps(storage["localKeys"]) and synthetic not in json.dumps(storage["localValues"])
        assert synthetic not in storage["body"]
        assert all("token" not in key.lower() for key in storage["localKeys"])
        # Clear token removes it from sessionStorage (wait for the settings re-render to enable the button).
        session.wait_for("(() => { const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('Clear token')); return b && !b.disabled; })()", timeout=10)
        session.evaluate("[...document.querySelectorAll('button')].find(b => b.textContent.includes('Clear token')).click(); true")
        session.wait_for("sessionStorage.getItem('cipherus.ui.apiToken') === null", timeout=10)
    finally:
        session.close()
        server.stop()
