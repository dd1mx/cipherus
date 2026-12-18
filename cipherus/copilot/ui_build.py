"""Static build/manifest verification for the M013 no-build frontend.

The environment has no Node/Vite toolchain, so "build" here means: validate the static
asset graph and security constraints, then copy the verified assets into a deployment
folder with a deterministic SHA-256 manifest. No transpilation or bundling is claimed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

UI_ROOT = (Path(__file__).resolve().parent / "ui").resolve()
DEFAULT_DIST = (Path(__file__).resolve().parents[2] / "dist" / "m013-ui").resolve()

IMPORT_RE = re.compile(r"(?:from\s+|import\s*\()\s*[\"'](\.{1,2}/[^\"']+)[\"']")
INDEX_ASSET_RE = re.compile(r"[\"'](/assets/[^\"']+)[\"']")
FORBIDDEN_JS_PATTERNS = (
    ("eval_call", re.compile(r"\beval\s*\(")),
    ("new_function", re.compile(r"\bnew\s+Function\s*\(")),
    ("document_write", re.compile(r"\bdocument\.write\s*\(")),
    ("inner_html", re.compile(r"\.innerHTML\s*=")),
    ("outer_html", re.compile(r"\.outerHTML\s*=")),
    ("insert_adjacent_html", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("forbidden_endpoint", re.compile(r"/v1/copilot/(?:execute|approve|sign|broadcast|send|transfer|withdraw|payments|policies|keys|recovery|trustgate)")),
    ("forbidden_ui_execution_path", re.compile(r"/v1/ui/(?:execute|approve|sign|broadcast)")),
    ("browser_signing_identifier", re.compile(r"\b(?:signTransaction|broadcastTransaction|executePayment|approvePayment|signPayment|sendRawTransaction|privateKeyFromSeed|exportPrivateKey)\b")),
    ("database_access_identifier", re.compile(r"\b(?:sqlite3|better-sqlite3|SELECT\s+\*\s+FROM|DROP\s+TABLE)\b", re.IGNORECASE)),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("hardcoded_bearer_literal", re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]{12,}")),
    ("hardcoded_openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("hardcoded_secret_assignment", re.compile(r"(?i)(?:api_key|password|passphrase|seed_phrase|private_key)\s*[:=]\s*[\"'][^\"']{4,}[\"']")),
)
FORBIDDEN_HTML_PATTERNS = (
    ("inline_event_handler", re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)),
    ("inline_style_attribute", re.compile(r"\sstyle\s*=", re.IGNORECASE)),
    ("inline_script", re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)),
    ("inline_style_block", re.compile(r"<style\b", re.IGNORECASE)),
    ("external_resource", re.compile(r"(?:src|href)\s*=\s*[\"']https?://", re.IGNORECASE)),
    ("javascript_url", re.compile(r"javascript:", re.IGNORECASE)),
)
FORBIDDEN_CSS_PATTERNS = (
    ("external_url", re.compile(r"url\(\s*[\"']?https?://", re.IGNORECASE)),
    ("css_import_external", re.compile(r"@import\s+[\"']https?://", re.IGNORECASE)),
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rel(path: Path) -> str:
    return path.relative_to(UI_ROOT).as_posix()


def validate_ui_sources() -> dict[str, Any]:
    """Validate asset presence/import closure and static frontend security constraints."""
    if not UI_ROOT.is_dir():
        raise FileNotFoundError(f"UI asset directory not found: {UI_ROOT}")
    files = sorted(path for path in UI_ROOT.rglob("*") if path.is_file())
    relatives = {_rel(path) for path in files}
    findings: list[dict[str, Any]] = []
    checks: list[str] = []
    if "index.html" not in relatives:
        findings.append({"code": "missing_index", "file": "index.html"})
    for path in files:
        rel = _rel(path)
        if path.suffix not in (".html", ".css", ".js", ".svg", ".json", ".txt", ".woff2"):
            findings.append({"code": "unexpected_file_type", "file": rel})
        if path.suffix == ".woff2":
            raw = path.read_bytes()
            if not raw:
                findings.append({"code": "empty_asset", "file": rel})
            elif raw[:4] != b"wOF2":
                findings.append({"code": "invalid_woff2_header", "file": rel})
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append({"code": "invalid_utf8", "file": rel})
            continue
        if not text.strip():
            findings.append({"code": "empty_asset", "file": rel})
        if path.suffix == ".js":
            for name, pattern in FORBIDDEN_JS_PATTERNS:
                if pattern.search(text):
                    findings.append({"code": name, "file": rel})
            for match in IMPORT_RE.finditer(text):
                target = (path.parent / match.group(1)).resolve()
                try:
                    target_rel = target.relative_to(UI_ROOT).as_posix()
                except ValueError:
                    findings.append({"code": "import_outside_ui_root", "file": rel, "target": match.group(1)})
                    continue
                if target_rel not in relatives:
                    findings.append({"code": "missing_import", "file": rel, "target": match.group(1)})
            # localStorage is allowed only for non-sensitive sidebar preference in app.js.
            if "localStorage" in text and rel != "assets/js/app.js":
                findings.append({"code": "unexpected_local_storage_use", "file": rel})
            if rel == "assets/js/app.js":
                ls_lines = [line for line in text.splitlines() if "localStorage" in line]
                for line in ls_lines:
                    if "SIDEBAR_KEY" not in line:
                        findings.append({"code": "unexpected_local_storage_line", "file": rel, "line": line.strip()[:120]})
        elif path.suffix == ".html":
            for name, pattern in FORBIDDEN_HTML_PATTERNS:
                if pattern.search(text):
                    findings.append({"code": name, "file": rel})
            for match in INDEX_ASSET_RE.finditer(text):
                asset = match.group(1).lstrip("/")
                if asset not in relatives:
                    findings.append({"code": "missing_html_asset", "file": rel, "target": match.group(1)})
            # index also loads server-generated /ui-config.js at runtime; it is not a static file by design.
        elif path.suffix == ".css":
            for name, pattern in FORBIDDEN_CSS_PATTERNS:
                if pattern.search(text):
                    findings.append({"code": name, "file": rel})
    # Ensure every JS module and asset is reachable from index/app graph (all .js should be imported or app).
    referenced: set[str] = {"index.html"}
    for path in files:
        if path.suffix not in (".js", ".html"):
            continue
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".js":
            for match in IMPORT_RE.finditer(text):
                target = (path.parent / match.group(1)).resolve()
                try:
                    referenced.add(target.relative_to(UI_ROOT).as_posix())
                except ValueError:
                    pass
        else:
            for match in INDEX_ASSET_RE.finditer(text):
                referenced.add(match.group(1).lstrip("/"))
    orphan_js = sorted(rel for rel in relatives if rel.endswith(".js") and rel not in referenced)
    if orphan_js:
        findings.append({"code": "orphan_js_modules", "files": orphan_js})
    checks.extend([
        "index_exists", "utf8_text_assets", "no_empty_assets", "js_import_graph_closed",
        "no_inline_html_handlers_styles_scripts", "no_external_resource_urls", "no_forbidden_endpoints",
        "no_browser_signing_or_broadcast_identifiers", "no_sqlite_or_sql_access", "no_eval_or_html_injection_sinks",
        "no_hardcoded_secret_literals", "token_not_in_local_storage", "asset_mime_suffixes_restricted",
    ])
    return {
        "ok": not findings,
        "ui_root": str(UI_ROOT),
        "file_count": len(files),
        "total_bytes": sum(path.stat().st_size for path in files),
        "checks": checks,
        "findings": findings,
        "files": [{"path": _rel(path), "bytes": path.stat().st_size, "sha256": _sha256(path.read_bytes())} for path in files],
    }


def build_frontend(dist_dir: str | Path | None = None) -> dict[str, Any]:
    """Validate and copy the static UI into dist_dir with a deterministic manifest."""
    target = Path(dist_dir).resolve() if dist_dir else DEFAULT_DIST
    validation = validate_ui_sources()
    result: dict[str, Any] = {
        "schema": "cipherus-frontend-build-m013-v1",
        "ok": False,
        "build_system": "no-build static ES modules + Python static validator/copier",
        "node_toolchain_available": False,
        "ui_root": str(UI_ROOT),
        "dist_dir": str(target),
        "manifest_path": str(target / "manifest.json"),
        "file_count": validation["file_count"],
        "total_bytes": validation["total_bytes"],
        "assets": validation["files"],
        "checks": validation["checks"],
        "findings": validation["findings"],
        "limitations": [
            "No Node/Vite/TypeScript compiler is installed; this build verifies static assets and import closure rather than transpiling.",
            "Runtime JS syntax/DOM behavior is verified separately via headless Chrome tests.",
            "No secrets or generated credentials are included; dist output is a static copy of verified source assets.",
        ],
    }
    if not validation["ok"]:
        return result
    # Build atomically in a sibling temp directory, then replace target.
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="m013-ui-build-", dir=str(target.parent)))
    try:
        for item in validation["files"]:
            source = UI_ROOT / item["path"]
            destination = tmp / item["path"]
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        manifest = {
            "schema": "cipherus-frontend-manifest-m013-v1",
            "version": "m013-ui-v1",
            "build_system": result["build_system"],
            "file_count": validation["file_count"],
            "total_bytes": validation["total_bytes"],
            "files": validation["files"],
            "entrypoint": "index.html",
            "security_checks_passed": True,
        }
        (tmp / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if target.exists():
            shutil.rmtree(target)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
    result["ok"] = True
    result["manifest_sha256"] = _sha256((target / "manifest.json").read_bytes())
    return result


if __name__ == "__main__":  # pragma: no cover
    import argparse
    parser = argparse.ArgumentParser(description="Validate/copy the M013 static frontend")
    parser.add_argument("--dist", default=None)
    args = parser.parse_args()
    outcome = build_frontend(args.dist)
    print(json.dumps(outcome, indent=2, sort_keys=True))
    raise SystemExit(0 if outcome["ok"] else 1)
