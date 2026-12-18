"""Shared fixtures for M013 frontend/API tests (synthetic temp state only)."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
for _p in (str(ROOT), str(ROOT / "tests"), str(ROOT / "tests" / "copilot"), str(ROOT / "tests" / "infrastructure")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cipherus.copilot.api import CopilotAPI, CopilotHttpServer  # noqa: E402
from cipherus.copilot.core import CopilotCore, build_copilot_from_config  # noqa: E402
from copilot_helpers import NOW, core_with_env, make_core, make_state_env  # noqa: E402


def full_state_and_core(tmp_path: Path, *, now: int = NOW) -> dict[str, Any]:
    state = make_state_env(tmp_path)
    core = core_with_env(tmp_path / "core", state, clock=lambda: now)
    return {"state": state, "core": core, "now": now}


def empty_core(tmp_path: Path, *, now: int = NOW) -> CopilotCore:
    return build_copilot_from_config(
        {"audit": {"db_path": str(tmp_path / "empty-core-audit.sqlite3"), "retention_days": 90}},
        clock=lambda: now,
    )


def start_server(core: CopilotCore, *, token: str | None = None) -> tuple[CopilotHttpServer, str]:
    server = CopilotHttpServer(CopilotAPI(core), port=0, token=token).start()
    return server, server.base_url


def seed_copilot_activity(base_url: str, state: dict[str, Any], *, now: int = NOW) -> dict[str, Any]:
    import requests

    session = requests.post(base_url + "/v1/copilot/sessions", json={}, timeout=5).json()["session_id"]
    address = "utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c"
    parsed = requests.post(
        base_url + "/v1/copilot/parse-intent",
        json={"session_id": session, "text": f"Pay 15 TAZ to {address} on zcash-testnet for invoice INV-UI-1042."},
        timeout=10,
    ).json()
    policy = requests.post(
        base_url + "/v1/copilot/explain/policy",
        json={"session_id": session, "decision_id": state["env"].decision_id}, timeout=10,
    ).json()
    invoice = requests.post(
        base_url + "/v1/copilot/explain/invoice",
        json={"session_id": session, "record_id": state["invoice_record_id"]}, timeout=10,
    ).json()
    return {"session_id": session, "parsed": parsed, "policy": policy, "invoice": invoice}
