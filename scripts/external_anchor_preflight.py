#!/usr/bin/env python3
"""Deployment preflight for an independently administered remote trust anchor (Milestone 010).

This script does NOT deploy or mutate anything. It validates pinned verifier
configuration, checks read-only remote identity/health/checkpoint history with
the independent verifier, and reports readiness. `external_anchor_deployed` is
always false here: deployment must be attested separately with real
infrastructure evidence (see docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.independent_verifier import PinnedVerifierConfig, verify_remote  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only preflight for a remote trust anchor deployment")
    parser.add_argument("--verifier-config", required=True)
    parser.add_argument("--pinned-state")
    parser.add_argument("--now", type=int)
    args = parser.parse_args(argv)
    try:
        config = PinnedVerifierConfig.from_file(args.verifier_config)
        pinned = json.loads(Path(args.pinned_state).read_text(encoding="utf-8")) if args.pinned_state else None
        result = verify_remote(config, now=args.now, pinned_state=pinned)
        ready = bool(result.get("ok"))
        payload = {
            "preflight_ok": ready,
            "outcome": result.get("outcome"),
            "remote_anchor_readable": bool(result.get("valid_independently_retrieved_chain")),
            "latest_confirmed_checkpoint": result.get("latest_confirmed_checkpoint"),
            "checkpoint_count": result.get("checkpoint_count"),
            "pinned_config": result.get("pinned_config"),
            "verification": result,
            "deployment_status": "NOT_DEPLOYED_BY_PREFLIGHT",
            "external_anchor_deployed": False,
            "note": "Preflight is read-only and does not deploy infrastructure or establish administrative independence; record real deployment evidence separately.",
            "secrets_included": False,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if ready else int(result.get("exit_code", 1))
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({
            "preflight_ok": False, "outcome": "INVALID_VERIFIER_CONFIG", "exit_code": 8,
            "message": str(getattr(exc, "message", str(exc)))[:300], "secrets_included": False,
        }, indent=2, sort_keys=True))
        return 8


if __name__ == "__main__":
    raise SystemExit(main())
