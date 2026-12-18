#!/usr/bin/env python3
"""Standalone read-only independent trust-checkpoint verifier (Milestone 010).

Does not open CIPHERUS application databases or start the hardened runtime. Uses
only pinned configuration (public key, provider/application/network/anchor
identity) and read-only HTTP access or a portable offline bundle.

Exit codes: 0 valid, 2 remote unavailable, 3 incomplete history, 4 rollback,
5 invalid signature/chain/conflict, 6 identity/network mismatch, 7 stale,
8 invalid config/bundle.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.independent_verifier import (  # noqa: E402
    PinnedVerifierConfig,
    verify_offline_bundle,
    verify_remote,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CIPHERUS independent read-only checkpoint verifier")
    parser.add_argument("--config", required=True, help="pinned verifier JSON config")
    parser.add_argument("--bundle", help="offline exported checkpoint bundle JSON (no network access)")
    parser.add_argument("--pinned-state", help="previous pinned high-water state JSON for rollback/replacement detection")
    parser.add_argument("--now", type=int)
    args = parser.parse_args(argv)
    try:
        config = PinnedVerifierConfig.from_file(args.config)
        pinned = None
        if args.pinned_state:
            pinned = json.loads(Path(args.pinned_state).read_text(encoding="utf-8"))
            if not isinstance(pinned, dict):
                raise ValueError("pinned state must be an object")
        if args.bundle:
            bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
            result = verify_offline_bundle(config, bundle, now=args.now, pinned_state=pinned)
        else:
            result = verify_remote(config, now=args.now, pinned_state=pinned)
        print(json.dumps(result, indent=2, sort_keys=True))
        return int(result.get("exit_code", 1))
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({
            "ok": False, "outcome": "INVALID_VERIFIER_CONFIG", "exit_code": 8,
            "message": str(getattr(exc, "message", str(exc)))[:300], "secrets_included": False,
        }, indent=2, sort_keys=True))
        return 8


if __name__ == "__main__":
    raise SystemExit(main())
