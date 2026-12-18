#!/usr/bin/env python3
"""Publish one signed checkpoint through a configured remote trust-anchor provider (Milestone 010).

Deployment/operation automation only. It uses the explicit `provider` section of
a runtime config (type=http), requires the anchor signing seed via
CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE (never in config/output), verifies the
published checkpoint by reading it back with a pinned independent verifier, and
records public-only publication evidence. Does not claim external deployment.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.deployment_profile import resolve_verifier_config  # noqa: E402
from cipherus.independent_verifier import verify_remote  # noqa: E402
from cipherus.operational_config import (  # noqa: E402
    build_provider_from_spec,
    load_anchor_signing_key_from_env,
    load_json_config,
)
from cipherus.operational_config import _state_paths  # noqa: E402
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state  # noqa: E402
from cipherus.trust_checkpoint import checkpoint_summary  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Publish a checkpoint to a configured remote anchor and verify read-back")
    parser.add_argument("--runtime-config", required=True)
    parser.add_argument("--now", type=int)
    parser.add_argument("--dry-run", action="store_true", help="validate config/local integrity only; do not publish")
    args = parser.parse_args(argv)
    try:
        config = load_json_config(args.runtime_config)
        base = Path(args.runtime_config).resolve().parent
        provider_spec = config.get("provider") or {}
        if provider_spec.get("type") != "http":
            raise ValueError("runtime config provider.type must be 'http' for remote publication")
        if not args.dry_run and load_anchor_signing_key_from_env() is None:
            raise ValueError("CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE is required for remote publication")
        provider = build_provider_from_spec(provider_spec)
        paths = _state_paths(config)
        from cipherus.trust_anchor import verify_local_records

        records = verify_local_records({k: v for k, v in paths.items() if k != "keys"}, key_db=paths.get("keys"))
        if not records.get("valid"):
            raise ValueError("local record integrity verification failed; publication refused")
        if args.dry_run:
            print(json.dumps({
                "ok": True, "dry_run": True, "provider_health": provider.health().to_dict(),
                "local_record_integrity_valid": True, "published": False, "external_anchor_deployed": False,
                "secrets_included": False,
            }, indent=2, sort_keys=True))
            return 0
        snapshot = collect_local_state(policy_db=paths.get("policy"), key_db=paths.get("keys"), store_paths=paths)
        checkpoint = create_checkpoint_from_local_state(
            provider, snapshot, created_at=int(args.now), application_id=config.get("application_id", provider_spec.get("application_id", "cipherus")),
            network=config.get("network", provider_spec.get("network", "zcash-testnet")),
        )
        verifier_config = resolve_verifier_config(config, base)
        readback_verification = verify_remote(verifier_config, now=args.now) if verifier_config is not None else None
        ok = bool(readback_verification and readback_verification.get("outcome") == "VALID_INDEPENDENTLY_RETRIEVED_CHAIN")
        print(json.dumps({
            "ok": ok, "published": True, "checkpoint": checkpoint_summary(checkpoint),
            "independent_readback_verification": readback_verification,
            "external_anchor_deployed": False,
            "note": "Publication to a configured remote endpoint is not by itself proof of independently administered deployment.",
            "secrets_included": False,
        }, indent=2, sort_keys=True))
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({
            "ok": False, "error": {"code": getattr(exc, "code", type(exc).__name__), "message": str(getattr(exc, "message", str(exc)))[:400]},
            "secrets_included": False,
        }, indent=2, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
