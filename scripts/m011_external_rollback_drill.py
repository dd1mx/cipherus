#!/usr/bin/env python3
"""M011 real external-anchor rollback/recovery drill automation.

BLOCKED in this environment because no independent external anchor is deployed.
This script is the operator tool for when one exists:

* requires a runtime config with provider.type=http and a non-loopback base_url;
* requires a pinned verifier config with a non-loopback provider_url and read-only token;
* requires explicit `--confirm-external` acknowledging the provider is real and authorized;
* refuses loopback/local endpoints (use tests/infrastructure/m010_helpers.py for simulation);
* uses disposable temporary SQLite state only; never mainnet; never wallet secrets;
* performs rollback/recovery exercise through the real configured provider, verifies the full
  checkpoint chain independently with the pinned verifier, and publishes/verifies a recovery checkpoint.

It will not claim success unless all steps pass and independent pinned verification succeeds.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from cipherus.deployment_profile import resolve_verifier_config  # noqa: E402
from cipherus.independent_verifier import PinnedVerifierConfig, verify_remote  # noqa: E402
from cipherus.operational_config import build_provider_from_spec, load_anchor_signing_key_from_env, load_json_config  # noqa: E402
from infrastructure.m010_helpers import run_rollback_exercise  # noqa: E402


def _is_loopback(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="M011 real external-anchor rollback/recovery drill")
    parser.add_argument("--runtime-config", required=True, help="hardened runtime config with real HTTP provider")
    parser.add_argument("--verifier-config", required=True, help="pinned independent verifier config (read-only token)")
    parser.add_argument("--out", required=True, help="output evidence JSON path")
    parser.add_argument("--now", type=int)
    parser.add_argument("--confirm-external", action="store_true", help="confirm provider is genuinely external/authorized and drill is authorized")
    args = parser.parse_args(argv)
    out = Path(args.out)
    try:
        expected_public = None
        runtime_config = load_json_config(args.runtime_config)
        provider_spec = runtime_config.get("provider") or {}
        if provider_spec.get("type") != "http":
            raise ValueError("runtime config provider.type must be 'http' for an external anchor drill")
        base_url = str(provider_spec.get("base_url") or "")
        if not base_url or _is_loopback(base_url):
            raise ValueError("external_anchor_required: loopback/local endpoint is not an independent trust anchor")
        verifier_config = PinnedVerifierConfig.from_file(args.verifier_config)
        if _is_loopback(verifier_config.provider_url):
            raise ValueError("external_anchor_required: verifier provider_url is loopback/local")
        if not args.confirm_external:
            raise ValueError("explicit --confirm-external authorization is required for external drill")
        if load_anchor_signing_key_from_env() is None:
            raise ValueError("CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE is required for checkpoint publication")
        provider = build_provider_from_spec(provider_spec)
        initial_verification = verify_remote(verifier_config, now=args.now)
        if initial_verification.get("outcome") not in ("VALID_INDEPENDENTLY_RETRIEVED_CHAIN", "INCOMPLETE_HISTORY"):
            raise ValueError(f"pinned verifier precheck failed: {initial_verification.get('outcome')}")
        now = int(args.now if args.now is not None else time.time())
        with tempfile.TemporaryDirectory(prefix="cipherus-m011-external-drill-") as temp:
            exercise = run_rollback_exercise(
                Path(temp) / "external-drill", now=now, provider=provider,
                infrastructure_label=f"external_http_anchor_provider:{provider.provider_identity().get('provider_identity')}",
                include_recovery_checkpoint=True,
            )
        final_verification = verify_remote(verifier_config, now=int(time.time()))
        independent_ok = final_verification.get("outcome") == "VALID_INDEPENDENTLY_RETRIEVED_CHAIN"
        steps = {step["step"]: step for step in exercise["steps"]}
        passed = bool(exercise["ok"] and independent_ok and exercise.get("recovery_checkpoint", {}).get("post_verification_outcome") == "TRUSTED")
        evidence = {
            "evidence_schema": "cipherus-external-rollback-drill-evidence-m011-v1",
            "generated_at": int(time.time()),
            "milestone": "M011",
            "status": "COMPLETED" if passed else "FAILED",
            "drill_completed": passed,
            "external_provider_used": True,
            "external_anchor_deployed": passed,
            "external_rollback_drill_passed": passed,
            "provider_identity": provider.provider_identity(),
            "initial_checkpoint": exercise.get("initial_checkpoint"),
            "later_checkpoint": exercise.get("later_checkpoint"),
            "backup_manifest_sha256": exercise.get("backup_manifest_sha256"),
            "restored_local_checkpoint_sequence": exercise.get("restored_local_checkpoint_sequence"),
            "independent_external_checkpoint": final_verification.get("latest_confirmed_checkpoint"),
            "initial_independent_verification": initial_verification,
            "final_independent_verification": final_verification,
            "detection_result": {"step4_startup": steps[4], "step5_comparison": steps[5], "step6_rollback": steps[6]},
            "trust_gate_result": {"step7_quarantine": steps[7], "step8_blocking": steps[8]},
            "recovery_authorization_evidence": steps[9],
            "recovery_checkpoint": exercise.get("recovery_checkpoint"),
            "final_checkpoint": exercise.get("recovery_checkpoint") or exercise.get("later_checkpoint"),
            "final_hardened_deployment_status": {"old_backup_startup": "FAILED_CLOSED", "post_recovery_verification": (exercise.get("recovery_checkpoint") or {}).get("post_verification_outcome")},
            "steps": exercise["steps"],
            "no_automatic_payment_rebroadcast": True,
            "mainnet_used": False,
            "note": "Real external-provider drill result. Only produced with non-loopback pinned provider + explicit confirmation.",
            "secrets_included": False,
        }
    except Exception as exc:  # noqa: BLE001
        evidence = {
            "evidence_schema": "cipherus-external-rollback-drill-evidence-m011-v1",
            "generated_at": int(time.time()), "milestone": "M011",
            "status": "BLOCKED", "drill_completed": False, "external_provider_used": False,
            "external_anchor_deployed": False, "external_rollback_drill_passed": False,
            "blocked_reason": str(getattr(exc, "message", str(exc)))[:500],
            "note": "Drill was not executed against a real external provider; no completion is claimed.",
            "secrets_included": False,
        }
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(evidence, indent=2, sort_keys=True))
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, out)
    print(json.dumps({k: evidence[k] for k in ("status", "drill_completed", "external_provider_used", "external_anchor_deployed", "external_rollback_drill_passed", "secrets_included")}, indent=2, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
