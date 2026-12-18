#!/usr/bin/env python3
"""Generate reproducible M012.1 evidence (provider status, evaluation, benchmark/comparison, security checks).

No real provider credentials or local inference runtime are required/used. Evidence explicitly
labels deterministic mock/loopback-stub results and BLOCKED real/local inference.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cipherus.copilot.bench_m012_1 import run_m012_1_benchmarks  # noqa: E402
from cipherus.copilot.core import build_copilot_from_config  # noqa: E402
from cipherus.copilot.evaluation_m012_1 import run_m012_1_evaluation  # noqa: E402
from cipherus.copilot.security_suite import run_security_suite  # noqa: E402


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    parser.add_argument("--now", type=int, default=1800000000)
    args = parser.parse_args(argv)
    out = Path(args.evidence_dir)
    with tempfile.TemporaryDirectory(prefix="cipherus-m0121-status-") as temp:
        core = build_copilot_from_config(
            {"audit": {"db_path": str(Path(temp) / "audit.sqlite3"), "retention_days": 90}},
            clock=lambda: args.now,
        )
        status = core.status(now=args.now)
        metadata = core.metadata()
        provider_status = {
            "schema": "cipherus-copilot-provider-status-m012-1-v1",
            "generated_at": args.now,
            "status": status,
            "metadata": metadata,
            "configured_providers": [
                {
                    "provider_id": item["provider_id"],
                    "provider_class": item["provider_class"],
                    "configured_provider_class": item["configured_provider_class"],
                    "in_routing_order": item["in_routing_order"],
                    "available": item["health"]["available"],
                    "provider_type": item["capabilities"]["provider_type"],
                    "local": item["capabilities"]["local"],
                    "real_inference": item["capabilities"]["real_inference"],
                }
                for item in status["providers"]
            ],
            "real_provider_configured": False,
            "local_provider_configured": False,
            "real_provider_inference_status": status["real_inference_status"],
            "local_inference_status": "BLOCKED_NO_LOCAL_INFERENCE_RUNTIME_CONFIGURED",
            "real_inference_tested": False,
            "local_inference_tested": False,
            "deterministic_cipherus_services_depend_on_provider": False,
            "secrets_included": False,
        }
        _write(out / "copilot-provider-status-m012-1.json", provider_status)

    evaluation = run_m012_1_evaluation(now=args.now)
    _write(out / "copilot-evaluation-m012-1.json", evaluation)

    benchmark = run_m012_1_benchmarks(now=args.now)
    _write(out / "copilot-benchmark-m012-1.json", benchmark)

    security = run_security_suite(now=args.now)
    _write(out / "copilot-security-tests-m012-1.json", security)

    print(json.dumps({
        "ok": True,
        "evidence_dir": str(out),
        "files": [
            "copilot-provider-status-m012-1.json", "copilot-evaluation-m012-1.json",
            "copilot-benchmark-m012-1.json", "copilot-security-tests-m012-1.json",
        ],
        "evaluation_all_cases_passed": evaluation["all_cases_passed"],
        "evaluation_dataset_size": evaluation["dataset_size"],
        "evaluation_provider_class": evaluation["provider"]["provider_class"],
        "security_all_passed": security["all_passed"],
        "real_inference_tested": False,
        "local_inference_tested": False,
        "real_inference_status": provider_status["real_provider_inference_status"],
        "local_inference_status": provider_status["local_inference_status"],
        "secrets_included": False,
    }, indent=2, sort_keys=True))
    return 0 if evaluation["all_cases_passed"] and benchmark["ok"] and security["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
