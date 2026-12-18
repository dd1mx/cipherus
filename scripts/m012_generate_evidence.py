#!/usr/bin/env python3
"""Generate reproducible M012 Copilot evidence (provider status, deterministic evaluation, benchmarks)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from cipherus.copilot.bench import run_copilot_benchmarks  # noqa: E402
from cipherus.copilot.core import build_copilot_from_config  # noqa: E402
from cipherus.copilot.evaluation import run_copilot_evaluation  # noqa: E402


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
    with tempfile.TemporaryDirectory(prefix="cipherus-m012-status-") as temp:
        core = build_copilot_from_config(
            {"audit": {"db_path": str(Path(temp) / "audit.sqlite3"), "retention_days": 90}},
            clock=lambda: args.now,
        )
        status = core.status(now=args.now)
        metadata = core.metadata()
        _write(out / "copilot-provider-status-m012.json", {
            "schema": "cipherus-copilot-provider-status-m012-v1",
            "generated_at": args.now,
            "status": status,
            "metadata": metadata,
            "real_provider_configured": False,
            "real_provider_inference_status": status["real_inference_status"],
            "deterministic_cipherus_services_depend_on_provider": False,
            "secrets_included": False,
        })
    evaluation = run_copilot_evaluation(now=args.now)
    _write(out / "copilot-evaluation-m012.json", evaluation)
    benchmark = run_copilot_benchmarks(now=args.now)
    _write(out / "copilot-benchmark-m012.json", benchmark)
    print(json.dumps({
        "ok": True,
        "evidence_dir": str(out),
        "files": ["copilot-provider-status-m012.json", "copilot-evaluation-m012.json", "copilot-benchmark-m012.json"],
        "evaluation_all_cases_passed": evaluation["all_cases_passed"],
        "evaluation_dataset_size": evaluation["dataset_size"],
        "real_provider_configured": False,
        "real_provider_inference_status": status["real_inference_status"],
        "secrets_included": False,
    }, indent=2, sort_keys=True))
    return 0 if evaluation["all_cases_passed"] and benchmark["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
