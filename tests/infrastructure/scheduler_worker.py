"""Top-level multiprocessing worker for concurrent checkpoint scheduler process tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def run_scheduler_worker(config: dict) -> None:
    from cipherus.checkpoint_scheduler import CheckpointScheduler, SchedulerConfig
    from cipherus.local_anchor_provider import LocalAnchorProvider
    from cipherus.trust_anchor import collect_local_state, verify_local_records

    anchor_dir = Path(config["anchor_dir"])
    state_paths = {name: Path(path) for name, path in config["state_paths"].items()}
    existing = {name: path for name, path in state_paths.items() if path.exists()}
    key_path = Path(config["key_db"]) if config.get("key_db") else None
    now = int(config["now"])
    provider = LocalAnchorProvider(
        anchor_dir, application_id=config["application_id"], network=config["network"],
        anchor_id=config["anchor_id"], private_key=bytes.fromhex(config["private_key_hex"]),
        clock=lambda: now,
    )
    scheduler = CheckpointScheduler(
        provider=provider,
        state_provider=lambda: collect_local_state(policy_db=state_paths.get("policy"), key_db=key_path, store_paths=state_paths),
        state_db_path=Path(config["state_db"]),
        config=SchedulerConfig(
            interval_seconds=1, retry_base_seconds=1, retry_max_seconds=2, lock_lease_seconds=30,
            max_checkpoint_age_seconds=3600, max_time_since_publication_seconds=3600,
            max_verification_age_seconds=3600, max_consecutive_publication_failures=3,
        ),
        application_id=config["application_id"], network=config["network"],
        record_verifier=lambda: verify_local_records(existing, key_db=key_path),
        clock=lambda: now, sleep=lambda _s: None, owner_id=config.get("owner_id"),
    )
    result = scheduler.run_once(now=now, force=True)
    print(json.dumps({"ok": result.get("ok"), "published": result.get("published"), "skipped": result.get("skipped"), "error": result.get("error"), "sequence": (result.get("checkpoint") or {}).get("sequence")}))
    sys.stdout.flush()
