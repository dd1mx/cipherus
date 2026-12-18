"""Long-running hardened scheduler worker process (Milestone 010).

Run as a child of ``ProcessSupervisor`` or directly under a portable process
manager / Windows scheduled task. Startup performs hardened trust verification;
a failure exits with code 78 (EX_CONFIG) and is reported as a visible startup
incident. The worker never publishes if local state is quarantined, inconsistent
or untrusted (CheckpointScheduler enforces this).
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_STARTUP_FAILURE = 78


def _append_log(path: Path | None, event: str, **fields: Any) -> None:
    record = {"ts": int(time.time()), "component": "scheduler_service", "event": event, **fields}
    line = json.dumps(record, sort_keys=True, ensure_ascii=False)
    if path is not None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass
    print(line, flush=True)


def _write_json_atomic(path: Path | None, payload: dict[str, Any]) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def run_service(
    runtime_config: str,
    *,
    stop_file: str | None = None,
    heartbeat_file: str | None = None,
    pid_file: str | None = None,
    log_file: str | None = None,
    max_cycles: int | None = None,
    loop_sleep_seconds: float = 0.5,
) -> int:
    from .operational_config import build_runtime_from_config, load_json_config
    from .security_runtime import PROFILE_SECURITY_HARDENED

    stop_path = Path(stop_file) if stop_file else None
    heartbeat_path = Path(heartbeat_file) if heartbeat_file else None
    pid_path = Path(pid_file) if pid_file else None
    log_path = Path(log_file) if log_file else None
    if pid_path is not None:
        try:
            pid_path.parent.mkdir(parents=True, exist_ok=True)
            pid_path.write_text(str(os.getpid()), encoding="utf-8")
        except OSError:
            pass
    _append_log(log_path, "startup_begin", pid=os.getpid(), runtime_config_basename=Path(runtime_config).name)
    runtime = None
    try:
        config = load_json_config(runtime_config)
        runtime = build_runtime_from_config(config, activate=True)
        if runtime.profile != PROFILE_SECURITY_HARDENED:
            from .security_runtime import SecurityProfileError

            raise SecurityProfileError("hardened_profile_required", "scheduler service refuses to run without security_hardened profile")
        scheduler = runtime.scheduler
        if scheduler is None:
            from .security_runtime import SecurityProfileError

            raise SecurityProfileError("scheduler_required", "runtime config has no scheduler instance configured")
        interval = max(1, int(scheduler.config.interval_seconds))
        _append_log(log_path, "startup_ready", pid=os.getpid(), profile=runtime.profile, interval_seconds=interval)
        _write_json_atomic(heartbeat_path, {"pid": os.getpid(), "status": "running", "started_at": int(time.time()), "last_cycle_at": None})
    except Exception as exc:  # noqa: BLE001 - hardened startup failure must be visible and non-retryable
        code = getattr(exc, "code", type(exc).__name__)
        message = str(getattr(exc, "message", str(exc)))[:500]
        _append_log(log_path, "startup_failed", pid=os.getpid(), code=str(code), message=message)
        _write_json_atomic(heartbeat_path, {"pid": os.getpid(), "status": "startup_failed", "error_code": str(code), "failed_at": int(time.time())})
        if runtime is not None:
            try:
                runtime.shutdown()
            except Exception:  # noqa: BLE001
                pass
        return EXIT_STARTUP_FAILURE

    stop_requested = {"flag": False}

    def _handle_signal(signum: int, _frame: Any) -> None:
        stop_requested["flag"] = True

    for signal_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, signal_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    cycles = 0
    exit_code = EXIT_OK
    try:
        while True:
            if stop_requested["flag"] or (stop_path is not None and stop_path.exists()):
                break
            try:
                result = runtime.scheduler.run_once()
                cycle_error = result.get("error") if isinstance(result, dict) else None
                _write_json_atomic(heartbeat_path, {
                    "pid": os.getpid(), "status": "running", "last_cycle_at": int(time.time()),
                    "last_ok": bool(result.get("ok")), "last_published": bool(result.get("published")),
                    "last_skipped": result.get("skipped"), "last_error_code": (cycle_error or {}).get("code") if isinstance(cycle_error, dict) else None,
                    "consecutive_failures": result.get("consecutive_failures"),
                    "trust_state": runtime.manager.state() if runtime.manager is not None else None,
                })
                _append_log(
                    log_path, "cycle_complete", pid=os.getpid(), ok=bool(result.get("ok")),
                    published=bool(result.get("published")), skipped=result.get("skipped"),
                    error_code=(cycle_error or {}).get("code") if isinstance(cycle_error, dict) else None,
                )
                if isinstance(cycle_error, dict) and cycle_error.get("code") == "hardened_scheduler_untrusted":
                    exit_code = EXIT_STARTUP_FAILURE
                    break
            except Exception as exc:  # noqa: BLE001 - keep process alive; scheduler state/incident records failure
                _append_log(log_path, "cycle_exception", pid=os.getpid(), code=getattr(exc, "code", type(exc).__name__))
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            wait_until = time.monotonic() + float(interval)
            while time.monotonic() < wait_until:
                if stop_requested["flag"] or (stop_path is not None and stop_path.exists()):
                    break
                time.sleep(min(0.1, max(0.01, wait_until - time.monotonic())))
        _append_log(log_path, "graceful_shutdown", pid=os.getpid())
        _write_json_atomic(heartbeat_path, {"pid": os.getpid(), "status": "stopped", "stopped_at": int(time.time())})
    finally:
        if runtime is not None:
            try:
                runtime.shutdown()
            except Exception:  # noqa: BLE001
                pass
        if pid_path is not None:
            try:
                if pid_path.exists() and pid_path.read_text(encoding="utf-8").strip() == str(os.getpid()):
                    pid_path.unlink()
            except OSError:
                pass
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CIPHERUS hardened checkpoint scheduler service")
    parser.add_argument("--runtime-config", required=True)
    parser.add_argument("--stop-file")
    parser.add_argument("--heartbeat-file")
    parser.add_argument("--pid-file")
    parser.add_argument("--log-file")
    parser.add_argument("--max-cycles", type=int)
    args = parser.parse_args(argv)
    return run_service(
        args.runtime_config, stop_file=args.stop_file, heartbeat_file=args.heartbeat_file,
        pid_file=args.pid_file, log_file=args.log_file, max_cycles=args.max_cycles,
    )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
