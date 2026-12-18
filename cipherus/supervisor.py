"""Portable/Windows-compatible process supervisor for the hardened scheduler worker (Milestone 010).

Supports start, stop, restart, liveness/health status, graceful shutdown, crash
recovery with bounded restarts/backoff, and persistent structured state/logs.
A failed hardened startup (worker exit code 78) is recorded as a visible
startup incident and is NOT restarted automatically.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

EXIT_STARTUP_FAILURE = 78
_TERMINAL_STATES = ("startup_failed", "restart_budget_exhausted", "stopped")


class SupervisorError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _pid_alive(pid: int | None) -> bool:
    if not pid or type(pid) is not int or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return int(exit_code.value) == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _terminate_pid(pid: int) -> None:
    if not _pid_alive(pid):
        return
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass


@dataclass(frozen=True)
class SupervisorConfig:
    runtime_config: str
    state_dir: str
    max_restarts: int = 3
    restart_window_seconds: int = 300
    restart_backoff_seconds: float = 0.5
    stable_run_seconds: int = 60
    startup_wait_seconds: float = 5.0
    heartbeat_stale_seconds: int = 30
    stop_timeout_seconds: float = 10.0
    python_executable: str | None = None
    worker_module: str = "cipherus.scheduler_service"

    def validate(self) -> None:
        if not isinstance(self.runtime_config, str) or not self.runtime_config:
            raise SupervisorError("invalid_supervisor_config", "runtime_config path is required")
        if not isinstance(self.state_dir, str) or not self.state_dir:
            raise SupervisorError("invalid_supervisor_config", "state_dir path is required")
        for name in ("max_restarts", "restart_window_seconds", "stable_run_seconds", "heartbeat_stale_seconds"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise SupervisorError("invalid_supervisor_config", f"{name} must be a non-negative integer")
        for name in ("restart_backoff_seconds", "startup_wait_seconds", "stop_timeout_seconds"):
            value = getattr(self, name)
            if type(value) not in (int, float) or value < 0:
                raise SupervisorError("invalid_supervisor_config", f"{name} must be non-negative")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "SupervisorConfig":
        allowed = set(cls.__dataclass_fields__)
        unknown = set(data) - allowed
        if unknown:
            raise SupervisorError("invalid_supervisor_config", f"unknown supervisor config field(s): {sorted(unknown)}")
        config = cls(**dict(data))
        config.validate()
        return config

    @classmethod
    def from_file(cls, path: str | Path) -> "SupervisorConfig":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SupervisorError("invalid_supervisor_config", f"cannot read supervisor config: {type(exc).__name__}") from exc
        if not isinstance(data, Mapping):
            raise SupervisorError("invalid_supervisor_config", "supervisor config must be an object")
        config = cls.from_mapping(data)
        # Relative paths are resolved against the config file directory.
        base = Path(path).resolve().parent
        if not Path(config.runtime_config).is_absolute():
            object.__setattr__(config, "runtime_config", str((base / config.runtime_config).resolve()))
        if not Path(config.state_dir).is_absolute():
            object.__setattr__(config, "state_dir", str((base / config.state_dir).resolve()))
        return config

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProcessSupervisor:
    def __init__(self, config: SupervisorConfig | Mapping[str, Any], *, clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep):
        if isinstance(config, Mapping):
            config = SupervisorConfig.from_mapping(config)
        config.validate()
        self.config = config
        self.state_dir = Path(config.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "supervisor_state.json"
        self.worker_log = self.state_dir / "worker.log"
        self.worker_pid_file = self.state_dir / "worker.pid"
        self.heartbeat_file = self.state_dir / "heartbeat.json"
        self.stop_file = self.state_dir / "worker.stop"
        self._clock = clock
        self._sleep = sleep
        self._process: subprocess.Popen[Any] | None = None
        self._log_handle: Any = None

    def _now(self) -> int:
        return int(self._clock())

    def _default_state(self) -> dict[str, Any]:
        return {
            "state": "stopped", "pid": None, "total_startups": 0, "restart_timestamps": [],
            "next_restart_at": None, "last_exit_code": None, "last_error": None,
            "startup_failure": None, "last_started_at": None, "last_stopped_at": None,
            "stop_requested": False, "secrets_included": False,
        }

    def _load_state(self) -> dict[str, Any]:
        if self.state_file.exists():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    base = self._default_state()
                    base.update(data)
                    return base
            except (OSError, json.JSONDecodeError):
                pass
        return self._default_state()

    def _save_state(self, state: Mapping[str, Any]) -> None:
        tmp = self.state_file.with_name(self.state_file.name + f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(dict(state), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, self.state_file)

    def _log_event(self, event: str, **fields: Any) -> None:
        record = {"ts": self._now(), "component": "process_supervisor", "event": event, **fields}
        try:
            with self.worker_log.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _read_heartbeat(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.heartbeat_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def _worker_command(self) -> list[str]:
        python = self.config.python_executable or sys.executable
        return [
            python, "-m", self.config.worker_module,
            "--runtime-config", self.config.runtime_config,
            "--stop-file", str(self.stop_file),
            "--heartbeat-file", str(self.heartbeat_file),
            "--pid-file", str(self.worker_pid_file),
            "--log-file", str(self.worker_log),
        ]

    def _spawn_worker(self, state: dict[str, Any], *, is_restart: bool) -> dict[str, Any]:
        now = self._now()
        if self.stop_file.exists():
            try:
                self.stop_file.unlink()
            except OSError:
                pass
        self._worker_command_missing = None
        project_root = str(Path(__file__).resolve().parents[1])
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        try:
            self.worker_log.parent.mkdir(parents=True, exist_ok=True)
            self._log_handle = self.worker_log.open("a", encoding="utf-8")
            self._process = subprocess.Popen(
                self._worker_command(), cwd=project_root, env=env,
                stdout=self._log_handle, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            )
        except Exception as exc:  # noqa: BLE001
            state["state"] = "restart_budget_exhausted" if is_restart else "startup_failed"
            state["last_error"] = f"worker_spawn_failed:{type(exc).__name__}"
            state["startup_failure"] = {"code": "worker_spawn_failed", "detail": type(exc).__name__, "at": now}
            self._save_state(state)
            self._log_event("worker_spawn_failed", error=state["last_error"])
            return state
        pid = self._process.pid
        state["state"] = "running"
        state["pid"] = pid
        state["last_started_at"] = now
        state["stop_requested"] = False
        state["next_restart_at"] = None
        state["total_startups"] = int(state.get("total_startups") or 0) + 1
        if is_restart:
            state["restart_timestamps"] = list(state.get("restart_timestamps") or []) + [now]
        self._save_state(state)
        self._log_event("worker_restarted" if is_restart else "worker_started", pid=pid, restart=is_restart)
        # Give the worker a bounded startup window and observe immediate startup failure.
        # On Windows a venv python.exe launcher may spawn the real Python process with a
        # different PID; trust the heartbeat PID only after confirming it is alive.
        deadline = time.monotonic() + float(self.config.startup_wait_seconds)
        while time.monotonic() < deadline:
            rc = self._process.poll()
            if rc is not None:
                return self._handle_exit(state, rc)
            hb = self._read_heartbeat()
            if hb and hb.get("status") == "running" and type(hb.get("pid")) is int and _pid_alive(int(hb["pid"])):
                worker_pid = int(hb["pid"])
                if worker_pid != pid:
                    pid = worker_pid
                    state["pid"] = pid
                    self._save_state(state)
                    self._log_event("worker_pid_resolved", launcher_pid=self._process.pid if self._process is not None else None, worker_pid=pid)
                break
            time.sleep(0.05)
        rc = self._process.poll()
        if rc is not None:
            return self._handle_exit(state, rc)
        self._log_event("worker_ready", pid=state.get("pid"))
        return state

    def _handle_exit(self, state: dict[str, Any], exit_code: int) -> dict[str, Any]:
        now = self._now()
        pid = state.get("pid")
        heartbeat = self._read_heartbeat()
        if heartbeat and heartbeat.get("pid") == pid and heartbeat.get("status") == "startup_failed":
            exit_code = EXIT_STARTUP_FAILURE
        self._log_handle_close()
        self._process = None
        state["pid"] = None
        state["last_exit_code"] = int(exit_code)
        if exit_code == EXIT_STARTUP_FAILURE:
            failure = {
                "code": (heartbeat or {}).get("error_code") or "hardened_startup_failure",
                "exit_code": EXIT_STARTUP_FAILURE,
                "at": now,
                "note": "Hardened startup failed; supervisor will not restart the worker automatically. Fix configuration and perform an explicit restart.",
            }
            state["state"] = "startup_failed"
            state["startup_failure"] = failure
            state["last_error"] = failure["code"]
            state["next_restart_at"] = None
            self._save_state(state)
            self._log_event("startup_failed", code=failure["code"], exit_code=EXIT_STARTUP_FAILURE)
            return state
        if state.get("stop_requested"):
            state["state"] = "stopped"
            state["last_stopped_at"] = now
            state["next_restart_at"] = None
            self._save_state(state)
            self._log_event("worker_stopped", exit_code=int(exit_code))
            return state
        # Unexpected exit/crash: bounded restart with exponential backoff.
        timestamps = [int(ts) for ts in (state.get("restart_timestamps") or []) if type(ts) is int and int(ts) >= now - self.config.restart_window_seconds]
        state["restart_timestamps"] = timestamps
        if len(timestamps) >= self.config.max_restarts:
            state["state"] = "restart_budget_exhausted"
            state["last_error"] = "restart_budget_exhausted"
            state["next_restart_at"] = None
            self._save_state(state)
            self._log_event("restart_budget_exhausted", restarts=len(timestamps), window_seconds=self.config.restart_window_seconds)
            return state
        attempt = len(timestamps) + 1
        delay = float(self.config.restart_backoff_seconds) * (2 ** (attempt - 1))
        state["state"] = "restart_scheduled"
        state["next_restart_at"] = int(now + delay)
        state["last_error"] = f"worker_exited:{int(exit_code)}"
        self._save_state(state)
        self._log_event("worker_exited_unexpectedly", exit_code=int(exit_code), attempt=attempt, next_restart_at=state["next_restart_at"])
        return state

    def _log_handle_close(self) -> None:
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None

    def start(self, *, force: bool = False) -> dict[str, Any]:
        state = self._load_state()
        pid = state.get("pid")
        if state.get("state") == "startup_failed" and not force:
            return self.status()
        if pid and _pid_alive(int(pid)):
            return self.status()
        state["startup_failure"] = None if force else state.get("startup_failure")
        state["stop_requested"] = False
        state["last_error"] = None
        self._save_state(state)
        self._spawn_worker(state, is_restart=False)
        return self.status()

    def stop(self, *, timeout: float | None = None) -> dict[str, Any]:
        state = self._load_state()
        pid = state.get("pid")
        wait_seconds = float(self.config.stop_timeout_seconds if timeout is None else timeout)
        if not pid or not _pid_alive(int(pid)):
            state["state"] = "stopped"
            state["pid"] = None
            state["stop_requested"] = True
            state["last_stopped_at"] = self._now()
            state["next_restart_at"] = None
            self._save_state(state)
            self._log_handle_close()
            self._process = None
            self._log_event("already_stopped")
            return self.status()
        state["stop_requested"] = True
        self._save_state(state)
        try:
            self.stop_file.write_text(str(self._now()), encoding="utf-8")
        except OSError as exc:
            raise SupervisorError("stop_file_write_failed", "cannot write worker stop file") from exc
        self._log_event("stop_requested", pid=int(pid))
        deadline = time.monotonic() + wait_seconds
        rc = None
        while time.monotonic() < deadline:
            if self._process is not None:
                rc = self._process.poll()
            if not _pid_alive(int(pid)):
                break
            time.sleep(0.05)
        if self._process is not None:
            rc = self._process.poll()
        if _pid_alive(int(pid)):
            self._log_event("graceful_stop_timeout", pid=int(pid), forced=True)
            _terminate_pid(int(pid))
            kill_deadline = time.monotonic() + 5.0
            while time.monotonic() < kill_deadline and _pid_alive(int(pid)):
                time.sleep(0.05)
        self._log_handle_close()
        self._process = None
        state = self._load_state()
        state["pid"] = None
        state["state"] = "stopped"
        state["stop_requested"] = True
        state["last_stopped_at"] = self._now()
        state["next_restart_at"] = None
        if rc is not None:
            state["last_exit_code"] = int(rc)
        self._save_state(state)
        self._log_event("worker_stopped_gracefully", pid=int(pid))
        return self.status()

    def restart(self, *, force: bool = True) -> dict[str, Any]:
        self.stop()
        state = self._load_state()
        state["state"] = "stopped"
        state["stop_requested"] = False
        state["startup_failure"] = None
        state["restart_timestamps"] = []
        state["next_restart_at"] = None
        self._save_state(state)
        return self.start(force=force)

    def tick(self) -> dict[str, Any]:
        """One supervision cycle: detect exit, apply bounded restart/backoff or terminal incident."""
        state = self._load_state()
        pid = state.get("pid")
        now = self._now()
        if pid and _pid_alive(int(pid)):
            return self.status()
        if state.get("state") in ("startup_failed", "restart_budget_exhausted", "stopped"):
            return self.status()
        if state.get("state") == "restart_scheduled":
            if state.get("next_restart_at") is not None and now < int(state["next_restart_at"]):
                return self.status()
            timestamps = [int(ts) for ts in (state.get("restart_timestamps") or []) if type(ts) is int and int(ts) >= now - self.config.restart_window_seconds]
            state["restart_timestamps"] = timestamps
            if len(timestamps) >= self.config.max_restarts:
                state["state"] = "restart_budget_exhausted"
                state["last_error"] = "restart_budget_exhausted"
                state["next_restart_at"] = None
                self._save_state(state)
                self._log_event("restart_budget_exhausted", restarts=len(timestamps), window_seconds=self.config.restart_window_seconds)
                return self.status()
            self._spawn_worker(state, is_restart=True)
            return self.status()
        if pid and not _pid_alive(int(pid)):
            # A previously running worker disappeared (possibly from another supervisor process).
            rc = None
            if self._process is not None:
                rc = self._process.poll()
            if rc is None:
                heartbeat = self._read_heartbeat()
                rc = EXIT_STARTUP_FAILURE if heartbeat and heartbeat.get("status") == "startup_failed" else int(state.get("last_exit_code") or 1)
            self._handle_exit(state, int(rc))
            return self.status()
        if state.get("state") == "running" and not pid:
            state["state"] = "stopped"
            self._save_state(state)
        return self.status()

    def status(self) -> dict[str, Any]:
        state = self._load_state()
        pid = state.get("pid")
        alive = bool(pid and _pid_alive(int(pid)))
        heartbeat = self._read_heartbeat()
        now = self._now()
        heartbeat_matches = bool(heartbeat and pid and heartbeat.get("pid") == pid)
        heartbeat_age = None
        heartbeat_stale = False
        if heartbeat_matches and isinstance(heartbeat.get("last_cycle_at"), int):
            heartbeat_age = max(0, now - int(heartbeat["last_cycle_at"]))
            heartbeat_stale = heartbeat_age > self.config.heartbeat_stale_seconds
        effective_state = state.get("state")
        if alive and effective_state in ("running", "restart_scheduled"):
            effective_state = "running"
        elif not alive and effective_state == "running":
            effective_state = "not_running"
        recent_events: list[dict[str, Any]] = []
        try:
            with self.worker_log.open("r", encoding="utf-8") as handle:
                lines = handle.readlines()[-20:]
            for line in lines:
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        recent_events.append(item)
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass
        return {
            "ok": alive and not heartbeat_stale and effective_state == "running",
            "checked_at": now,
            "state": effective_state,
            "process_liveness": {"pid": pid, "alive": alive},
            "pid": pid,
            "total_startups": int(state.get("total_startups") or 0),
            "restarts_in_window": len([ts for ts in (state.get("restart_timestamps") or []) if type(ts) is int and int(ts) >= now - self.config.restart_window_seconds]),
            "max_restarts": self.config.max_restarts,
            "next_restart_at": state.get("next_restart_at"),
            "last_exit_code": state.get("last_exit_code"),
            "last_error": state.get("last_error"),
            "startup_failure": state.get("startup_failure"),
            "last_started_at": state.get("last_started_at"),
            "last_stopped_at": state.get("last_stopped_at"),
            "heartbeat": heartbeat,
            "heartbeat_age_seconds": heartbeat_age,
            "heartbeat_stale": heartbeat_stale,
            "worker_log": str(self.worker_log),
            "recent_events": recent_events[-8:],
            "secrets_included": False,
        }

    def run_forever(self, poll_seconds: float = 1.0, max_iterations: int | None = None) -> dict[str, Any]:
        iterations = 0
        while True:
            status = self.tick()
            if status["state"] in ("startup_failed", "restart_budget_exhausted", "stopped"):
                return status
            iterations += 1
            if max_iterations is not None and iterations >= max_iterations:
                return self.status()
            self._sleep(poll_seconds)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="CIPHERUS process supervisor for the hardened scheduler")
    parser.add_argument("--config", required=True, help="supervisor JSON config")
    parser.add_argument("action", choices=("start", "stop", "restart", "status", "run"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    try:
        supervisor = ProcessSupervisor(SupervisorConfig.from_file(args.config))
        if args.action == "start":
            result = supervisor.start(force=args.force)
        elif args.action == "stop":
            result = supervisor.stop()
        elif args.action == "restart":
            result = supervisor.restart(force=True)
        elif args.action == "status":
            result = supervisor.status()
        else:
            result = supervisor.run_forever()
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.action in ("status",):
            return 0 if result.get("ok") else 1
        return 0 if result.get("state") in ("running", "stopped") else 1
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": {"code": getattr(exc, "code", type(exc).__name__), "message": str(getattr(exc, "message", str(exc)))}}, indent=2, sort_keys=True))
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
