"""Read-only local inference runtime availability probe (M012.1).

This module only checks presence/availability; it never installs, downloads, starts
or configures a runtime, never reads local databases/model weights or credential
values, and never contacts non-loopback hosts. Environment variables are inspected
by name only (presence), never by value.
"""

from __future__ import annotations

import os
import shutil
import socket
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

KNOWN_RUNTIME_TOOLS = ("ollama", "llama-cli", "llama-server", "lmstudio", "lms", "vllm", "localai")
KNOWN_PROVIDER_ENV_NAMES = (
    "OPENAI_API_KEY", "OPENAI_BASE_URL", "AZURE_OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY", "COHERE_API_KEY",
    "GROQ_API_KEY", "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "HUGGINGFACE_API_KEY",
    "HF_TOKEN", "CIPHERUS_COPILOT_API_KEY", "CIPHERUS_COPILOT_BASE_URL",
    "OLLAMA_HOST", "LMSTUDIO_HOST",
)
DEFAULT_LOOPBACK_PORTS = (11434, 1234, 8080, 8000, 5000, 3000)


def _common_runtime_dirs(home: Path | None = None, env: Mapping[str, str] | None = None) -> list[Path]:
    env = os.environ if env is None else env
    home = Path.home() if home is None else home
    local_app_data = Path(env.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
    dirs = [
        home / ".ollama",
        home / ".lmstudio",
        home / ".cache" / "lm-studio",
        local_app_data / "Programs" / "Ollama",
        local_app_data / "LM-Studio",
    ]
    return dirs


def probe_local_inference_runtimes(
    *,
    now: int | None = None,
    which: Callable[[str], str | None] = shutil.which,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    ports: Iterable[int] = DEFAULT_LOOPBACK_PORTS,
    port_timeout: float = 0.03,
    connect: Callable[[tuple[str, int], float], Any] | None = None,
) -> dict[str, Any]:
    """Return an availability snapshot without modifying the host.

    ``connect`` is injectable for tests; default uses a short-timeout TCP connect
    to 127.0.0.1 only. No payload is sent and no HTTP request is made.
    """
    env_map = os.environ if env is None else env
    checked_at = int(time.time()) if now is None else int(now)
    tools: dict[str, dict[str, Any]] = {}
    for name in KNOWN_RUNTIME_TOOLS:
        try:
            location = which(name)
        except Exception:  # noqa: BLE001
            location = None
        tools[name] = {"available": bool(location)}
    dirs: dict[str, bool] = {}
    for path in _common_runtime_dirs(home=home, env=env_map):
        try:
            dirs[str(path)] = bool(path.exists())
        except OSError:
            dirs[str(path)] = False
    env_names_present = sorted(name for name in KNOWN_PROVIDER_ENV_NAMES if str(env_map.get(name, "")).strip())
    loopback_ports: list[int] = []
    for port in ports:
        probe_port = int(port)
        if not (1 <= probe_port <= 65535):
            continue
        try:
            if connect is not None:
                connect(("127.0.0.1", probe_port), float(port_timeout))
                listening = True
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.settimeout(float(port_timeout))
                    listening = sock.connect_ex(("127.0.0.1", probe_port)) == 0
                finally:
                    sock.close()
        except OSError:
            listening = False
        if listening:
            loopback_ports.append(probe_port)
    tool_names = sorted(name for name, item in tools.items() if item["available"])
    existing_dirs = sorted(path for path, exists in dirs.items() if exists)
    available = bool(tool_names or existing_dirs or loopback_ports)
    return {
        "checked_at": checked_at,
        "local_runtime_available": available,
        "tools_available": tool_names,
        "tools_checked": tools,
        "runtime_directories_present": existing_dirs,
        "runtime_directories_checked": dirs,
        "loopback_inference_ports_listening": loopback_ports,
        "loopback_ports_checked": [int(p) for p in ports if 1 <= int(p) <= 65535],
        "provider_environment_variable_names_present": env_names_present,
        "environment_values_inspected": False,
        "installation_attempted": False,
        "downloads_attempted": False,
        "network_probe_scope": "loopback_availability_only_no_payload",
        "note": (
            "Availability probe only. A detected runtime still requires explicit non-secret Copilot "
            "provider configuration; inference is never auto-enabled and never auto-installed."
        ),
        "secrets_included": False,
    }
