"""CLI entry point for ``python -m cipherus security-demo`` (Milestone 007)."""

from __future__ import annotations

import json
import sys
from typing import Any

from .security_lab import run_security_demo


def main() -> int:
    result: dict[str, Any] = run_security_demo()
    print(json.dumps(result, indent=2, sort_keys=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
