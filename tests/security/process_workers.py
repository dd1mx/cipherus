"""Top-level worker functions for process-level (spawn) concurrency tests."""

from __future__ import annotations

from typing import Any


def evaluate_intent_worker(db_path: str, intent: dict[str, Any], barrier: Any, queue: Any, now: int) -> None:
    """Open an independent SQLite connection in a spawned process and race policy evaluation."""
    from cipherus.policy import PolicyEngine
    from cipherus.policy_store import PolicyStore

    try:
        store = PolicyStore(db_path)
        engine = PolicyEngine(store, clock=lambda: now)
        barrier.wait(timeout=30)
        decision = engine.evaluate(intent, now=now)
        queue.put({"ok": True, "decision": decision.decision, "reason_codes": list(decision.reason_codes)})
    except BaseException as exc:  # pragma: no cover - reported to the parent test
        queue.put({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
