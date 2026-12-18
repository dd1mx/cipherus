"""Milestone 008: concurrency for checkpoints, trust evaluation, journals and recovery state."""

from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    append_record_version,
    journal_head,
    verify_journal,
)
from cipherus.trust_anchor import (
    OUTCOME_TRUSTED,
    checkpoint_fields_from_state,
    collect_local_state,
    evaluate_trust,
)
from cipherus.trust_anchor_provider import TrustAnchorError
from cipherus.trust_checkpoint import verify_checkpoint_chain
from cipherus.trust_recovery import STATE_QUARANTINED, TrustError, TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment


def test_concurrent_publish_and_evaluate_readers_see_consistent_checkpoints(tmp_path):
    env = StateEnvironment(tmp_path)
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    fields = checkpoint_fields_from_state(state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    env.checkpoint()  # sequence 1
    workers = 5
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []
    lock = threading.Lock()

    def publisher() -> None:
        try:
            barrier.wait(timeout=10)
            for _ in range(3):
                env.provider.publish_checkpoint(dict(fields))
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    def reader() -> None:
        try:
            barrier.wait(timeout=10)
            for _ in range(8):
                latest = env.provider.get_latest_checkpoint()
                assert latest is not None
                verification = env.provider.verify_checkpoint(latest)
                assert verification.valid is True
                result = evaluate_trust(state, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
                assert result.outcome == OUTCOME_TRUSTED and result.valid is True
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=publisher) for _ in range(2)] + [threading.Thread(target=reader) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)
        assert not thread.is_alive()
    assert errors == []
    chain = verify_checkpoint_chain(
        env.provider.list_checkpoints(), public_key_b64=env.provider.anchor_public_key_b64,
        expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
    )
    assert chain.valid is True and chain.count == 7  # 1 initial + 2 publishers * 3
    assert [cp["sequence"] for cp in env.provider.list_checkpoints()] == list(range(1, 8))


def test_failed_publication_releases_lock_and_does_not_advance_chain(tmp_path):
    env = StateEnvironment(tmp_path)
    cp1 = env.checkpoint()
    # Invalid publication fails without hanging/locking subsequent publishers.
    with pytest.raises(TrustAnchorError):
        env.provider.publish_checkpoint({"created_at": NOW + 500})
    with pytest.raises(Exception):
        env.provider.publish_checkpoint({"audit_event_count": 1, "audit_head_hash": "not-a-hash", "created_at": NOW + 500})
    assert env.provider.get_latest_checkpoint()["checkpoint_id"] == cp1["checkpoint_id"]
    # A later timestamp regression also fails closed.
    fields = checkpoint_fields_from_state(
        collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths),
        created_at=NOW + 10, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK,
    )
    with pytest.raises(TrustAnchorError) as exc:
        env.provider.publish_checkpoint(fields)
    assert exc.value.code == "timestamp_regression"
    assert env.provider.get_latest_checkpoint()["checkpoint_id"] == cp1["checkpoint_id"]
    # Valid next checkpoint still works.
    cp2 = env.provider.publish_checkpoint({**fields, "created_at": NOW + 600})
    assert cp2["sequence"] == 2 and cp2["previous_checkpoint_hash"] == cp1["checkpoint_hash"]
    assert verify_checkpoint_chain(env.provider.list_checkpoints(), public_key_b64=env.provider.anchor_public_key_b64).valid is True


def test_concurrent_record_integrity_appends_share_one_contiguous_chain(tmp_path):
    db = tmp_path / "journal.sqlite3"
    setup = sqlite3.connect(str(db), isolation_level=None)
    setup.executescript(RECORD_INTEGRITY_SCHEMA)
    setup.close()
    workers = 8
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []
    lock = threading.Lock()

    def writer(index: int) -> None:
        conn = sqlite3.connect(str(db), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=10)
            for version in range(3):
                conn.execute("BEGIN IMMEDIATE")
                append_record_version(
                    conn, "BUDGET_RESERVATION", f"pd_{index}",
                    {"decision_id": f"pd_{index}", "amount_zatoshis": 1000 + version, "status": "reserved" if version == 0 else "committed"},
                    now=NOW + index * 10 + version,
                )
                conn.execute("COMMIT")
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)
        finally:
            conn.close()

    threads = [threading.Thread(target=writer, args=(index,)) for index in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)
        assert not thread.is_alive()
    assert errors == []
    conn = sqlite3.connect(str(db), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        head = journal_head(conn)
        assert head["count"] == workers * 3
        live = {
            f"pd_{index}": {"decision_id": f"pd_{index}", "amount_zatoshis": 1002, "status": "committed"}
            for index in range(workers)
        }
        report = verify_journal(conn, record_types=("BUDGET_RESERVATION",), live_records={"BUDGET_RESERVATION": live})
        assert report.valid is True and report.journal_entries == workers * 3 and report.records_checked == workers
        seqs = [row["seq"] for row in conn.execute("SELECT seq FROM record_integrity_journal ORDER BY seq").fetchall()]
        assert seqs == list(range(1, workers * 3 + 1))
    finally:
        conn.close()


def test_concurrent_trust_failures_serialize_recovery_state_and_events(tmp_path):
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary",))
    barrier = threading.Barrier(6)
    errors: list[BaseException] = []

    def fail(index: int) -> None:
        try:
            barrier.wait(timeout=10)
            manager.record_trust_failure("ANCHOR_UNAVAILABLE" if index == 0 else "ROLLBACK_DETECTED", f"failure {index}", now=NOW + index)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(fail, range(6)))
    assert errors == []
    assert manager.state() == STATE_QUARANTINED
    verdict = manager.verify_events()
    assert verdict["valid"] is True and verdict["event_count"] >= 1
    # One unauthorized recovery attempt does not alter state; authorized recovery still works.
    try:
        manager.begin_recovery("not-admin", "x", checkpoint_id="cp_" + "a" * 24, now=NOW + 20)
    except TrustError as exc:  # noqa: PERF203
        assert exc.code == "recovery_not_authorized"
    else:  # pragma: no cover
        raise AssertionError("unauthorized recovery unexpectedly succeeded")
    manager.begin_recovery("admin-primary", "restore", checkpoint_id="cp_" + "a" * 24, now=NOW + 21)
    assert manager.state() == "RECOVERY_PENDING"
    assert manager.verify_events()["valid"] is True
