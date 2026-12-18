"""Milestone 008: database rollback, stale state, recomputed-chain and checkpoint attacks."""

from __future__ import annotations

import json
import shutil
import sqlite3

import pytest

from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.policies import TreasuryPolicy
from cipherus.record_integrity import (
    canonical_json,
    compute_envelope_hash,
    compute_journal_hash,
    content_hash,
)
from cipherus.trust_anchor import (
    OUTCOME_ANCHOR_UNAVAILABLE,
    OUTCOME_CHECKPOINT_MISMATCH,
    OUTCOME_ROLLBACK_DETECTED,
    OUTCOME_STALE_LOCAL_STATE,
    OUTCOME_TRUSTED,
    collect_local_state,
    create_checkpoint_from_local_state,
    evaluate_trust,
)
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_KEY, ANCHOR_NETWORK, NOW, StateEnvironment


def backup_file(path, tmp_path, name):
    target = tmp_path / "backups" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, target)
    return target


def restore_file(backup, path):
    shutil.copyfile(backup, path)


def recompute_payment_row_chain(db_path, intent_id, *, new_amount: int, now: int) -> None:
    """Simulate a DB-write attacker who alters a payment and recomputes ALL local hashes."""
    from cipherus.record_integrity import ZERO_HASH

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        for trigger in ("record_integrity_journal_no_update", "record_integrity_journal_no_delete"):
            conn.execute(f"DROP TRIGGER IF EXISTS {trigger}")
        conn.execute("UPDATE payments SET amount_zatoshis = ?, updated_at = ? WHERE intent_id = ?", (new_amount, now, intent_id))
        row = dict(conn.execute("SELECT * FROM payments WHERE intent_id = ?", (intent_id,)).fetchone())
        latest = conn.execute(
            "SELECT * FROM record_integrity_journal WHERE record_type = 'PAYMENT' AND record_id = ? ORDER BY record_version DESC LIMIT 1",
            (intent_id,),
        ).fetchone()
        latest_dict = dict(latest)
        latest_dict["content_hash"] = content_hash("PAYMENT", row)
        latest_dict["updated_at"] = now
        latest_dict["envelope_hash"] = compute_envelope_hash(latest_dict)
        conn.execute(
            "UPDATE record_integrity_journal SET content_hash = ?, envelope_hash = ?, updated_at = ? WHERE seq = ?",
            (latest_dict["content_hash"], latest_dict["envelope_hash"], now, latest_dict["seq"]),
        )
        # Recompute the journal chain from the modified entry onward.
        rows = [dict(r) for r in conn.execute("SELECT * FROM record_integrity_journal WHERE seq >= ? ORDER BY seq", (latest_dict["seq"],)).fetchall()]
        previous_journal = conn.execute(
            "SELECT journal_hash FROM record_integrity_journal WHERE seq = ?", (latest_dict["seq"] - 1,)
        ).fetchone()
        prev = previous_journal[0] if previous_journal is not None else ZERO_HASH
        for entry in rows:
            new_hash = compute_journal_hash(
                previous_journal_hash=prev,
                record_type=entry["record_type"],
                record_id=entry["record_id"],
                record_version=entry["record_version"],
                envelope_hash=entry["envelope_hash"],
                timestamp=entry["timestamp"],
            )
            conn.execute(
                "UPDATE record_integrity_journal SET previous_journal_hash = ?, journal_hash = ? WHERE seq = ?",
                (prev, new_hash, entry["seq"]),
            )
            prev = new_hash
    finally:
        conn.close()


def test_tampered_payment_with_recomputed_local_hashes_is_detected_by_trusted_checkpoint(tmp_path):
    env = StateEnvironment(tmp_path)
    checkpoint = env.checkpoint()
    assert env.verify_records()["valid"] is True
    recompute_payment_row_chain(env.payments_db, env.intent["intent_id"], new_amount=1, now=NOW + 500)
    # Local-only integrity can be fooled by a full recomputation...
    local_report = env.verify_records()
    assert local_report["valid"] is True
    # ...but the externally stored checkpoint still pins the old journal head/count.
    result = env.evaluate()
    assert result.outcome in (OUTCOME_CHECKPOINT_MISMATCH, OUTCOME_STALE_LOCAL_STATE)
    assert result.outcome == OUTCOME_CHECKPOINT_MISMATCH
    assert result.valid is False
    assert any(error["code"] in ("journal_head_mismatch", "journal_history_mismatch") for error in result.errors)
    assert result.checkpoint_id == checkpoint["checkpoint_id"]


def test_restoring_older_payments_database_is_detected_as_stale_local_state(tmp_path):
    env = StateEnvironment(tmp_path)
    env.add_invoice_and_fraud_records()
    env.checkpoint()
    backup = backup_file(env.payments_db, tmp_path, "payments-old.sqlite3")
    env.add_payment("INV-M008-ROLLBACK-NEW", now=NOW + 30)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 300, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert cp2["sequence"] == 2
    assert env.evaluate().outcome == OUTCOME_TRUSTED
    # Restore an earlier copy of the payments DB only (audit and policy still match cp2).
    restore_file(backup, env.payments_db)
    result = env.evaluate()
    assert result.outcome == OUTCOME_STALE_LOCAL_STATE
    assert result.valid is False
    assert any(error["code"] == "journal_stale" and error["store"] == "payments" for error in result.errors)


def test_restoring_older_policy_state_is_detected_as_rollback(tmp_path):
    env = StateEnvironment(tmp_path)
    backup = backup_file(env.policy_db, tmp_path, "policy-v1.sqlite3")
    v1 = env.stack.policy_store.get_active_policy("cipherus-treasury")
    v2 = TreasuryPolicy(version=2, previous_hash=v1.policy_hash, max_amount_zatoshis=5 * 100_000_000)
    env.stack.policy_store.add_policy(v2, now=NOW + 10)
    env.checkpoint()
    assert env.evaluate().outcome == OUTCOME_TRUSTED
    restore_file(backup, env.policy_db)
    result = env.evaluate()
    assert result.outcome == OUTCOME_ROLLBACK_DETECTED
    assert result.valid is False
    assert any(error["code"] in ("policy_rollback", "journal_stale") for error in result.errors)
    assert any(error["code"] == "policy_rollback" for error in result.errors)


def test_restoring_older_kms_audit_chain_and_deleting_recent_events_are_detected(tmp_path):
    env = StateEnvironment(tmp_path)
    checkpoint = env.checkpoint()
    backup_key = backup_file(env.key_db, tmp_path, "kms-old.sqlite3")
    # Add a new signed audit event after the checkpoint.
    env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"later", required_role="treasury", now=NOW + 50)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 400, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert cp2["audit_event_count"] == checkpoint["audit_event_count"] + 1
    # 1. Restore old KMS DB (fewer audit events than cp2) -> rollback.
    restore_file(backup_key, env.key_db)
    result = env.evaluate()
    assert result.outcome == OUTCOME_ROLLBACK_DETECTED
    assert any(error["code"] == "audit_rollback" for error in result.errors)
    # 2. Delete recent audit events from the current KMS DB -> rollback.
    conn = sqlite3.connect(str(env.key_db), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_delete")
        conn.execute("DELETE FROM key_audit_events WHERE seq >= ?", (checkpoint["audit_event_count"],))
    finally:
        conn.close()
    result2 = env.evaluate()
    assert result2.outcome == OUTCOME_ROLLBACK_DETECTED
    assert any(error["code"] in ("audit_rollback", "audit_head_mismatch", "audit_history_mismatch") for error in result2.errors)


def test_restoring_all_local_databases_to_older_snapshot_is_detected(tmp_path):
    env = StateEnvironment(tmp_path)
    env.add_invoice_and_fraud_records()
    env.checkpoint()
    backups = {
        "policy": backup_file(env.policy_db, tmp_path, "all-policy.sqlite3"),
        "payments": backup_file(env.payments_db, tmp_path, "all-payments.sqlite3"),
        "key": backup_file(env.key_db, tmp_path, "all-kms.sqlite3"),
    }
    env.add_payment("INV-M008-ALL-ROLLBACK", now=NOW + 40)
    env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"after-cp", required_role="treasury", now=NOW + 41)
    v1 = env.stack.policy_store.get_active_policy("cipherus-treasury")
    env.stack.policy_store.add_policy(TreasuryPolicy(version=2, previous_hash=v1.policy_hash, max_amount_zatoshis=5 * 100_000_000), now=NOW + 42)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 500, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert env.evaluate().outcome == OUTCOME_TRUSTED
    for key, backup in backups.items():
        target = {"policy": env.policy_db, "payments": env.payments_db, "key": env.key_db}[key]
        restore_file(backup, target)
    result = env.evaluate()
    assert result.outcome == OUTCOME_ROLLBACK_DETECTED
    assert any(error["code"] == "audit_rollback" for error in result.errors)
    assert any(error["code"] == "policy_rollback" for error in result.errors)


def test_older_or_foreign_checkpoint_is_rejected_with_remembered_high_water_mark(tmp_path):
    env = StateEnvironment(tmp_path)
    cp1 = env.checkpoint()
    env.add_payment("INV-M008-CP-OLD", now=NOW + 25)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 600, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    # Stale/older checkpoint presented as latest.
    latest = env.anchor_dir / "latest.json"
    latest.write_text(json.dumps({"checkpoint_id": cp1["checkpoint_id"], "sequence": 1, "checkpoint_hash": cp1["checkpoint_hash"]}), encoding="utf-8")
    snap = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    stale = evaluate_trust(
        snap, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"],
    )
    assert stale.outcome == OUTCOME_ROLLBACK_DETECTED
    assert any(error["code"] == "checkpoint_regression" for error in stale.errors)
    # Checkpoint from another environment/application.
    other = LocalAnchorProvider(tmp_path / "other-env", application_id="other-app", network=ANCHOR_NETWORK, anchor_id="other", private_key=bytes([9]) * 32, clock=lambda: NOW + 700)
    other_cp = other.publish_checkpoint(
        {
            "audit_event_count": 0, "audit_head_hash": "0" * 64,
            "treasury_policy_id": None, "treasury_policy_version": None, "treasury_policy_hash": None,
            "journal_heads": {}, "created_at": NOW + 700,
        }
    )
    assert other_cp["application_id"] == "other-app"
    foreign = evaluate_trust(snap, other, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert foreign.outcome == OUTCOME_CHECKPOINT_MISMATCH
    # Checkpoint from another network.
    mainnet = LocalAnchorProvider(tmp_path / "mainnet-env", application_id=ANCHOR_APP_ID, network="zcash-mainnet", anchor_id="main", private_key=bytes([9]) * 32, clock=lambda: NOW + 700)
    mainnet_cp = mainnet.publish_checkpoint(
        {
            "audit_event_count": 0, "audit_head_hash": "0" * 64,
            "treasury_policy_id": None, "treasury_policy_version": None, "treasury_policy_hash": None,
            "journal_heads": {}, "created_at": NOW + 700,
        }
    )
    wrong_net = evaluate_trust(snap, mainnet, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert wrong_net.outcome == OUTCOME_CHECKPOINT_MISMATCH


def test_local_anchor_cannot_detect_rollback_when_database_and_anchor_are_both_restored(tmp_path):
    """Documented residual limitation: local provider is in the same trust domain."""
    env = StateEnvironment(tmp_path)
    cp1 = env.checkpoint()
    anchor_backup = tmp_path / "anchor-old"
    shutil.copytree(env.anchor_dir, anchor_backup)
    db_backups = {
        env.policy_db: backup_file(env.policy_db, tmp_path, "local-policy.sqlite3"),
        env.payments_db: backup_file(env.payments_db, tmp_path, "local-payments.sqlite3"),
        env.key_db: backup_file(env.key_db, tmp_path, "local-kms.sqlite3"),
    }
    # Advance both state and anchor.
    env.add_payment("INV-M008-LOCAL-ONLY", now=NOW + 50)
    env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"new", required_role="treasury", now=NOW + 51)
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 800, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert cp2["sequence"] == 2 and env.evaluate().outcome == OUTCOME_TRUSTED
    # Attacker restores the older database copies AND the older anchor directory.
    for target, backup in db_backups.items():
        restore_file(backup, target)
    shutil.rmtree(env.anchor_dir)
    shutil.copytree(anchor_backup, env.anchor_dir)
    reopened = LocalAnchorProvider(env.anchor_dir, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="test-anchor", private_key=ANCHOR_KEY)
    snapshot = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    result = evaluate_trust(snapshot, reopened, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    # Rollback is NOT detectable locally because both copies are consistent with cp1.
    assert result.outcome == OUTCOME_TRUSTED
    assert result.checkpoint_id == cp1["checkpoint_id"]
    # This is why the local provider capabilities declare independent_trust_anchor=False / rollback_protected=False.
    assert reopened.get_capabilities().independent_trust_anchor is False
    assert reopened.get_capabilities().rollback_protected is False
