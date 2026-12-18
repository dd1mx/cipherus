"""Milestone 010: backup, restore validation, rollback detection and rollback exercise tests."""

from __future__ import annotations

import json
import shutil

import pytest

from cipherus.backup_restore import (
    BackupError,
    create_backup,
    extract_backup,
    load_manifest,
    validate_backup,
    validate_restored_state,
)
from cipherus.payments import PaymentOrchestrator
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.zcash_backend import ZcashBackendError
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, FakeBackend
from infrastructure.m010_helpers import (
    KEY,
    PUBLIC,
    make_full_environment,
    publish_checkpoint,
    run_rollback_exercise,
)
from infrastructure.remote_anchor_stub import RemoteAnchorStub
from security.fault_injection import make_intent


def _remote_provider(tmp_path):
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-backup-remote").start()
    token_file = tmp_path / "token.txt"
    token_file.write_text(stub.token + "\n", encoding="utf-8")
    provider = HttpTrustAnchorProvider(
        RemoteAnchorConfig(
            base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
            expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01,
        ),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
    )
    return stub, provider


def test_consistent_full_backup_validation_and_no_secrets(tmp_path):
    stub, provider = _remote_provider(tmp_path)
    try:
        state = make_full_environment(tmp_path / "live", provider)
        cp = publish_checkpoint(provider, state["env"], created_at=NOW + 100)
        backup_dir = tmp_path / "backup"
        manifest = create_backup(backup_dir, state["databases"], provider=provider, now=NOW + 110)
        assert set(manifest["databases"]) == {"policy", "payments", "invoice", "fraud", "keys", "trust_recovery", "trust_config", "scheduler"}
        assert manifest["backup_contains_secrets"] is False
        assert manifest["anchor_metadata"]["latest_sequence"] == 1
        assert "private" not in json.dumps(manifest.get("anchor_identity") or {}, sort_keys=True).lower()
        validation = validate_backup(backup_dir)
        assert validation["valid"] is True and validation["errors"] == []
        assert set(validation["checked_databases"]) == set(manifest["databases"])
        assert validation["secrets_included"] is False
        # No key material/config secret files were copied into ordinary backup.
        files = {p.name for p in (backup_dir / "databases").iterdir()}
        assert files == {f"{name}.sqlite3" for name in manifest["databases"]}
        # Empty destination required; no overwrite of existing backup.
        with pytest.raises(BackupError) as exc:
            create_backup(backup_dir, state["databases"], provider=provider, now=NOW + 120)
        assert exc.value.code == "backup_destination_not_empty"
    finally:
        stub.stop()


ANCHOR_METADATA_NAME = "anchor-checkpoints.json"


def test_backup_rejects_secret_like_or_non_sqlite_sources_and_incomplete_sets(tmp_path):
    # Secret-looking file name is rejected before reading content.
    secret_file = tmp_path / "wallet-password.txt"
    secret_file.write_text("not-a-database-secret", encoding="utf-8")
    dbs = {name: tmp_path / f"{name}.sqlite3" for name in ("policy", "payments", "invoice", "fraud", "keys", "trust_recovery", "trust_config", "scheduler")}
    for path in dbs.values():
        path.write_bytes(b"SQLite format 3\x00" + b"0" * 100)
    dbs_bad_name = {**dbs, "payments": secret_file}
    with pytest.raises(BackupError) as exc:
        create_backup(tmp_path / "b1", dbs_bad_name)
    assert exc.value.code == "secret_file_excluded"
    # File named .sqlite3 but containing plaintext secrets is rejected as non-SQLite.
    plaintext = tmp_path / "plain.sqlite3"
    plaintext.write_text("password=super-secret", encoding="utf-8")
    with pytest.raises(BackupError) as exc2:
        create_backup(tmp_path / "b2", {**dbs, "payments": plaintext})
    assert exc2.value.code == "backup_source_not_sqlite"
    # Missing required database -> incomplete backup.
    dbs_missing = {name: path for name, path in dbs.items() if name != "scheduler"}
    with pytest.raises(BackupError) as exc3:
        create_backup(tmp_path / "b3", dbs_missing)
    assert exc3.value.code == "backup_incomplete"


def test_incomplete_and_corrupted_backup_detection(tmp_path):
    stub, provider = _remote_provider(tmp_path)
    try:
        state = make_full_environment(tmp_path / "live", provider)
        publish_checkpoint(provider, state["env"], created_at=NOW + 100)
        backup_dir = tmp_path / "backup"
        create_backup(backup_dir, state["databases"], provider=provider, now=NOW + 110)
        # Incomplete: manifest missing one required database entry.
        manifest_path = backup_dir / "manifest.json"
        original = json.loads(manifest_path.read_text(encoding="utf-8"))
        incomplete = json.loads(json.dumps(original))
        del incomplete["databases"]["scheduler"]
        manifest_path.write_text(json.dumps(incomplete), encoding="utf-8")
        result = validate_backup(backup_dir)
        assert result["valid"] is False and any(e["code"] == "backup_incomplete" for e in result["errors"])
        # Missing file.
        manifest_path.write_text(json.dumps(original), encoding="utf-8")
        payments_file = backup_dir / "databases" / "payments.sqlite3"
        saved = payments_file.read_bytes()
        payments_file.unlink()
        result2 = validate_backup(backup_dir)
        assert result2["valid"] is False and any(e["code"] == "backup_file_missing" for e in result2["errors"])
        # Corrupted file with hash mismatch (and SQLite failure).
        payments_file.write_bytes(saved[:60] + b"corrupted" + saved[69:])
        result3 = validate_backup(backup_dir)
        codes = {e["code"] for e in result3["errors"]}
        assert result3["valid"] is False and "backup_file_corrupted" in codes
        # Anchor metadata corruption is detected too.
        payments_file.write_bytes(saved)
        anchor_file = backup_dir / ANCHOR_METADATA_NAME
        anchor_file.write_text('{"tampered": true}\n', encoding="utf-8")
        result4 = validate_backup(backup_dir)
        assert result4["valid"] is False and any(e["code"] == "backup_anchor_metadata_corrupted" for e in result4["errors"])
        # Extraction refuses invalid backup and non-empty targets.
        with pytest.raises(BackupError) as exc:
            extract_backup(backup_dir, tmp_path / "restore-bad")
        assert exc.value.code == "backup_invalid"
        manifest_path.write_text(json.dumps(original), encoding="utf-8")
        anchor_file.write_text((backup_dir / ANCHOR_METADATA_NAME).read_text(encoding="utf-8"), encoding="utf-8")
        result5 = validate_backup(backup_dir)
        assert result5["valid"] is False  # anchor file changed since manifest hash, still invalid
    finally:
        stub.stop()


def test_extract_to_empty_target_refuses_overwrite_and_old_restore_detected(tmp_path):
    stub, provider = _remote_provider(tmp_path)
    try:
        state = make_full_environment(tmp_path / "live", provider)
        cp1 = publish_checkpoint(provider, state["env"], created_at=NOW + 100)
        backup_dir = tmp_path / "old-backup"
        manifest = create_backup(backup_dir, state["databases"], provider=provider, now=NOW + 110)
        # Advance live state and publish a newer checkpoint.
        state["env"].add_payment("INV-M010-NEWER", now=NOW + 20)
        cp2 = publish_checkpoint(provider, state["env"], created_at=NOW + 120)
        assert cp2["sequence"] == 2
        target = tmp_path / "restored"
        extracted = extract_backup(backup_dir, target)
        assert extracted["restored"] is True and extracted["automatic_financial_resume"] is False
        assert extracted["requires_hardened_startup"] is True and extracted["requires_explicit_recovery"] is True
        with pytest.raises(BackupError) as exc:
            extract_backup(backup_dir, target)
        assert exc.value.code == "restore_target_not_empty"
        restored_dbs = {name: target / f"{name}.sqlite3" for name in manifest["databases"]}
        validation = validate_restored_state(
            {"databases": {name: str(path) for name, path in restored_dbs.items()}},
            manifest, provider=provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
            now=NOW + 130,
        )
        assert validation["valid"] is False and validation["consistent_with_external_anchor"] is False
        assert validation["trust_evaluation"]["outcome"] in ("STALE_LOCAL_STATE", "ROLLBACK_DETECTED")
        assert validation["checks"]["journal_heads_match_external_anchor"] is False
        assert validation["automatic_financial_resume"] is False
        assert validation["external_anchor_state"]["latest_sequence"] == 2
        assert validation["secrets_included"] is False
    finally:
        stub.stop()


def test_restore_validation_preserves_unresolved_broadcast_and_reservation_without_resuming(tmp_path):
    stub, provider = _remote_provider(tmp_path)
    try:
        state = make_full_environment(tmp_path / "live", provider)
        env = state["env"]
        # Approved payment whose broadcast outcome is unknown (backend/RPC failure before submission).
        ambiguous_intent = make_intent(invoice_id="INV-M010-AMBIGUOUS", now=NOW + 30)
        decision = env.stack.engine.evaluate(ambiguous_intent, now=NOW + 30)
        from security.fault_injection import approval_set

        env.stack.orchestrator.approve(ambiguous_intent, approval_set(ambiguous_intent, decision, now=NOW + 30), decision_id=decision.decision_id, now=NOW + 31)
        failing_backend = FakeBackend(send_behavior=ZcashBackendError("zecd_unreachable", "RPC unavailable before submission"))
        failing_orchestrator = PaymentOrchestrator(
            failing_backend, env.stack.payment_store, policy_engine=env.stack.engine, clock=lambda: NOW + 32, sleep=lambda _s: None,
        )
        with pytest.raises(Exception) as exc:
            failing_orchestrator.execute(ambiguous_intent, now=NOW + 32)
        assert getattr(exc.value, "code", None) == "broadcast_outcome_unknown"
        record = env.stack.payment_store.get(ambiguous_intent["intent_id"])
        assert record.status == "broadcast_unknown" and record.txid is None
        publish_checkpoint(provider, env, created_at=NOW + 130)
        backup_dir = tmp_path / "backup-ambiguous"
        manifest = create_backup(backup_dir, state["databases"], provider=provider, now=NOW + 140)
        target = tmp_path / "restore-ambiguous"
        extracted = extract_backup(backup_dir, target)
        restored_dbs = {name: target / f"{name}.sqlite3" for name in manifest["databases"]}
        validation = validate_restored_state(
            {"databases": {name: str(path) for name, path in restored_dbs.items()}},
            manifest, provider=provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK, now=NOW + 150,
        )
        assert validation["valid"] is True and validation["consistent_with_external_anchor"] is True
        assert validation["unresolved_broadcast_count"] == 1
        assert ambiguous_intent["intent_id"] in validation["unresolved_broadcast_intent_ids"]
        assert validation["payment_states"].get("broadcast_unknown") == 1
        assert validation["budget_reservations"].get("reserved", 0) >= 1
        assert validation["automatic_financial_resume"] is False
        assert validation["requires_hardened_startup"] is True and validation["requires_explicit_recovery"] is True
        assert extracted["automatic_financial_resume"] is False
    finally:
        stub.stop()


def test_rollback_exercise_all_ten_steps_simulated(tmp_path):
    result = run_rollback_exercise(tmp_path / "exercise")
    assert result["ok"] is True and len(result["steps"]) == 10
    assert [step["step"] for step in result["steps"]] == list(range(1, 11))
    assert all(step["ok"] for step in result["steps"])
    assert result["external_anchor_deployed"] is False
    assert result["live_testnet_used"] is False
    assert result["infrastructure"].startswith("deterministic_simulation")
    assert "SIMULATED" in result["label"]
    by_step = {step["step"]: step for step in result["steps"]}
    assert by_step[4]["error"]["code"] == "startup_trust_verification_failed"
    assert by_step[6]["outcome"] in ("STALE_LOCAL_STATE", "ROLLBACK_DETECTED")
    assert by_step[7]["trust_state"] == "QUARANTINED" and by_step[7]["blocked_code"] == "operation_blocked_by_trust_state"
    assert by_step[8]["gate_allows_payment_execute"] is False and by_step[8]["gate_allows_read"] is True
    assert by_step[9]["complete_approvals"] == 2 and by_step[9]["final_trust_state"] == "NORMAL"
    assert by_step[9]["execution_log_valid"] is True and by_step[9]["recovery_events_valid"] is True
    assert by_step[10]["resumed_payment_status"] == "confirmed"
    assert result["secrets_included"] is False
