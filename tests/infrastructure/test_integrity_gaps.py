"""Milestone 009: remaining financial/registry integrity gaps (KMS registry, invoice links, trust config)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from cipherus import key_store as key_store_module
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.invoice_store import InvoiceStoreError
from cipherus.key_revocation import revoke_key
from cipherus.key_rotation import rotate_key
from cipherus.key_store import KeyStore
from cipherus.trust_config import TrustConfigError, TrustConfigStore
from cipherus.trust_recovery import TrustGate, TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, NOW
from infrastructure.helpers import StateEnvironment
from infrastructure.m009_helpers import setup_admins
from invoice_fixtures import signed_json_bytes


def test_kms_registry_dml_integrity_detects_identity_role_key_provider_tampering(tmp_path):
    team = setup_admins(tmp_path / "kms")
    store: KeyStore = team["store"]
    report = store.verify_integrity()
    assert report.valid is True
    assert set(report.checked_types) == {"KMS_PROVIDER", "KMS_IDENTITY", "KMS_ROLE_ASSIGNMENT", "KMS_KEY", "KMS_ROTATION"}
    assert report.journal_entries > 0 and report.records_checked > 0
    # Structured inspection of registry records works.
    key_id = team["treasury"]["key"]["key_id"]
    info = store.inspect_integrity("KMS_KEY", key_id)
    assert info["found"] is True and info["valid_chain_locally"] is True
    assert len(info["versions"]) >= 1
    # Direct SQLite tampering of registry DML tables is detected (these tables have no append-only triggers).
    cases = [
        ("identities", "display_name = 'Tampered Name'", "identity_id = 'treasury-1'", "KMS_IDENTITY", "treasury-1"),
        ("role_assignments", "role = 'auditor'", "identity_id = 'treasury-1' AND role = 'treasury'", "KMS_ROLE_ASSIGNMENT", None),
        ("keys", "status = 'SUSPENDED'", "key_id = ?", "KMS_KEY", key_id),
        ("key_providers", "provider_type = 'external_hsm'", "provider_id = ?", "KMS_PROVIDER", team["provider"].provider_id),
    ]
    for table, assignment, where, record_type, record_id in cases:
        conn = sqlite3.connect(str(store.path), isolation_level=None)
        try:
            row = conn.execute(f"SELECT rowid FROM {table} WHERE {where.replace('?', '?')}" if "?" not in where else f"SELECT rowid FROM {table} WHERE {where}", (key_id,) if "?" in where else ()).fetchone()
            # Perform tampering and immediately verify failure.
            if "?" in where:
                conn.execute(f"UPDATE {table} SET {assignment} WHERE {where}", (key_id if table == "keys" else team["provider"].provider_id,))
            else:
                conn.execute(f"UPDATE {table} SET {assignment} WHERE {where}")
        finally:
            conn.close()
        tampered = store.verify_integrity()
        assert tampered.valid is False, table
        assert any(e["code"] == "record_content_mismatch" and e["record_type"] == record_type for e in tampered.errors), (table, tampered.errors[:3])
        # Restore original values via raw SQL and verify local integrity is valid again (journal intact).
        conn = sqlite3.connect(str(store.path), isolation_level=None)
        try:
            if table == "identities":
                conn.execute("UPDATE identities SET display_name = 'Treasury 1' WHERE identity_id = 'treasury-1'")
            elif table == "role_assignments":
                conn.execute("UPDATE role_assignments SET role = 'treasury' WHERE identity_id = 'treasury-1' AND role = 'auditor'")
            elif table == "keys":
                conn.execute("UPDATE keys SET status = 'ACTIVE' WHERE key_id = ?", (key_id,))
            else:
                conn.execute("UPDATE key_providers SET provider_type = ? WHERE provider_id = ?", (team["provider"].get_capabilities().provider_type, team["provider"].provider_id))
        finally:
            conn.close()
        assert store.verify_integrity().valid is True


def test_kms_lifecycle_metadata_rotation_and_journal_rollback_detection(tmp_path):
    team = setup_admins(tmp_path / "kms")
    service, store = team["service"], team["store"]
    old_key = team["treasury"]["key"]["key_id"]
    rotation = rotate_key(service, "admin-primary", old_key, new_key_id="key_m009_rot", reason="m009 rotation", now=NOW + 10)
    rotation_id = rotation["rotation"]["rotation_id"]
    # Lifecycle metadata versions: key status changed to RETIRED and rotation advanced through states.
    key_info = store.inspect_integrity("KMS_KEY", old_key)
    assert len(key_info["versions"]) >= 2
    rot_info = store.inspect_integrity("KMS_ROTATION", rotation_id)
    assert len(rot_info["versions"]) >= 2
    assert store.verify_integrity().valid is True
    # Tamper rotation status (then restore original value).
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        original_status = conn.execute("SELECT status FROM key_rotations WHERE rotation_id = ?", (rotation_id,)).fetchone()[0]
        conn.execute("UPDATE key_rotations SET status = 'FAILED' WHERE rotation_id = ?", (rotation_id,))
    finally:
        conn.close()
    report = store.verify_integrity()
    assert report.valid is False and any(e["code"] == "record_content_mismatch" and e["record_type"] == "KMS_ROTATION" for e in report.errors)
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("UPDATE key_rotations SET status = ? WHERE rotation_id = ?", (original_status, rotation_id))
    finally:
        conn.close()
    assert store.verify_integrity().valid is True
    # Delete an integrity journal event (journal rollback) -> detected.
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
        conn.execute("DELETE FROM record_integrity_journal WHERE seq = 1")
    finally:
        conn.close()
    rolled = store.verify_integrity()
    assert rolled.valid is False
    assert {"journal_sequence_gap", "journal_link_mismatch", "missing_integrity_evidence"} & {e["code"] for e in rolled.errors}
    # Reopening still works and reports the missing journal evidence; replaced journal triggers fail startup schema verification.
    reopened = KeyStore(store.path)
    assert reopened.verify_integrity().valid is False
    conn = sqlite3.connect(str(store.path), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
        conn.execute("CREATE TRIGGER record_integrity_journal_no_delete BEFORE DELETE ON record_integrity_journal BEGIN SELECT 1; END;")
    finally:
        conn.close()
    with pytest.raises(Exception) as exc:
        KeyStore(store.path)
    assert getattr(exc.value, "code", None) == "schema_integrity_error"


def test_kms_legacy_database_without_integrity_journal_migrates_without_rewriting_history(tmp_path):
    legacy_path = tmp_path / "legacy_kms.sqlite3"
    conn = sqlite3.connect(str(legacy_path), isolation_level=None)
    try:
        # Simulate a pre-M009 KMS DB: original tables only, with an existing identity/role/provider row.
        conn.executescript(key_store_module._SCHEMA)
        conn.execute(
            "INSERT INTO identities (identity_id, display_name, status, notes, created_by, created_at, updated_at) VALUES ('legacy-admin','Legacy Admin','ACTIVE',NULL,'bootstrap',1,1)"
        )
        conn.execute(
            "INSERT INTO role_assignments (assignment_id, identity_id, role, granted_by, reason, assigned_at) VALUES ('ra_legacy','legacy-admin','administrator','bootstrap','legacy',1)"
        )
    finally:
        conn.close()
    store = KeyStore(legacy_path)  # migration creates record_integrity_journal + triggers
    store.verify_schema()
    # Existing legacy rows are readable; they have no retroactive integrity evidence and are reported as such (not silently rewritten).
    assert store.get_identity("legacy-admin")["display_name"] == "Legacy Admin"
    report = store.verify_integrity()
    assert report.valid is False and any(e["code"] == "missing_integrity_evidence" for e in report.errors)
    # New registry writes append integrity evidence atomically; legacy rows remain untouched (history not rewritten).
    store.insert_identity_conn(store._connect(), identity_id="new-admin", display_name="New", status="ACTIVE", notes=None, created_by="legacy-admin", created_at=10)
    conn = sqlite3.connect(str(legacy_path), isolation_level=None)
    try:
        journal_exists = conn.execute("SELECT COUNT(*) FROM record_integrity_journal WHERE record_id = 'new-admin'").fetchone()[0]
        legacy_rows = conn.execute("SELECT COUNT(*) FROM record_integrity_journal WHERE record_id = 'legacy-admin'").fetchone()[0]
    finally:
        conn.close()
    assert journal_exists == 1 and legacy_rows == 0


def test_invoice_duplicate_link_integrity_tamper_and_purge_tombstones(tmp_path):
    db = tmp_path / "invoices.sqlite3"
    pipeline = InvoiceIntelligence(db, clock=lambda: NOW)
    first = pipeline.process_bytes(signed_json_bytes(invoice_id="INV-M009-DUP"), "a.json", now=NOW, retention_days=1)
    second = pipeline.process_bytes(signed_json_bytes(invoice_id="INV-M009-DUP"), "b.json", now=NOW + 1, retention_days=1)
    assert first.duplicates.outcome == "NO_DUPLICATE"
    assert second.duplicates.outcome == "EXACT_DUPLICATE"
    store = InvoiceIntelligence(db).store
    report = store.verify_integrity()
    assert report.valid is True
    assert "INVOICE_DUPLICATE_LINK" in report.checked_types
    # Links are journaled; tampering a link row is detected.
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        link_count = conn.execute("SELECT COUNT(*) FROM invoice_duplicate_matches").fetchone()[0]
        assert link_count >= 1
        original = conn.execute("SELECT explanation FROM invoice_duplicate_matches LIMIT 1").fetchone()[0]
        conn.execute("UPDATE invoice_duplicate_matches SET explanation = 'tampered' WHERE rowid = (SELECT MIN(rowid) FROM invoice_duplicate_matches)")
    finally:
        conn.close()
    tampered = store.verify_integrity()
    assert tampered.valid is False
    assert any(e["code"] == "record_content_mismatch" and e["record_type"] == "INVOICE_DUPLICATE_LINK" for e in tampered.errors)
    # Restore link content; integrity valid again.
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        conn.execute("UPDATE invoice_duplicate_matches SET explanation = ? WHERE rowid = (SELECT MIN(rowid) FROM invoice_duplicate_matches)", (original,))
    finally:
        conn.close()
    assert store.verify_integrity().valid is True
    # Deleting a duplicate link without a journal tombstone is detected as missing live record.
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        conn.execute("DELETE FROM invoice_duplicate_matches WHERE rowid = (SELECT MIN(rowid) FROM invoice_duplicate_matches)")
    finally:
        conn.close()
    missing = store.verify_integrity()
    assert missing.valid is False
    assert any(e["code"] == "missing_live_record" and e["record_type"] == "INVOICE_DUPLICATE_LINK" for e in missing.errors)
    # Fresh store/retention purge: both record and link tombstones keep integrity valid.
    db2 = tmp_path / "invoices2.sqlite3"
    p2 = InvoiceIntelligence(db2, clock=lambda: NOW)
    p2.process_bytes(signed_json_bytes(invoice_id="INV-M009-PURGE"), "a.json", now=NOW, retention_days=1)
    p2.process_bytes(signed_json_bytes(invoice_id="INV-M009-PURGE"), "b.json", now=NOW + 1, retention_days=1)
    store2 = InvoiceIntelligence(db2).store
    assert store2.verify_integrity().valid is True
    purged = store2.purge_expired(now=NOW + 10 * 86400)
    assert len(purged) == 2
    final = store2.verify_integrity()
    assert final.valid is True, final.errors
    assert store2.count() == 0
    assert final.journal_entries > len(purged)  # record + link tombstones appended
    # Corrupt normalized invoice JSON still fails closed at read time.
    conn = sqlite3.connect(str(db2), isolation_level=None)
    try:
        conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
        conn.execute("DELETE FROM record_integrity_journal WHERE record_type = 'INVOICE_RECORD'")
    finally:
        conn.close()
    assert store2.verify_integrity().valid is False


def test_trust_configuration_changes_are_versioned_journaled_gated_and_tamper_evident(tmp_path):
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary",))
    gate = TrustGate(manager)
    store = TrustConfigStore(tmp_path / "trust_config.sqlite3", trust_gate=gate)
    assert store.current() is None
    v1 = store.set_config({"profile": "security_hardened", "max_checkpoint_age_seconds": 3600, "network": "zcash-testnet"}, actor="admin-primary", reason="initial hardened configuration", now=NOW + 1)
    assert v1["version"] == 1
    v2 = store.set_config({"profile": "security_hardened", "max_checkpoint_age_seconds": 1800, "network": "zcash-testnet"}, actor="admin-primary", reason="tighter freshness policy", now=NOW + 2)
    assert v2["version"] == 2
    assert store.current()["version"] == 2
    report = store.verify_integrity()
    assert report.valid is True and report.checked_types == ("TRUST_CONFIG",)
    info = store.inspect_integrity()
    assert info["found"] is True and [v["record_version"] for v in info["versions"]] == [1, 2]
    # Secret material is refused in trust configuration.
    for bad in ({"api_token": "x"}, {"passphrase": "x"}, {"nested": {"private_key": "x"}}):
        with pytest.raises(TrustConfigError) as exc:
            store.set_config(bad, actor="admin-primary", reason="bad", now=NOW + 3)
        assert exc.value.code == "secret_in_config_rejected"
    with pytest.raises(TrustConfigError) as exc:
        store.set_config({"profile": "development"}, actor="", reason="x", now=NOW + 3)
    assert exc.value.code == "actor_required"
    with pytest.raises(TrustConfigError) as exc:
        store.set_config({"profile": "development"}, actor="admin-primary", reason=" ", now=NOW + 3)
    assert exc.value.code == "reason_required"
    # Quarantined trust state blocks configuration changes through the gate.
    manager.record_trust_failure("ROLLBACK_DETECTED", "test", now=NOW + 4)
    with pytest.raises(TrustConfigError) as exc:
        store.set_config({"profile": "development"}, actor="admin-primary", reason="downgrade attempt", now=NOW + 5)
    assert exc.value.code == "operation_blocked_by_trust_state"
    assert store.current()["version"] == 2
    # Tampering current config or journal evidence is detected; triggers block ordinary SQL mutation.
    conn = sqlite3.connect(str(tmp_path / "trust_config.sqlite3"), isolation_level=None)
    try:
        conn.execute("UPDATE trust_config SET config_json = ? WHERE id = 1", (json.dumps({"profile": "development"}),))
    finally:
        conn.close()
    tampered = store.verify_integrity()
    assert tampered.valid is False and any(e["code"] == "record_content_mismatch" for e in tampered.errors)
    conn = sqlite3.connect(str(tmp_path / "trust_config.sqlite3"), isolation_level=None)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM record_integrity_journal")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE record_integrity_journal SET timestamp = 0")
    finally:
        conn.close()
