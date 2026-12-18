"""Milestone 007: SQLite integrity, tamper detection and failure recovery."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading

import pytest

from cipherus.fraud_store import FraudStore, FraudStoreError
from cipherus.invoice_store import InvoiceStore, InvoiceStoreError
from key_fixtures import setup_team
from cipherus.key_store import KeyStore, compute_audit_hash
from cipherus.payments import PaymentStore
from cipherus.policies import PolicyError, TreasuryPolicy
from cipherus.policy_store import PolicyStore
from security.fault_injection import NOW, make_intent


def raw(db):
    return sqlite3.connect(str(db), isolation_level=None)


# ---------------------------------------------------------------------------
# Schema protection verification
# ---------------------------------------------------------------------------


def test_policy_store_detects_replaced_append_only_trigger(tmp_path):
    db = tmp_path / "policy.sqlite3"
    store = PolicyStore(db)
    store.add_policy(TreasuryPolicy(), now=NOW)
    store.verify_schema()
    conn = raw(db)
    try:
        conn.execute("DROP TRIGGER treasury_policies_no_update")
        conn.execute(
            "CREATE TRIGGER treasury_policies_no_update BEFORE UPDATE ON treasury_policies BEGIN SELECT 1; END;"
        )
    finally:
        conn.close()
    # The existing open store detects the weakened protection on demand...
    with pytest.raises(PolicyError) as exc:
        store.verify_schema()
    assert exc.value.code == "schema_integrity_error"
    assert "treasury_policies_no_update" in exc.value.message
    # ...and a restarted store refuses to open instead of silently using it.
    with pytest.raises(PolicyError) as exc2:
        PolicyStore(db)
    assert exc2.value.code == "schema_integrity_error"


def test_fraud_store_detects_replaced_trigger_and_missing_trigger_is_restored(tmp_path):
    db = tmp_path / "fraud.sqlite3"
    store = FraudStore(db)
    store.verify_schema()
    assessment = store.insert_assessment(
        feature_schema_version="fraud-features-v1", model_version="m1", model_artifact_hash="a" * 64,
        status="ASSESSED", prediction="SUSPICIOUS", risk_score=50, risk_level="MEDIUM",
        recommended_action="REVIEW", reason_codes=[], explanation="original", contributions={}, features={},
        created_at=NOW,
    )
    conn = raw(db)
    try:
        # Simply dropping a trigger is self-healed on next open (CREATE IF NOT EXISTS)...
        conn.execute("DROP TRIGGER fraud_assessments_no_update")
    finally:
        conn.close()
    reopened = FraudStore(db)
    reopened.verify_schema()
    conn = raw(db)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE fraud_assessments SET explanation = 'x' WHERE assessment_id = ?", (assessment["assessment_id"],))
    finally:
        conn.close()
    # ...but replacing it with a weaker same-named trigger is detected and fails closed.
    conn = raw(db)
    try:
        conn.execute("DROP TRIGGER fraud_models_no_update")
        conn.execute("CREATE TRIGGER fraud_models_no_update BEFORE UPDATE ON fraud_models BEGIN SELECT 1; END;")
    finally:
        conn.close()
    with pytest.raises(FraudStoreError) as exc:
        reopened.verify_schema()
    assert exc.value.code == "schema_integrity_error" and "fraud_models_no_update" in exc.value.message
    with pytest.raises(FraudStoreError):
        FraudStore(db)


def test_key_store_detects_replaced_trigger_and_weakened_unique_index(tmp_path):
    env = setup_team(tmp_path / "kms")
    store = env["store"]
    db = store.path
    store.verify_schema()
    conn = raw(db)
    try:
        conn.execute("DROP INDEX idx_keys_one_active")
        conn.execute("CREATE INDEX idx_keys_one_active ON keys (identity_id, purpose)")  # non-unique downgrade
    finally:
        conn.close()
    with pytest.raises(Exception) as exc:
        store.verify_schema()
    assert getattr(exc.value, "code", None) == "schema_integrity_error"
    assert "idx_keys_one_active" in getattr(exc.value, "message", str(exc.value))
    with pytest.raises(Exception) as exc2:
        KeyStore(db)
    assert getattr(exc2.value, "code", None) == "schema_integrity_error"
    # Also test trigger replacement.
    env2 = setup_team(tmp_path / "kms2")
    db2 = env2["store"].path
    conn = raw(db2)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_delete")
        conn.execute("CREATE TRIGGER key_audit_events_no_delete BEFORE DELETE ON key_audit_events BEGIN SELECT 1; END;")
    finally:
        conn.close()
    with pytest.raises(Exception) as exc3:
        env2["store"].verify_schema()
    assert getattr(exc3.value, "code", None) == "schema_integrity_error"
    assert "key_audit_events_no_delete" in getattr(exc3.value, "message", str(exc3.value))


def test_partial_migration_or_unexpected_schema_columns_fail_closed(tmp_path):
    # Simulate an old/partial policy schema created before Milestone 003 columns existed.
    db = tmp_path / "old-policy.sqlite3"
    conn = raw(db)
    try:
        conn.execute(
            "CREATE TABLE treasury_policies (policy_id TEXT NOT NULL, version INTEGER NOT NULL, "
            "policy_hash TEXT NOT NULL, policy_json TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (policy_id, version))"
        )
    finally:
        conn.close()
    with pytest.raises(PolicyError) as exc:
        PolicyStore(db)
    assert exc.value.code == "schema_integrity_error"
    assert "treasury_policies" in exc.value.message and "columns differ" in exc.value.message

    # Unexpected extra column (e.g. partially applied migration) is also rejected.
    db2 = tmp_path / "extra-col.sqlite3"
    store = PolicyStore(db2)
    store.verify_schema()
    conn = raw(db2)
    try:
        conn.execute("ALTER TABLE policy_decisions ADD COLUMN unexpected TEXT")
    finally:
        conn.close()
    with pytest.raises(PolicyError) as exc2:
        store.verify_schema()
    assert exc2.value.code == "schema_integrity_error" and "policy_decisions" in exc2.value.message

    # Fraud store partial schema as well.
    db3 = tmp_path / "old-fraud.sqlite3"
    FraudStore(db3)
    conn = raw(db3)
    try:
        conn.execute("ALTER TABLE fraud_assessments ADD COLUMN unexpected TEXT")
    finally:
        conn.close()
    with pytest.raises(FraudStoreError) as exc3:
        FraudStore(db3)
    assert exc3.value.code == "schema_integrity_error" and "fraud_assessments" in exc3.value.message


def test_missing_unique_index_with_duplicate_rows_fails_loudly_instead_of_silently_repairing(tmp_path):
    env = setup_team(tmp_path / "kms")
    db = env["store"].path
    conn = raw(db)
    try:
        conn.execute("DROP INDEX idx_keys_one_active")
        # Insert a duplicate ACTIVE key for the same identity/purpose (defeats the invariant).
        row = conn.execute("SELECT * FROM keys WHERE status = 'ACTIVE' LIMIT 1").fetchone()
        columns = [r[1] for r in conn.execute("PRAGMA table_info(keys)")]
        data = dict(zip(columns, row))
        data["key_id"] = "key_duplicate_active"
        data["public_key"] = "A" * 43
        conn.execute(
            f"INSERT INTO keys ({', '.join(data)}) VALUES ({', '.join('?' for _ in data)})",
            list(data.values()),
        )
    finally:
        conn.close()
    # Reopening tries to recreate the unique index; duplicate data makes that fail explicitly.
    with pytest.raises((sqlite3.IntegrityError, Exception)) as exc:
        KeyStore(db)
    assert exc.value is not None


# ---------------------------------------------------------------------------
# Data tampering / rollback attacks
# ---------------------------------------------------------------------------


def test_policy_and_decision_tampering_detected_but_stale_database_copy_is_a_residual_risk(tmp_path):
    db = tmp_path / "policy.sqlite3"
    store = PolicyStore(db)
    v1 = TreasuryPolicy()
    store.add_policy(v1, now=NOW)
    backup = tmp_path / "policy-backup-v1.sqlite3"
    shutil.copyfile(db, backup)
    v2 = TreasuryPolicy(version=2, previous_hash=v1.policy_hash, max_amount_zatoshis=5_000_000_000)
    store.add_policy(v2, now=NOW + 10)
    assert store.get_active_policy("cipherus-treasury").version == 2
    # Residual risk: a stale copy has a valid internal hash chain and is accepted as version 1 active.
    stale = PolicyStore(backup)
    assert stale.get_active_policy("cipherus-treasury").version == 1
    assert stale.get_active_policy("cipherus-treasury").policy_hash == v1.policy_hash
    # Once a v2 authorization/evidence exists, its policy_hash does not match the stale active policy.
    from cipherus.policy import PolicyEngine

    engine = PolicyEngine(stale, clock=lambda: NOW + 20)
    with pytest.raises(PolicyError) as exc:
        # The stale store does not contain a decision produced under v2.
        engine.assert_decision_usable_for_payment(make_intent(invoice_id="INV-STALE-1"), "pd_whatever", now=NOW + 20)
    assert exc.value.code == "decision_not_found"


def test_kms_audit_reorder_delete_truncate_and_recompute_attacks(tmp_path):
    env = setup_team(tmp_path / "kms")
    service, store = env["service"], env["store"]
    db = store.path
    checkpoint = service.audit_checkpoint()
    total = checkpoint["event_count"]
    assert total >= 5
    # 1. Reorder two events (drop triggers to simulate a privileged DB attacker).
    original = db.read_bytes()
    conn = raw(db)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_update")
        conn.execute("UPDATE key_audit_events SET seq = -1 WHERE seq = 2")
        conn.execute("UPDATE key_audit_events SET seq = 2 WHERE seq = 3")
        conn.execute("UPDATE key_audit_events SET seq = 3 WHERE seq = -1")
    finally:
        conn.close()
    reordered = service.verify_audit()
    assert reordered.valid is False
    assert {"previous_hash_mismatch", "event_hash_mismatch"} & {error["code"] for error in reordered.errors}
    db.write_bytes(original)

    # 2. Delete a middle event -> chain link/sequence errors.
    conn = raw(db)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_delete")
        conn.execute("DELETE FROM key_audit_events WHERE seq = 2")
    finally:
        conn.close()
    deleted = service.verify_audit()
    assert deleted.valid is False and deleted.event_count == total - 1
    db.write_bytes(original)

    # 3. Truncate the tail -> internally consistent, but fails the trusted checkpoint.
    conn = raw(db)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_delete")
        conn.execute("DELETE FROM key_audit_events WHERE seq >= ?", (total - 1,))
    finally:
        conn.close()
    truncated = service.verify_audit(expected_head=checkpoint["head_hash"], expected_count=total)
    assert truncated.valid is False
    assert {"chain_truncated", "checkpoint_event_count_mismatch", "checkpoint_head_mismatch"} <= {error["code"] for error in truncated.errors}
    db.write_bytes(original)

    # 4. Recompute the whole hash chain after modifying an event. The attacker-controlled DB
    #    passes checkpoint-free verification (documented local-chain limitation) but fails
    #    verification against the externally held checkpoint.
    conn = raw(db)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_update")
        rows = [dict(zip([d[0] for d in conn.execute("SELECT * FROM key_audit_events LIMIT 1").description], row)) for row in conn.execute("SELECT * FROM key_audit_events ORDER BY seq")]
        target = rows[1]
        details = json.loads(target["details_json"])
        details["tampered"] = True
        target["details_json"] = json.dumps(details, separators=(",", ":"), sort_keys=True)
        previous = "0" * 64
        for row in rows:
            row["details"] = json.loads(row["details_json"])
            row["previous_event_hash"] = previous
            row["event_hash"] = compute_audit_hash(row)
            previous = row["event_hash"]
            conn.execute(
                "UPDATE key_audit_events SET details_json = ?, previous_event_hash = ?, event_hash = ? WHERE seq = ?",
                (row["details_json"], row["previous_event_hash"], row["event_hash"], row["seq"]),
            )
    finally:
        conn.close()
    unanchored = store.verify_audit_chain()
    assert unanchored.valid is True and unanchored.head_hash != checkpoint["head_hash"]
    anchored = store.verify_audit_chain(expected_head=checkpoint["head_hash"], expected_count=total)
    assert anchored.valid is False and anchored.code == "checkpoint_head_mismatch"
    db.write_bytes(original)


def test_fraud_and_invoice_records_are_mutable_only_after_dropping_protections_and_are_residual_risk(tmp_path):
    # Fraud assessments are append-only via triggers, but (residual risk) have no per-row
    # hash chain: an attacker able to drop the trigger can modify them undetected by the store.
    fraud_db = tmp_path / "fraud.sqlite3"
    store = FraudStore(fraud_db)
    record = store.insert_assessment(
        feature_schema_version="fraud-features-v1", model_version="m1", model_artifact_hash="a" * 64,
        status="ASSESSED", prediction="SUSPICIOUS", risk_score=90, risk_level="CRITICAL",
        recommended_action="BLOCK", reason_codes=["AMOUNT_DEVIATION"], explanation="original",
        contributions={}, features={}, created_at=NOW,
    )
    conn = raw(fraud_db)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE fraud_assessments SET risk_level = 'LOW' WHERE assessment_id = ?", (record["assessment_id"],))
        conn.execute("DROP TRIGGER fraud_assessments_no_update")
        conn.execute("UPDATE fraud_assessments SET risk_level = 'LOW', risk_score = 0 WHERE assessment_id = ?", (record["assessment_id"],))
    finally:
        conn.close()
    tampered = store.require_assessment(record["assessment_id"])
    assert tampered["risk_level"] == "LOW" and tampered["risk_score"] == 0  # residual: not hash-protected

    # Invoice metadata has no append-only trigger or integrity hash (mutable by a DB-level
    # attacker); malformed JSON is at least rejected explicitly at read time.
    invoice_db = tmp_path / "invoices.sqlite3"
    from cipherus.invoice_pipeline import InvoiceIntelligence
    from invoice_fixtures import json_document

    result = InvoiceIntelligence(invoice_db, clock=lambda: NOW).process_document(json_document(), now=NOW)
    conn = raw(invoice_db)
    try:
        conn.execute("UPDATE invoice_records SET normalized_json = ? WHERE record_id = ?", ("{broken", result.record_id))
    finally:
        conn.close()
    with pytest.raises(InvoiceStoreError) as exc:
        InvoiceIntelligence(invoice_db).store.list_records()
    assert exc.value.code == "invoice_integrity_error"


# ---------------------------------------------------------------------------
# Faults: lock contention, disk full, process death, corruption
# ---------------------------------------------------------------------------


def test_database_write_lock_serializes_and_recovers(tmp_path):
    db = tmp_path / "policy.sqlite3"
    store = PolicyStore(db)
    store.add_policy(TreasuryPolicy(), now=NOW)
    blocker = raw(db)
    blocker.execute("BEGIN IMMEDIATE")
    blocker.execute("INSERT INTO budget_reservations (decision_id, intent_id, invoice_id, recipient_address, amount_zatoshis, policy_id, policy_version, policy_hash, status, created_at, expires_at, updated_at) VALUES ('pd_lock','pi_lock',NULL,'addr',1,'cipherus-treasury',1,?, 'reserved', ?, ?, ?)", (TreasuryPolicy().policy_hash, NOW, NOW + 100, NOW))
    started = threading.Event()
    result: dict = {}

    def writer():
        started.set()
        try:
            result["decision"] = store.add_policy(TreasuryPolicy(version=2, previous_hash=TreasuryPolicy().policy_hash, max_amount_zatoshis=5 * 100_000_000), now=NOW + 1)
        except BaseException as exc:  # pragma: no cover
            result["error"] = exc

    thread = threading.Thread(target=writer)
    thread.start()
    assert started.wait(timeout=10)
    blocker.execute("COMMIT")  # release the lock after the writer has been started
    blocker.close()
    thread.join(timeout=30)
    assert not thread.is_alive() and "error" not in result
    assert store.get_active_policy("cipherus-treasury").version == 2
    assert store.get_reservation("pd_lock")["status"] == "reserved"


class FullDiskPaymentStore(PaymentStore):
    page_limit: int | None = None

    def _connect(self):
        conn = super()._connect()
        if self.page_limit is not None:
            conn.execute(f"PRAGMA max_page_count = {self.page_limit}")
        return conn


def test_disk_full_during_write_rolls_back_and_preserves_integrity(tmp_path):
    db = tmp_path / "payments.sqlite3"
    store = FullDiskPaymentStore(db)
    conn = raw(db)
    pages = conn.execute("PRAGMA page_count").fetchone()[0]
    conn.close()
    store.page_limit = pages  # any new page allocation now fails with "database or disk is full"
    failed_index = None
    for index in range(200):
        intent = make_intent(invoice_id=f"INV-FULL-{index}")
        try:
            store.upsert_approved(intent, memo="m", now=NOW, approvals_count=0, approval_roles=[])
        except sqlite3.OperationalError as exc:
            assert "full" in str(exc).lower()
            failed_index = index
            break
    assert failed_index is not None and failed_index > 0
    records = store.list_all()
    assert len(records) == failed_index
    # The failed insert was rolled back completely; DB integrity remains ok and readable.
    failed_intent = make_intent(invoice_id=f"INV-FULL-{failed_index}")
    assert store.get(failed_intent["intent_id"]) is None
    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()


def test_process_termination_during_transaction_rolls_back_on_recovery(tmp_path):
    db = tmp_path / "policy.sqlite3"
    store = PolicyStore(db)
    policy = TreasuryPolicy()
    store.add_policy(policy, now=NOW)
    # Child opens a transaction, inserts an extra policy row, then dies without COMMIT.
    script = (
        "import os, sqlite3, sys; conn = sqlite3.connect(sys.argv[1], isolation_level=None); "
        "conn.execute('BEGIN IMMEDIATE'); "
        "conn.execute(\"INSERT INTO budget_reservations (decision_id, intent_id, invoice_id, recipient_address, amount_zatoshis, policy_id, policy_version, policy_hash, status, created_at, expires_at, updated_at) VALUES ('pd_crash','pi_crash',NULL,'addr',1,'cipherus-treasury',1,'\" + sys.argv[2] + \"','reserved',1,2,1)\"); "
        "os._exit(9)"
    )
    proc = subprocess.run([sys.executable, "-c", script, str(db), policy.policy_hash], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 9
    assert store.get_reservation("pd_crash") is None
    assert store.get_active_policy("cipherus-treasury").policy_hash == policy.policy_hash
    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    # Store remains fully writable after crash recovery.
    store.add_policy(TreasuryPolicy(version=2, previous_hash=policy.policy_hash, max_amount_zatoshis=5 * 100_000_000), now=NOW + 1)
    assert store.get_active_policy("cipherus-treasury").version == 2


@pytest.mark.parametrize("store_factory", [
    (lambda path: PolicyStore(path)),
    (lambda path: FraudStore(path)),
    (lambda path: KeyStore(path)),
])
def test_corrupted_database_header_fails_closed_with_explicit_error(tmp_path, store_factory):
    db = tmp_path / "corrupt.sqlite3"
    db.write_bytes(b"this is not a sqlite database" * 100)
    with pytest.raises(sqlite3.DatabaseError):
        store_factory(db)
    # The corrupted file is left untouched (no silent reinitialization/repair).
    assert db.read_bytes().startswith(b"this is not a sqlite database")


def test_truncated_database_file_produces_explicit_error(tmp_path):
    db = tmp_path / "policy.sqlite3"
    store = PolicyStore(db)
    store.add_policy(TreasuryPolicy(), now=NOW)
    data = db.read_bytes()
    db.write_bytes(data[:100])  # truncate header/partial page
    with pytest.raises(sqlite3.DatabaseError):
        PolicyStore(db).get_active_policy("cipherus-treasury")
