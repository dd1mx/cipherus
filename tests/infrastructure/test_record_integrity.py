"""Milestone 008: reusable record integrity journal mechanics."""

from __future__ import annotations

import sqlite3

import pytest

from cipherus.record_integrity import (
    RECORD_INTEGRITY_SCHEMA,
    ZERO_HASH,
    RecordIntegrityError,
    append_record_version,
    append_tombstone,
    canonical_json,
    content_hash,
    inspect_record,
    journal_hash_at_seq,
    journal_head,
    verify_journal,
)


def make_db(tmp_path):
    path = tmp_path / "journal.sqlite3"
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.executescript(RECORD_INTEGRITY_SCHEMA)
    return conn


def test_record_creation_transition_and_historical_versions_verify(tmp_path):
    conn = make_db(tmp_path)
    conn.execute("BEGIN IMMEDIATE")
    v1 = append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000, "status": "approved"}, now=10)
    v2 = append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000, "status": "broadcast"}, now=11)
    v3 = append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000, "status": "confirmed"}, now=12)
    conn.execute("COMMIT")
    assert [v1["record_version"], v2["record_version"], v3["record_version"]] == [1, 2, 3]
    assert v1["previous_version_hash"] == ZERO_HASH
    assert v2["previous_version_hash"] == v1["envelope_hash"]
    assert v3["previous_version_hash"] == v2["envelope_hash"]
    assert v1["created_at"] == 10 and v3["updated_at"] == 12
    assert v1["integrity_algorithm"] == "sha256-canonical-json-v1"
    live = {"pi_1": {"amount_zatoshis": 20_000, "status": "confirmed"}}
    report = verify_journal(conn, record_types=("PAYMENT",), live_records={"PAYMENT": live})
    assert report.valid is True
    assert report.journal_entries == 3 and report.records_checked == 1
    assert report.head_hash == v3["journal_hash"]
    assert journal_hash_at_seq(conn, 1) == v1["journal_hash"]
    assert journal_hash_at_seq(conn, 3) == v3["journal_hash"]
    assert journal_head(conn) == {"count": 3, "head_hash": v3["journal_hash"]}
    info = inspect_record(conn, "PAYMENT", "pi_1")
    assert info["found"] is True and info["valid_chain_locally"] is True and len(info["versions"]) == 3
    # Idempotent append of identical content returns the latest entry without a new row.
    again = append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000, "status": "confirmed"}, now=99)
    assert again["record_version"] == 3 and journal_head(conn)["count"] == 3


def test_modified_live_record_and_missing_evidence_are_detected(tmp_path):
    conn = make_db(tmp_path)
    append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000, "status": "approved"}, now=10)
    # Tampered amount.
    report = verify_journal(conn, record_types=("PAYMENT",), live_records={"PAYMENT": {"pi_1": {"amount_zatoshis": 1, "status": "approved"}}})
    assert report.valid is False and any(e["code"] == "record_content_mismatch" for e in report.errors)
    # Live record with no integrity evidence.
    report2 = verify_journal(conn, record_types=("PAYMENT",), live_records={"PAYMENT": {"pi_2": {"amount_zatoshis": 100}}})
    assert report2.valid is False and any(e["code"] == "missing_integrity_evidence" for e in report2.errors)
    # Journal latest version references a live record that is missing.
    report3 = verify_journal(conn, record_types=("PAYMENT",), live_records={"PAYMENT": {}})
    assert report3.valid is False and any(e["code"] == "missing_live_record" for e in report3.errors)


def test_tombstone_versions_allow_legitimate_deletion_and_detect_resurrection(tmp_path):
    conn = make_db(tmp_path)
    append_record_version(conn, "INVOICE_RECORD", "inv_1", {"record_id": "inv_1", "risk": "LOW"}, now=10)
    tomb = append_tombstone(conn, "INVOICE_RECORD", "inv_1", now=20)
    assert tomb["record_version"] == 2 and tomb["deleted"] == 1 and tomb["previous_version_hash"] != ZERO_HASH
    # Tombstoned record absent -> valid.
    report = verify_journal(conn, record_types=("INVOICE_RECORD",), live_records={"INVOICE_RECORD": {}})
    assert report.valid is True
    # Tombstoned record still present -> detected.
    report2 = verify_journal(conn, record_types=("INVOICE_RECORD",), live_records={"INVOICE_RECORD": {"inv_1": {"record_id": "inv_1"}}})
    assert report2.valid is False and any(e["code"] == "deleted_record_present" for e in report2.errors)
    # Re-appending live content after deletion is a new version (not silently version 1).
    revived = append_record_version(conn, "INVOICE_RECORD", "inv_1", {"record_id": "inv_1", "risk": "LOW"}, now=30)
    assert revived["record_version"] == 3 and revived["deleted"] == 0
    # Tombstoning the revived record creates the next linked version.
    final_tomb = append_tombstone(conn, "INVOICE_RECORD", "inv_1", now=31)
    assert final_tomb["record_version"] == 4 and final_tomb["previous_version_hash"] == revived["envelope_hash"]
    assert append_tombstone(conn, "INVOICE_RECORD", "inv_1", now=32)["record_version"] == 4


def test_journal_append_only_triggers_and_tamper_detection(tmp_path):
    conn = make_db(tmp_path)
    v1 = append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000}, now=10)
    v2 = append_record_version(conn, "PAYMENT", "pi_1", {"amount_zatoshis": 20_000, "status": "broadcast"}, now=11)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE record_integrity_journal SET content_hash = ? WHERE seq = 1", ("0" * 64,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM record_integrity_journal WHERE seq = 2")
    # Duplicate record version blocked by UNIQUE constraint.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO record_integrity_journal (record_type, record_id, schema_version, record_version, content_hash, "
            "previous_version_hash, envelope_hash, integrity_algorithm, deleted, created_at, updated_at, timestamp, "
            "previous_journal_hash, journal_hash) VALUES ('PAYMENT','pi_1','1',2,?,?,?,'sha256-canonical-json-v1',0,10,11,11,?,?)",
            (v2["content_hash"], v2["previous_version_hash"], v2["envelope_hash"], v2["previous_journal_hash"], "f" * 64),
        )
    # Simulate a privileged attacker who drops triggers and deletes a journal event (missing version/seq).
    conn.execute("DROP TRIGGER record_integrity_journal_no_delete")
    conn.execute("DELETE FROM record_integrity_journal WHERE seq = 1")
    report = verify_journal(conn, record_types=("PAYMENT",), live_records={"PAYMENT": {"pi_1": {"amount_zatoshis": 20_000, "status": "broadcast"}}})
    assert report.valid is False
    codes = {error["code"] for error in report.errors}
    assert {"journal_sequence_gap", "journal_link_mismatch", "missing_record_version"} & codes


def test_reordered_events_and_modified_history_are_detected(tmp_path):
    conn = make_db(tmp_path)
    v1 = append_record_version(conn, "PAYMENT", "pi_1", {"status": "approved"}, now=10)
    v2 = append_record_version(conn, "PAYMENT", "pi_1", {"status": "broadcast"}, now=11)
    v3 = append_record_version(conn, "PAYMENT", "pi_2", {"status": "approved"}, now=12)
    conn.execute("DROP TRIGGER record_integrity_journal_no_update")
    # Reorder seq of first two entries (make seq 1 -> 100 temporarily to avoid uniqueness, then swap).
    conn.execute("UPDATE record_integrity_journal SET seq = 100 WHERE seq = 1")
    conn.execute("UPDATE record_integrity_journal SET seq = 1 WHERE seq = 2")
    conn.execute("UPDATE record_integrity_journal SET seq = 2 WHERE seq = 100")
    report = verify_journal(conn, record_types=("PAYMENT",))
    assert report.valid is False
    codes = {error["code"] for error in report.errors}
    assert {"journal_link_mismatch", "journal_hash_mismatch"} & codes


def test_canonical_content_rejects_non_finite_and_unsupported_values_and_hashes_floats_deterministically(tmp_path):
    a = {"amount_zatoshis": 20_000, "feature_coverage": 0.55, "nested": [1, "x", True, None]}
    b = {"nested": [1, "x", True, None], "feature_coverage": 0.55, "amount_zatoshis": 20_000}
    assert canonical_json(a) == canonical_json(b)
    assert "0.55" in canonical_json(a) and "__cipherus_float__" in canonical_json(a)
    assert content_hash("PAYMENT", a) == content_hash("PAYMENT", b)
    # Domain separation: same content in another record type gives a different hash.
    assert content_hash("PAYMENT", a) != content_hash("FRAUD_ASSESSMENT", a)
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(RecordIntegrityError) as exc:
            canonical_json({"x": bad})
        assert exc.value.code == "invalid_content"
    with pytest.raises(RecordIntegrityError):
        canonical_json({"x": object()})
    conn = make_db(tmp_path)
    for bad_type, bad_id in (("lowercase", "x"), ("", "x"), ("PAYMENT", ""), ("PAYMENT", "x" * 600)):
        with pytest.raises(RecordIntegrityError):
            append_record_version(conn, bad_type, bad_id, {"a": 1}, now=1)
    with pytest.raises(RecordIntegrityError):
        append_record_version(conn, "PAYMENT", "p", {"a": 1}, now=-1)
    with pytest.raises(RecordIntegrityError):
        append_record_version(conn, "PAYMENT", "p", {"a": 1}, now=1, deleted=True)
    with pytest.raises(RecordIntegrityError):
        append_record_version(conn, "PAYMENT", "p", None, now=1)


def test_interleaved_record_types_share_one_valid_journal_chain(tmp_path):
    conn = make_db(tmp_path)
    append_record_version(conn, "PAYMENT", "pi_1", {"status": "approved"}, now=10)
    append_record_version(conn, "BUDGET_RESERVATION", "pd_1", {"amount": 100, "status": "reserved"}, now=11)
    append_record_version(conn, "PAYMENT", "pi_1", {"status": "broadcast"}, now=12)
    append_record_version(conn, "BUDGET_RESERVATION", "pd_1", {"amount": 100, "status": "committed"}, now=13)
    report = verify_journal(
        conn,
        record_types=("PAYMENT", "BUDGET_RESERVATION"),
        live_records={
            "PAYMENT": {"pi_1": {"status": "broadcast"}},
            "BUDGET_RESERVATION": {"pd_1": {"amount": 100, "status": "committed"}},
        },
    )
    assert report.valid is True and report.journal_entries == 4 and report.records_checked == 2
    # Verify a subset of types still validates full journal chain.
    subset = verify_journal(conn, record_types=("PAYMENT",))
    assert subset.valid is True
