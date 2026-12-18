from __future__ import annotations

import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from cipherus.key_management import (
    EV_KEY_REVOKED,
    EV_SIGN_DENIED,
    EV_SIGN_SUCCEEDED,
    EV_VERIFICATION_FAILED,
    KeyManagementError,
    KeyStoreError,
)
from cipherus.key_revocation import revoke_key
from cipherus.key_store import AUDIT_HASH_DOMAIN, ZERO_HASH, KeyStore, compute_audit_hash
from key_fixtures import NOW, TEST_PASSPHRASE, setup_team


def raw_connect(path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), isolation_level=None)
    return conn


def test_empty_audit_chain_and_checkpoint(tmp_path):
    store = KeyStore(tmp_path / "empty.sqlite3")
    verification = store.verify_audit_chain()
    assert verification.valid is True and verification.code == "ok"
    assert verification.event_count == 0 and verification.head_hash == ZERO_HASH
    assert verification.to_dict()["errors"] == []
    assert store.audit_checkpoint() == {"event_count": 0, "head_hash": ZERO_HASH}
    assert store.get_audit_events() == []
    assert store.last_audit_event() is None
    assert store.verify_audit_chain(expected_count=0, expected_head=ZERO_HASH).valid is True
    # Invalid checkpoint arguments fail explicitly.
    with pytest.raises(KeyStoreError) as exc:
        store.verify_audit_chain(expected_head="xyz")
    assert exc.value.code == "invalid_checkpoint"
    with pytest.raises(KeyStoreError) as exc:
        store.verify_audit_chain(expected_count=-1)
    assert exc.value.code == "invalid_checkpoint"


def test_lifecycle_audit_events_form_a_contiguous_hash_chain(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    service.sign_with_key(env["treasury"]["key"]["key_id"], b"payload", required_role="treasury", now=NOW + 5, operation_ref="op:1")
    service.revoke_role("admin-primary", "risk-1", "risk", reason="test revoke", now=NOW + 6)
    events = store.get_audit_events()
    assert len(events) == int(store.audit_checkpoint()["event_count"]) > 10
    assert [event["seq"] for event in events] == list(range(1, len(events) + 1))
    previous = ZERO_HASH
    seen_ids = set()
    for event in events:
        assert event["event_id"].startswith("kevt_") and event["event_id"] not in seen_ids
        seen_ids.add(event["event_id"])
        assert event["previous_event_hash"] == previous
        assert len(event["event_hash"]) == 64
        assert event["event_hash"] == compute_audit_hash(event)
        assert isinstance(event["details"], dict)
        previous = event["event_hash"]
    assert events[-1]["event_hash"] == store.audit_checkpoint()["head_hash"]
    assert store.verify_audit_chain().valid is True
    assert store.verify_audit_chain(expected_count=len(events), expected_head=events[-1]["event_hash"]).valid is True
    # Domain separation constant is part of the hash definition, not stored plaintext data.
    assert AUDIT_HASH_DOMAIN == b"CIPHERUS-KEY-AUDIT-V1\n"

    types = [event["event_type"] for event in events]
    for required in (
        "PROVIDER_REGISTERED", "IDENTITY_CREATED", "KEY_GENERATED", "KEY_REGISTERED", "KEY_ACTIVATED",
        "ROLE_ASSIGNED", EV_SIGN_SUCCEEDED, "ROLE_REVOKED",
    ):
        assert required in types
    sign_event = next(event for event in events if event["event_type"] == EV_SIGN_SUCCEEDED)
    assert sign_event["actor_identity_id"] is None
    assert sign_event["identity_id"] == "treasury-1"
    assert sign_event["key_id"] == env["treasury"]["key"]["key_id"]
    assert sign_event["timestamp"] == NOW + 5 and sign_event["operation_ref"] == "op:1"
    assert sign_event["details"] == {
        "message_sha256": hashlib.sha256(b"payload").hexdigest(),
        "message_length": 7,
        "purpose": "approval",
        "role": "treasury",
    }
    role_event = next(
        event for event in events if event["event_type"] == "ROLE_ASSIGNED" and event["identity_id"] == "treasury-1"
    )
    assert role_event["actor_identity_id"] == "admin-primary" and role_event["identity_id"] == "treasury-1"
    # Filters work and never mutate.
    assert store.get_audit_events(key_id=env["treasury"]["key"]["key_id"], event_type=EV_SIGN_SUCCEEDED) == [sign_event]
    assert all(event["identity_id"] == "risk-1" for event in store.get_audit_events(identity_id="risk-1"))
    assert store.get_audit_events(limit=2) == events[:2]
    with pytest.raises(KeyStoreError):
        store.get_audit_events(limit=0)
    with pytest.raises(KeyStoreError):
        store.get_audit_events(key_id="")


def test_audit_and_status_history_tables_are_append_only(tmp_path):
    env = setup_team(tmp_path)
    db = tmp_path / "kms.sqlite3"
    conn = raw_connect(db)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE key_audit_events SET details_json = '{}' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM key_audit_events WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE key_status_history SET new_status = 'REVOKED' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM key_status_history WHERE seq = 1")
    finally:
        conn.close()
    assert env["store"].verify_audit_chain().valid is True
    assert env["store"].get_audit_events()[0]["event_type"] == "PROVIDER_REGISTERED"


def _drop_audit_triggers(db_path):
    conn = raw_connect(db_path)
    try:
        conn.execute("DROP TRIGGER IF EXISTS key_audit_events_no_update")
        conn.execute("DROP TRIGGER IF EXISTS key_audit_events_no_delete")
    finally:
        conn.close()


def test_modified_audit_event_is_detected(tmp_path):
    env = setup_team(tmp_path)
    store = env["store"]
    assert store.verify_audit_chain().valid is True
    _drop_audit_triggers(tmp_path / "kms.sqlite3")
    conn = raw_connect(tmp_path / "kms.sqlite3")
    try:
        conn.execute("UPDATE key_audit_events SET details_json = ? WHERE seq = 3", (json.dumps({"tampered": True}),))
    finally:
        conn.close()
    verification = store.verify_audit_chain()
    assert verification.valid is False
    codes = {error["code"] for error in verification.errors}
    assert "event_hash_mismatch" in codes
    # Next event's previous-hash link no longer matches the modified event's stored hash chain semantics.
    assert any(error["seq"] == 3 for error in verification.errors)
    assert verification.code == "event_hash_mismatch"


def test_deleted_audit_event_is_detected(tmp_path):
    env = setup_team(tmp_path)
    store = env["store"]
    total = store.audit_checkpoint()["event_count"]
    _drop_audit_triggers(tmp_path / "kms.sqlite3")
    conn = raw_connect(tmp_path / "kms.sqlite3")
    try:
        conn.execute("DELETE FROM key_audit_events WHERE seq = 2")
    finally:
        conn.close()
    verification = store.verify_audit_chain()
    assert verification.valid is False
    codes = {error["code"] for error in verification.errors}
    assert "previous_hash_mismatch" in codes
    assert verification.event_count == total - 1
    # Sequence gap is reported where contiguous numbering breaks (seq jumps 1 -> 3).
    assert any(error["seq"] == 3 and error["code"] == "previous_hash_mismatch" for error in verification.errors)


def test_chain_truncation_is_detected_relative_to_trusted_checkpoint(tmp_path):
    env = setup_team(tmp_path)
    store = env["store"]
    checkpoint = store.audit_checkpoint()
    total = checkpoint["event_count"]
    head = checkpoint["head_hash"]
    _drop_audit_triggers(tmp_path / "kms.sqlite3")
    conn = raw_connect(tmp_path / "kms.sqlite3")
    try:
        conn.execute("DELETE FROM key_audit_events WHERE seq >= ?", (total - 1,))
    finally:
        conn.close()
    # Without an external checkpoint the shortened chain is internally consistent...
    plain = store.verify_audit_chain()
    assert plain.valid is True and plain.event_count == total - 2
    # ...but a trusted checkpoint detects truncation/replacement.
    checked = store.verify_audit_chain(expected_count=total, expected_head=head)
    assert checked.valid is False
    codes = {error["code"] for error in checked.errors}
    assert {"checkpoint_event_count_mismatch", "chain_truncated", "checkpoint_head_mismatch"} <= codes
    assert checked.code == "checkpoint_event_count_mismatch"
    # Head-only checkpoint also detects truncation.
    head_only = store.verify_audit_chain(expected_head=head)
    assert head_only.valid is False and head_only.code == "checkpoint_head_mismatch"


def test_full_database_replacement_is_detected_only_with_trusted_checkpoint(tmp_path):
    env = setup_team(tmp_path)
    old_checkpoint = env["store"].audit_checkpoint()
    # Build an independently valid but different database (simulating full replacement).
    replacement = KeyStore(tmp_path / "replacement.sqlite3")
    replacement.append_audit("IDENTITY_CREATED", timestamp=NOW, identity_id="attacker-identity", actor_identity_id="bootstrap:local-operator", details={"display_name": "Replacement"})
    fresh = replacement.verify_audit_chain()
    assert fresh.valid is True and fresh.head_hash != ZERO_HASH
    # An attacker who swaps in the alternate database passes checkpoint-free verification...
    assert replacement.verify_audit_chain().valid is True
    stored = KeyStore(tmp_path / "kms.sqlite3")
    # ...but fails against the externally anchored checkpoint of the original chain.
    anchored = replacement.verify_audit_chain(expected_head=old_checkpoint["head_hash"], expected_count=old_checkpoint["event_count"])
    assert anchored.valid is False
    assert stored.verify_audit_chain(expected_head=old_checkpoint["head_hash"], expected_count=old_checkpoint["event_count"]).valid is True


def test_audit_details_validation_and_append_conflicts(tmp_path):
    store = KeyStore(tmp_path / "audit.sqlite3")
    for details, code in (
        ("not dict", "invalid_audit_details"),
        ({"bad": b"bytes"}, "invalid_audit_details"),
        ({"bad": {"nested": "object"}}, "invalid_audit_details"),
        ({"bad": 1.5}, "invalid_audit_details"),
        ({"": "empty key"}, "invalid_audit_details"),
        ({"huge": "x" * 10000}, "audit_details_too_large"),
    ):
        with pytest.raises(KeyStoreError) as exc:
            store.append_audit("TEST_EVENT", timestamp=NOW, details=details)  # type: ignore[arg-type]
        assert exc.value.code == code, code
    assert store.audit_checkpoint()["event_count"] == 0
    for kwargs, code in (
        (dict(event_type="lowercase"), "invalid_audit_event"),
        (dict(event_type="BAD EVENT"), "invalid_audit_event"),
        (dict(event_type=""), "invalid_audit_event"),
        (dict(event_type="TEST_EVENT", timestamp=-1), "invalid_audit_event"),
        (dict(event_type="TEST_EVENT", key_id=""), "invalid_audit_event"),
        (dict(event_type="TEST_EVENT", identity_id=5), "invalid_audit_event"),
        (dict(event_type="TEST_EVENT", event_id="x" * 129), "invalid_audit_event"),
    ):
        params = {"timestamp": NOW}
        params.update(kwargs)
        event_type = params.pop("event_type")
        with pytest.raises(KeyStoreError) as exc:
            store.append_audit(event_type, **params)
        assert exc.value.code == code, code
    first = store.append_audit("TEST_EVENT", timestamp=NOW, key_id="key_1", identity_id="alice", actor_identity_id="admin", details={"list": ["a", 1, True, None], "flag": True})
    assert first["seq"] == 1 and first["previous_event_hash"] == ZERO_HASH
    with pytest.raises(KeyStoreError) as exc:
        store.append_audit("TEST_EVENT", timestamp=NOW, details={"ok": "value"}, event_id=first["event_id"])
    assert exc.value.code == "audit_append_conflict"
    # A failed/rolled-back transaction leaves no audit event behind (atomicity with lifecycle ops).
    with pytest.raises(RuntimeError):
        with store.atomic() as conn:
            store.append_audit_conn(conn, "ROLLED_BACK_EVENT", timestamp=NOW, details={"x": 1})
            raise RuntimeError("abort")
    assert store.audit_checkpoint()["event_count"] == 1
    assert store.verify_audit_chain().valid is True


def test_concurrent_audit_appends_form_single_chain(tmp_path):
    store = KeyStore(tmp_path / "concurrent.sqlite3")

    def append(index: int):
        return store.append_audit("CONCURRENT_EVENT", timestamp=NOW + index, key_id=f"key_{index % 4}", details={"index": index})

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(append, range(40)))
    assert sorted(event["seq"] for event in results) == list(range(1, 41))
    verification = store.verify_audit_chain()
    assert verification.valid is True and verification.event_count == 40
    events = store.get_audit_events()
    assert [event["seq"] for event in events] == list(range(1, 41))
    assert len({event["event_id"] for event in events}) == 40
    assert len({event["event_hash"] for event in events}) == 40


def test_concurrent_revocation_and_signing_are_linearized(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    key_id = env["treasury"]["key"]["key_id"]

    def sign(index: int):
        try:
            result = service.sign_with_key(key_id, f"message-{index}".encode(), required_role="treasury", now=NOW + 100)
            return ("signed", result.audit_event_id)
        except KeyManagementError as exc:
            return ("denied", exc.code)

    with ThreadPoolExecutor(max_workers=9) as pool:
        revoke_future = pool.submit(revoke_key, service, "admin-primary", key_id, reason="race test", now=NOW + 100)
        sign_futures = [pool.submit(sign, index) for index in range(24)]
        revoke_result = revoke_future.result()
        sign_results = [future.result() for future in sign_futures]

    assert revoke_result["status"] == "REVOKED"
    events = store.get_audit_events()
    revoke_seq = next(event["seq"] for event in events if event["event_type"] == EV_KEY_REVOKED and event["key_id"] == key_id)
    successes = [event for event in events if event["event_type"] == EV_SIGN_SUCCEEDED and event["key_id"] == key_id]
    denied = [event for event in events if event["event_type"] == EV_SIGN_DENIED and event["key_id"] == key_id]
    # Every signature that succeeded was authorized before the revocation committed...
    assert all(event["seq"] < revoke_seq for event in successes)
    # ...and every denied attempt was serialized after the revocation took effect.
    assert all(event["seq"] > revoke_seq for event in denied)
    assert all(error == "key_revoked" for status, error in sign_results if status == "denied")
    assert len(successes) + len(denied) == 24
    assert len([r for r in sign_results if r[0] == "signed"]) == len(successes)
    assert store.verify_audit_chain().valid is True
    # Even signatures that succeeded before revocation cannot authorize a new approval now.
    after = store.get_key(key_id)
    assert after["status"] == "REVOKED"


def test_audit_contains_no_secrets_private_keys_or_document_content(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    secret_message = b"TOP-SECRET-FINANCIAL-DOCUMENT-CONTENT"
    service.sign_with_key(
        env["treasury"]["key"]["key_id"], secret_message, required_role="treasury", now=NOW + 1,
        operation_ref="intent:INV-SECRET-1", details={"intent_id": "INV-SECRET-1"},
    )
    events = store.get_audit_events()
    serialized = json.dumps(events)
    assert TEST_PASSPHRASE not in serialized
    assert "TOP-SECRET-FINANCIAL-DOCUMENT-CONTENT" not in serialized
    assert "PRIVATE KEY" not in serialized
    # Message digest and length are recorded instead of content.
    sign_event = next(event for event in events if event["event_type"] == EV_SIGN_SUCCEEDED)
    assert sign_event["details"]["message_sha256"] == hashlib.sha256(secret_message).hexdigest()
    assert sign_event["details"]["message_length"] == len(secret_message)
    # Audit database itself has no passphrase/private key/ciphertext markers.
    raw = (tmp_path / "kms.sqlite3").read_bytes()
    assert TEST_PASSPHRASE.encode() not in raw
    assert b"BEGIN PRIVATE KEY" not in raw and b"ciphertext" not in raw
    # Provider envelope is encrypted and contains no plaintext seed or passphrase.
    envelope_text = next((tmp_path / "kms-keys" / "keys").glob("*.key.json")).read_text(encoding="utf-8")
    assert TEST_PASSPHRASE not in envelope_text and "PRIVATE KEY" not in envelope_text


def test_verification_failure_events_are_recorded(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    event = service.record_verification_failure(
        "unknown_approver_key", operation_ref="approval_verification:INV-1", key_id="key_unknown",
        identity_id=None, details={"intent_id": "INV-1", "decision_id": "pd_x"}, now=NOW + 3,
    )
    assert event["event_type"] == EV_VERIFICATION_FAILED and event["reason_code"] == "unknown_approver_key"
    assert event["timestamp"] == NOW + 3 and event["details"]["decision_id"] == "pd_x"
    with pytest.raises(KeyManagementError) as exc:
        service.record_verification_failure("", now=NOW)
    assert exc.value.code == "invalid_reason"
    assert store.verify_audit_chain().valid is True
