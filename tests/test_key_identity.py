from __future__ import annotations

import pytest

from cipherus.identity import (
    ROLE_ADMINISTRATOR,
    effective_key_status,
    validate_display_name,
    validate_identity_id,
    validate_purpose,
    validate_role,
)
from cipherus.key_management import (
    EV_IDENTITY_CREATED,
    EV_IDENTITY_STATUS_CHANGED,
    EV_KEY_ACTIVATED,
    EV_KEY_GENERATED,
    EV_KEY_REGISTERED,
    EV_PROVIDER_REGISTERED,
    EV_ROLE_ASSIGNED,
    EV_ROLE_REVOKED,
    KeyManagementError,
    KeyStoreError,
)
from cipherus.key_provider import (
    STATUS_ACTIVE,
    STATUS_EXPIRED,
    STATUS_PENDING,
)
from key_fixtures import NOW, TEST_PASSPHRASE, bootstrap, make_service, provision_approver


def test_bootstrap_administrator_creates_identity_key_role_and_audit(tmp_path):
    service, store, provider = make_service(tmp_path)
    result = bootstrap(service, now=NOW)
    admin = result["identity"]
    key = result["key"]
    assignment = result["role_assignment"]
    assert admin["identity_id"] == "admin-primary" and admin["status"] == "ACTIVE"
    assert admin["created_by"] == "bootstrap:local-operator"
    assert key["identity_id"] == "admin-primary" and key["status"] == STATUS_ACTIVE
    assert key["purpose"] == "approval" and key["activated_at"] == NOW
    assert key["provider_id"] == provider.provider_id
    assert key["provider_type"] == "local_software" and key["security_level"] == "software_encrypted_local"
    assert key["material_deleted"] is False
    assert len(key["public_key"]) == 43  # 32-byte Ed25519 public key in unpadded base64url
    assert assignment["role"] == ROLE_ADMINISTRATOR
    assert assignment["granted_by"] == "bootstrap:local-operator"
    assert assignment["assigned_at"] == NOW
    assert result["security_level"] == "software_encrypted_local"

    events = store.get_audit_events()
    event_types = [event["event_type"] for event in events]
    assert EV_PROVIDER_REGISTERED in event_types
    assert event_types.count(EV_IDENTITY_CREATED) == 1
    assert event_types.count(EV_KEY_GENERATED) == 1
    assert event_types.count(EV_KEY_REGISTERED) == 1
    assert event_types.count(EV_KEY_ACTIVATED) == 1
    assert event_types.count(EV_ROLE_ASSIGNED) == 1
    assert store.list_status_history(key["key_id"])[0]["new_status"] == STATUS_ACTIVE
    assert store.verify_audit_chain().valid is True

    # Second bootstrap is refused.
    with pytest.raises(KeyManagementError) as exc:
        service.bootstrap_administrator("admin-two", "Second Admin", now=NOW)
    assert exc.value.code == "bootstrap_already_initialized"
    with pytest.raises(KeyManagementError) as exc:
        service.bootstrap_administrator("BAD ID", "Bad", now=NOW)
    assert exc.value.code == "invalid_identity_id"


def test_create_identity_requires_authorized_administrator(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    created = service.create_identity("admin-primary", "issuer-1", "Issuer One", notes="vendor", now=NOW + 1)
    assert created["identity_id"] == "issuer-1" and created["created_by"] == "admin-primary"
    assert created["notes"] == "vendor" and created["status"] == "ACTIVE"
    events = store.get_audit_events(event_type=EV_IDENTITY_CREATED)
    assert events[-1]["identity_id"] == "issuer-1" and events[-1]["actor_identity_id"] == "admin-primary"

    # Unknown actor.
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("ghost-admin", "issuer-2", "Issuer Two", now=NOW)
    assert exc.value.code == "actor_unknown"
    # Known identity without administrator role.
    provision_approver(service, "treasury-1", "treasury")
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("treasury-1", "issuer-2", "Issuer Two", now=NOW)
    assert exc.value.code == "actor_not_authorized"
    # Caller-supplied role/name claims grant nothing.
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("treasury-1", "issuer-2", "Issuer Two", now=NOW)
    assert exc.value.code == "actor_not_authorized"
    # Invalid arguments by the administrator.
    for identity_id, code in (("A", "invalid_identity_id"), ("1abc", "invalid_identity_id"), ("bad id", "invalid_identity_id"), ("a", "invalid_identity_id")):
        with pytest.raises(KeyManagementError) as exc:
            service.create_identity("admin-primary", identity_id, "Valid Name", now=NOW)
        assert exc.value.code == code
    for name in ("", "   ", "x" * 201, "bad\x00name"):
        with pytest.raises(KeyManagementError) as exc:
            service.create_identity("admin-primary", "issuer-valid", name, now=NOW)
        assert exc.value.code == "invalid_display_name"
    with pytest.raises(KeyStoreError) as exc:
        service.create_identity("admin-primary", "issuer-1", "Duplicate", now=NOW)
    assert exc.value.code == "identity_exists"
    assert len([i for i in store.list_identities() if i["identity_id"] == "issuer-1"]) == 1


def test_actor_without_active_or_with_suspended_revoked_identity_cannot_administer(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    # Administrator identity without an active key cannot act.
    service.create_identity("admin-primary", "admin-2", "Second Admin", now=NOW)
    service.assign_role("admin-primary", "admin-2", "administrator", now=NOW)
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("admin-2", "x-identity", "X", now=NOW)
    assert exc.value.code == "actor_has_no_active_key"
    # Give admin-2 a PENDING key: still not authorized.
    pending = service.generate_key("admin-primary", "admin-2", now=NOW, activate=False)
    assert pending["status"] == STATUS_PENDING
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("admin-2", "x-identity", "X", now=NOW)
    assert exc.value.code == "actor_has_no_active_key"
    service.activate_key("admin-primary", pending["key_id"], now=NOW)
    assert service.create_identity("admin-2", "x-identity", "X", now=NOW)["created_by"] == "admin-2"

    # Suspended admin identity is rejected.
    service.set_identity_status("admin-primary", "admin-2", "SUSPENDED", reason="test", now=NOW)
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("admin-2", "y-identity", "Y", now=NOW)
    assert exc.value.code == "actor_suspended"
    # Revoked admin identity is rejected.
    service.set_identity_status("admin-primary", "admin-2", "REVOKED", reason="test", now=NOW)
    with pytest.raises(KeyManagementError) as exc:
        service.create_identity("admin-2", "y-identity", "Y", now=NOW)
    assert exc.value.code == "actor_revoked"
    # Self-lockout is refused.
    with pytest.raises(KeyManagementError) as exc:
        service.set_identity_status("admin-primary", "admin-primary", "SUSPENDED", reason="test", now=NOW)
    assert exc.value.code == "self_lockout_refused"
    # Status change requires a reason and valid status.
    with pytest.raises(KeyManagementError) as exc:
        service.set_identity_status("admin-primary", "x-identity", "SUSPENDED", reason="  ", now=NOW)
    assert exc.value.code == "reason_required"
    with pytest.raises(KeyManagementError) as exc:
        service.set_identity_status("admin-primary", "x-identity", "PENDING", reason="test", now=NOW)
    assert exc.value.code == "invalid_identity_status"
    with pytest.raises(KeyStoreError) as exc:
        service.set_identity_status("admin-primary", "nobody", "SUSPENDED", reason="test", now=NOW)
    assert exc.value.code == "identity_not_found"


def test_assign_role_binding_metadata_duplicates_and_revocation(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    service.create_identity("admin-primary", "alice", "Alice Approver", now=NOW)
    before = NOW + 5
    assignment = service.assign_role("admin-primary", "alice", "treasury", reason="appointed by board", now=before)
    assert assignment["identity_id"] == "alice" and assignment["role"] == "treasury"
    assert assignment["granted_by"] == "admin-primary" and assignment["reason"] == "appointed by board"
    assert assignment["assigned_at"] == before and assignment["revoked_at"] is None
    events = store.get_audit_events(event_type=EV_ROLE_ASSIGNED)
    assert events[-1]["actor_identity_id"] == "admin-primary" and events[-1]["reason_code"] is None
    assert events[-1]["details"] == {"role": "treasury", "reason": "appointed by board"}

    # Multiple different roles on one identity are allowed.
    second = service.assign_role("admin-primary", "alice", "compliance", reason="dual role", now=NOW)
    assert {row["role"] for row in service.list_roles("alice")} == {"treasury", "compliance"}
    # Duplicate active role is rejected (conflicting assignment).
    with pytest.raises(KeyStoreError) as exc:
        service.assign_role("admin-primary", "alice", "treasury", now=NOW)
    assert exc.value.code == "role_already_assigned"
    # Invalid role / unknown identity.
    with pytest.raises(KeyManagementError) as exc:
        service.assign_role("admin-primary", "alice", "superadmin", now=NOW)
    assert exc.value.code == "invalid_role"
    with pytest.raises(KeyStoreError) as exc:
        service.assign_role("admin-primary", "nobody", "treasury", now=NOW)
    assert exc.value.code == "identity_not_found"
    # Granting the administrator role without being an administrator fails.
    with pytest.raises(KeyManagementError) as exc:
        service.assign_role("alice", "alice", "administrator", now=NOW)
    assert exc.value.code == "actor_not_authorized"
    # Revoke role: requires reason, only active assignment can be revoked.
    with pytest.raises(KeyManagementError) as exc:
        service.revoke_role("admin-primary", "alice", "treasury", reason="", now=NOW)
    assert exc.value.code == "reason_required"
    revoked = service.revoke_role("admin-primary", "alice", "treasury", reason="role ended", now=NOW + 20)
    assert revoked["role"] == "treasury" and revoked["revoked_at"] == NOW + 20
    assert [row["role"] for row in service.list_roles("alice")] == ["compliance"]
    assert len(service.list_roles("alice", active_only=False)) == 2
    with pytest.raises(KeyStoreError) as exc:
        service.revoke_role("admin-primary", "alice", "treasury", reason="again", now=NOW + 21)
    assert exc.value.code == "role_assignment_not_found"
    # Re-assigning after revocation is allowed and preserves the revoked record.
    reassigned = service.assign_role("admin-primary", "alice", "treasury", reason="reappointed", now=NOW + 30)
    assert reassigned["assignment_id"] != assignment["assignment_id"]
    assert len(service.list_roles("alice", active_only=False)) == 3
    audit_types = [event["event_type"] for event in store.get_audit_events(identity_id="alice")]
    assert audit_types.count(EV_ROLE_ASSIGNED) == 3 and audit_types.count(EV_ROLE_REVOKED) == 1
    assert store.verify_audit_chain().valid is True


def test_role_revocation_is_checked_at_signing_time(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    approver = provision_approver(service, "treasury-1", "treasury")
    key_id = approver["key"]["key_id"]
    message = b"sign me"
    signature = service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 1)
    assert signature.identity_id == "treasury-1" and signature.role == "treasury"
    # Role not held -> denied and audited.
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, message, required_role="compliance", now=NOW + 2)
    assert exc.value.code == "role_not_authorized"
    assert store.get_audit_events(event_type="SIGN_DENIED")[-1]["reason_code"] == "role_not_authorized"
    # Revoke role -> new signatures denied; historical verification of the old approval is separate.
    service.revoke_role("admin-primary", "treasury-1", "treasury", reason="left organization", now=NOW + 10)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 11)
    assert exc.value.code == "role_not_authorized"
    # Signing without a role requirement still works for a key of an identity with another active role.
    service.assign_role("admin-primary", "treasury-1", "risk", reason="moved role", now=NOW + 12)
    assert service.sign_with_key(key_id, message, required_role="risk", now=NOW + 13).role == "risk"
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 13)
    assert exc.value.code == "role_not_authorized"


def test_generate_key_lifecycle_constraints_and_duplicate_public_key(tmp_path):
    service, store, provider = make_service(tmp_path)
    bootstrap(service)
    service.create_identity("admin-primary", "alice", "Alice", now=NOW)
    key = service.generate_key("admin-primary", "alice", key_id="key_alice_1", now=NOW)
    assert key["status"] == STATUS_ACTIVE and key["activated_at"] == NOW
    assert key["expires_at"] is None and key["identity_id"] == "alice"
    # Only one ACTIVE key per identity+purpose.
    with pytest.raises(KeyStoreError) as exc:
        service.generate_key("admin-primary", "alice", key_id="key_alice_2", now=NOW)
    assert exc.value.code == "active_key_exists"
    assert store.get_key("key_alice_2") is None  # provider key cleaned up on failure
    assert provider.get_key_status("key_alice_2").material_present is False
    # PENDING key can coexist; activation of a second key is blocked by the unique index.
    pending1 = service.generate_key("admin-primary", "alice", key_id="key_alice_p1", purpose="recovery", activate=False, now=NOW)
    pending2 = service.generate_key("admin-primary", "alice", key_id="key_alice_p2", purpose="recovery", activate=False, now=NOW)
    assert pending1["status"] == STATUS_PENDING and pending2["status"] == STATUS_PENDING
    activated = service.activate_key("admin-primary", "key_alice_p1", now=NOW + 1)
    assert activated["status"] == STATUS_ACTIVE and activated["activated_at"] == NOW + 1
    with pytest.raises(KeyStoreError) as exc:
        service.activate_key("admin-primary", "key_alice_p2", now=NOW + 2)
    assert exc.value.code == "active_key_exists"
    assert store.get_key("key_alice_p2")["status"] == STATUS_PENDING
    # Activating a non-pending key fails; missing key fails.
    with pytest.raises(KeyManagementError) as exc:
        service.activate_key("admin-primary", "key_alice_p1", now=NOW + 3)
    assert exc.value.code == "invalid_key_state"
    with pytest.raises(KeyStoreError) as exc:
        service.activate_key("admin-primary", "key_missing", now=NOW + 3)
    assert exc.value.code == "key_not_found"
    # Arguments and authorization.
    with pytest.raises(KeyManagementError) as exc:
        service.generate_key("admin-primary", "alice", key_id="bad key id", now=NOW)
    assert exc.value.code == "invalid_key_id"
    with pytest.raises(KeyManagementError) as exc:
        service.generate_key("admin-primary", "alice", purpose="BAD", now=NOW)
    assert exc.value.code == "invalid_purpose"
    with pytest.raises(KeyManagementError) as exc:
        service.generate_key("admin-primary", "alice", expires_at=NOW, now=NOW)
    assert exc.value.code == "invalid_expiry"
    with pytest.raises(KeyStoreError) as exc:
        service.generate_key("admin-primary", "nobody", now=NOW)
    assert exc.value.code == "identity_not_found"
    with pytest.raises(KeyManagementError) as exc:
        service.generate_key("ghost", "alice", now=NOW)
    assert exc.value.code == "actor_unknown"
    with pytest.raises(KeyStoreError) as exc:
        service.generate_key("admin-primary", "alice", key_id="key_alice_1", now=NOW)
    assert exc.value.code == "duplicate_key_id"

    # Duplicate public key registration is rejected even under a new key_id.
    existing = store.get_key("key_alice_1")
    with store.atomic() as conn:
        with pytest.raises(KeyStoreError) as exc:
            store.insert_key_conn(
                conn, key_id="key_duplicate_pub", identity_id="alice", provider_id=existing["provider_id"],
                provider_type=existing["provider_type"], security_level=existing["security_level"],
                algorithm=existing["algorithm"], public_key=existing["public_key"], purpose="other",
                status=STATUS_PENDING, created_at=NOW,
            )
        assert exc.value.code == "duplicate_public_key"
    with pytest.raises(KeyStoreError) as exc:
        store.require_key("key_does_not_exist")
    assert exc.value.code == "key_not_found"


def test_cannot_generate_key_for_suspended_identity_and_identity_status_affects_signing(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    approver = provision_approver(service, "treasury-1", "treasury")
    key_id = approver["key"]["key_id"]
    service.set_identity_status("admin-primary", "treasury-1", "SUSPENDED", reason="investigation", now=NOW + 5)
    with pytest.raises(KeyManagementError) as exc:
        service.generate_key("admin-primary", "treasury-1", now=NOW + 6)
    assert exc.value.code == "identity_not_active"
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 6)
    assert exc.value.code == "identity_suspended"
    assert service.key_status(key_id, now=NOW + 6)["registry_status"] == STATUS_ACTIVE  # key itself still active
    assert service.key_status(key_id, now=NOW + 6)["authorized_for_new_signatures"] is True  # key-level view; identity checked on sign
    service.set_identity_status("admin-primary", "treasury-1", "ACTIVE", reason="cleared", now=NOW + 7)
    assert service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 8).identity_id == "treasury-1"
    service.set_identity_status("admin-primary", "treasury-1", "REVOKED", reason="offboarded", now=NOW + 9)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 10)
    assert exc.value.code == "identity_revoked"
    assert store.get_audit_events(event_type=EV_IDENTITY_STATUS_CHANGED)[-1]["details"]["new_status"] == "REVOKED"


def test_key_expiry_is_enforced_at_signing_and_in_status_view(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    service.create_identity("admin-primary", "alice", "Alice", now=NOW)
    key = service.generate_key("admin-primary", "alice", expires_at=NOW + 50, now=NOW)
    key_id = key["key_id"]
    assert service.key_status(key_id, now=NOW)["registry_status"] == STATUS_ACTIVE
    assert service.key_status(key_id, now=NOW + 49)["registry_status"] == STATUS_ACTIVE
    assert service.key_status(key_id, now=NOW + 50)["registry_status"] == STATUS_EXPIRED
    assert service.sign_with_key(key_id, b"x", now=NOW + 49).key_id == key_id
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, b"x", now=NOW + 50)
    assert exc.value.code == "key_expired"
    assert store.get_key(key_id)["status"] == STATUS_ACTIVE  # not persisted until scheduler/status change
    expired = service.expire_due_keys(now=NOW + 50)
    assert [item["key_id"] for item in expired] == [key_id]
    assert store.get_key(key_id)["status"] == STATUS_EXPIRED
    assert store.get_audit_events(event_type="KEY_EXPIRED")[-1]["key_id"] == key_id
    # Running the scheduler again is a no-op.
    assert service.expire_due_keys(now=NOW + 100) == []
    assert effective_key_status(store.get_key(key_id), NOW + 200) == STATUS_EXPIRED


def test_unauthorized_actor_is_rejected_for_all_key_admin_operations(tmp_path):
    service, store, _ = make_service(tmp_path)
    bootstrap(service)
    alice = provision_approver(service, "alice", "treasury")
    for call in (
        lambda: service.create_identity("alice", "bob", "Bob", now=NOW),
        lambda: service.assign_role("alice", "alice", "compliance", now=NOW),
        lambda: service.revoke_role("alice", "alice", "treasury", reason="x", now=NOW),
        lambda: service.generate_key("alice", "alice", purpose="other", now=NOW),
        lambda: service.activate_key("alice", "some-key", now=NOW),
        lambda: service.set_identity_status("alice", "admin-primary", "SUSPENDED", reason="x", now=NOW),
    ):
        with pytest.raises(KeyManagementError) as exc:
            call()
        assert exc.value.code == "actor_not_authorized", exc.value.code
    assert service.sign_with_key(alice["key"]["key_id"], b"x", now=NOW).identity_id == "alice"


def test_audit_records_contain_no_secrets_and_chain_is_valid_after_admin_flow(tmp_path):
    service, store, provider = make_service(tmp_path)
    bootstrap(service, now=NOW)
    provision_approver(service, "treasury-1", "treasury", now=NOW)
    provision_approver(service, "compliance-1", "compliance", now=NOW)
    service.revoke_role("admin-primary", "compliance-1", "compliance", reason="test", now=NOW + 5)
    verification = service.verify_audit()
    assert verification.valid is True and verification.event_count > 0
    checkpoint = service.audit_checkpoint()
    assert checkpoint["event_count"] == verification.event_count and checkpoint["head_hash"] == verification.head_hash
    serialized = str(service.get_audit_events())
    assert TEST_PASSPHRASE not in serialized
    assert "PRIVATE KEY" not in serialized and "ciphertext" not in serialized
    db_bytes = (tmp_path / "kms.sqlite3").read_bytes()
    assert TEST_PASSPHRASE.encode() not in db_bytes
    assert b"BEGIN PRIVATE KEY" not in db_bytes and b"ciphertext" not in db_bytes
    provider_info = store.get_provider(provider.provider_id)
    assert provider_info["security_level"] == "software_encrypted_local"
    assert provider_info["capabilities"]["hardware_backed"] is False


def test_identity_validators():
    assert validate_identity_id("a1") == "a1"
    assert validate_identity_id("team-treasury.primary_1") == "team-treasury.primary_1"
    for bad in ("A", "1abc", "a", "-abc", "a" * 65, "has space", "", None, 5):
        with pytest.raises(KeyManagementError) as exc:
            validate_identity_id(bad)
        assert exc.value.code == "invalid_identity_id"
    assert validate_display_name("  Treasury   Approver ") == "Treasury Approver"
    for bad in ("", "   ", "x" * 201, "bad\x01name", None):
        with pytest.raises(KeyManagementError):
            validate_display_name(bad)
    assert validate_role("treasury") == "treasury" and validate_role(ROLE_ADMINISTRATOR) == "administrator"
    for bad in ("root", "TREASURY", "", None, 1):
        with pytest.raises(KeyManagementError) as exc:
            validate_role(bad)
        assert exc.value.code == "invalid_role"
    assert validate_purpose("approval") == "approval" and validate_purpose("recovery_key") == "recovery_key"
    for bad in ("Approval", "x", "bad purpose", "", None):
        with pytest.raises(KeyManagementError):
            validate_purpose(bad)
