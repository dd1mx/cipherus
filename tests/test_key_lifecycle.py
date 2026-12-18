from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import base64

from cipherus.key_management import (
    EV_KEY_DELETED,
    EV_KEY_EXPIRED,
    EV_KEY_REVOKED,
    EV_KEY_SUSPENDED,
    EV_ROTATION_ACTIVATED,
    EV_ROTATION_AUTHORIZED,
    EV_ROTATION_REQUESTED,
    EV_ROTATION_RETIRED,
    EV_ROTATION_ROLLED_BACK,
    EV_SIGN_DENIED,
    EV_SIGN_FAILED,
    EV_SIGN_SUCCEEDED,
    KeyManagementError,
    KeyStoreError,
)
from cipherus.key_provider import (
    ROTATION_ACTIVE,
    ROTATION_AUTHORIZED,
    ROTATION_FAILED,
    ROTATION_PENDING,
    ROTATION_RETIRED,
    STATUS_ACTIVE,
    STATUS_EXPIRED,
    STATUS_PENDING,
    STATUS_RETIRED,
    STATUS_REVOKED,
    STATUS_SUSPENDED,
)
from cipherus.key_revocation import delete_key_material, resume_key, revoke_key, suspend_key
from cipherus.key_rotation import (
    activate_rotation,
    authorize_rotation,
    complete_rotation,
    request_rotation,
    rollback_rotation,
    rotate_key,
)
from key_fixtures import NOW, setup_team


def raw_pub(b64: str) -> bytes:
    return base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))


def events(store, event_type=None):
    return store.get_audit_events(event_type=event_type) if event_type else store.get_audit_events()


def test_full_rotation_state_machine_and_signing_switch(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    old_key_id = env["treasury"]["key"]["key_id"]
    old_public = env["treasury"]["key"]["public_key"]

    requested = request_rotation(service, "admin-primary", old_key_id, reason="scheduled", new_key_id="key_treasury_rot_1", now=NOW + 10)
    assert requested["rotation"]["status"] == ROTATION_PENDING
    assert requested["rotation"]["old_key_id"] == old_key_id and requested["rotation"]["new_key_id"] == "key_treasury_rot_1"
    assert requested["rotation"]["requested_by"] == "admin-primary" and requested["rotation"]["reason"] == "scheduled"
    assert requested["new_key"]["status"] == STATUS_PENDING
    assert store.get_key(old_key_id)["status"] == STATUS_ACTIVE
    new_public = requested["new_key"]["public_key"]
    assert new_public != old_public and requested["new_key"]["identity_id"] == "treasury-1"
    rotation_id = requested["rotation"]["rotation_id"]
    # While PENDING, the new key is not usable and old remains active.
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key("key_treasury_rot_1", b"x", required_role="treasury", now=NOW + 11)
    assert exc.value.code == "key_not_active"
    assert service.sign_with_key(old_key_id, b"x", required_role="treasury", now=NOW + 11).key_id == old_key_id

    authorized = authorize_rotation(service, "admin-primary", rotation_id, now=NOW + 12)
    assert authorized["status"] == ROTATION_AUTHORIZED
    assert authorized["authorized_by"] == "admin-primary" and authorized["authorized_at"] == NOW + 12
    assert store.get_key("key_treasury_rot_1")["status"] == STATUS_PENDING
    assert service.sign_with_key(old_key_id, b"x", required_role="treasury", now=NOW + 13).key_id == old_key_id

    activated = activate_rotation(service, "admin-primary", rotation_id, now=NOW + 14)
    assert activated["rotation"]["status"] == ROTATION_ACTIVE and activated["rotation"]["activated_at"] == NOW + 14
    assert activated["old_key"]["status"] == STATUS_RETIRED and activated["old_key"]["retired_at"] == NOW + 14
    assert activated["old_key"]["status_reason"] == "rotated_to:key_treasury_rot_1"
    assert activated["new_key"]["status"] == STATUS_ACTIVE and activated["new_key"]["activated_at"] == NOW + 14
    # Old key can no longer sign; new key signs; public keys preserved.
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(old_key_id, b"x", required_role="treasury", now=NOW + 15)
    assert exc.value.code == "key_retired"
    signed_old = service.provider.sign(service.handle_for(old_key_id), b"before rotation")  # material still available for history
    Ed25519PublicKey.from_public_bytes(raw_pub(old_public)).verify(signed_old.signature, b"before rotation")
    signed_new = service.sign_with_key("key_treasury_rot_1", b"after rotation", required_role="treasury", now=NOW + 15)
    assert signed_new.key_id == "key_treasury_rot_1" and signed_new.public_key == new_public
    Ed25519PublicKey.from_public_bytes(raw_pub(new_public)).verify(signed_new.signature.signature, b"after rotation")
    active_keys = [k for k in store.list_keys(identity_id="treasury-1") if k["status"] == STATUS_ACTIVE]
    assert [k["key_id"] for k in active_keys] == ["key_treasury_rot_1"]
    assert provider.get_key_status(old_key_id).material_present is True  # old material retained for audit/history

    retired = complete_rotation(service, "admin-primary", rotation_id, now=NOW + 16)
    assert retired["status"] == ROTATION_RETIRED and retired["retired_at"] == NOW + 16
    assert complete_rotation(service, "admin-primary", rotation_id, now=NOW + 17) == retired  # idempotent

    rotation_types = [event["event_type"] for event in events(store, None) if event["event_type"].startswith("KEY_ROTATION_")]
    assert rotation_types == [EV_ROTATION_REQUESTED, EV_ROTATION_AUTHORIZED, EV_ROTATION_ACTIVATED, EV_ROTATION_RETIRED]
    history_old = store.list_status_history(old_key_id)
    history_new = store.list_status_history("key_treasury_rot_1")
    assert [h["new_status"] for h in history_old] == [STATUS_PENDING, STATUS_ACTIVE, STATUS_RETIRED]
    assert [h["new_status"] for h in history_new] == [STATUS_PENDING, STATUS_ACTIVE]
    assert store.verify_audit_chain().valid is True
    assert len(store.list_rotations(identity_id="treasury-1")) == 1


def test_rotate_key_convenience_runs_all_steps(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    old_key_id = env["compliance"]["key"]["key_id"]
    result = rotate_key(service, "admin-primary", old_key_id, reason="routine", new_key_id="key_comp_rot", now=NOW + 20)
    assert result["steps"] == [ROTATION_PENDING, ROTATION_AUTHORIZED, ROTATION_ACTIVE, ROTATION_RETIRED]
    assert result["rotation"]["status"] == ROTATION_RETIRED and result["rotation"]["new_key_id"] == "key_comp_rot"
    assert result["old_key"]["status"] == STATUS_RETIRED and result["new_key"]["status"] == STATUS_ACTIVE
    assert service.sign_with_key("key_comp_rot", b"x", required_role="compliance", now=NOW + 21).key_id == "key_comp_rot"
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(old_key_id, b"x", required_role="compliance", now=NOW + 21)
    assert exc.value.code == "key_retired"


def test_rotation_authorization_and_argument_errors(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    treasury_key = env["treasury"]["key"]["key_id"]
    # Non-admin actors are rejected for every rotation step.
    for call in (
        lambda: request_rotation(service, "compliance-1", treasury_key, now=NOW),
        lambda: authorize_rotation(service, "treasury-1", "rot_missing", now=NOW),
        lambda: activate_rotation(service, "risk-1", "rot_missing", now=NOW),
        lambda: complete_rotation(service, "risk-1", "rot_missing", now=NOW),
        lambda: rollback_rotation(service, "risk-1", "rot_missing", reason="x", now=NOW),
        lambda: request_rotation(service, "ghost", treasury_key, now=NOW),
    ):
        with pytest.raises(KeyManagementError) as exc:
            call()
        assert exc.value.code in ("actor_not_authorized", "actor_unknown"), exc.value.code
    # Missing keys / rotations.
    with pytest.raises(KeyStoreError) as exc:
        request_rotation(service, "admin-primary", "key_missing", now=NOW)
    assert exc.value.code == "key_not_found"
    for call, code in (
        (lambda: authorize_rotation(service, "admin-primary", "rot_missing", now=NOW), "rotation_not_found"),
        (lambda: activate_rotation(service, "admin-primary", "rot_missing", now=NOW), "rotation_not_found"),
        (lambda: complete_rotation(service, "admin-primary", "rot_missing", now=NOW), "rotation_not_found"),
        (lambda: rollback_rotation(service, "admin-primary", "rot_missing", reason="x", now=NOW), "rotation_not_found"),
        (lambda: request_rotation(service, "admin-primary", treasury_key, new_key_id=treasury_key, now=NOW), "invalid_key_id"),
        (lambda: request_rotation(service, "admin-primary", treasury_key, new_key_id="bad key", now=NOW), "invalid_key_id"),
        (lambda: request_rotation(service, "admin-primary", treasury_key, new_key_id=env["risk"]["key"]["key_id"], now=NOW), "duplicate_key_id"),
        (lambda: request_rotation(service, "admin-primary", treasury_key, expires_at=NOW, now=NOW), "invalid_expiry"),
        (lambda: request_rotation(service, "admin-primary", treasury_key, reason="", now=NOW), "invalid_reason"),
    ):
        with pytest.raises(KeyManagementError) as exc:
            call()
        assert exc.value.code == code, (code, exc.value.code)

    # Only ACTIVE keys can be rotated: PENDING, SUSPENDED, REVOKED, RETIRED.
    service.create_identity("admin-primary", "rot-target", "Rotation Target", now=NOW)
    service.generate_key("admin-primary", "rot-target", purpose="recovery", activate=False, now=NOW)
    pending_key = store.list_keys(identity_id="rot-target")[0]["key_id"]
    with pytest.raises(KeyManagementError) as exc:
        request_rotation(service, "admin-primary", pending_key, now=NOW)
    assert exc.value.code == "key_not_rotatable"
    # Suspended key.
    suspend_key(service, "admin-primary", treasury_key, reason="hold", now=NOW + 1)
    with pytest.raises(KeyManagementError) as exc:
        request_rotation(service, "admin-primary", treasury_key, now=NOW + 2)
    assert exc.value.code == "key_not_rotatable"
    resume_key(service, "admin-primary", treasury_key, now=NOW + 3)
    # Open rotation blocks a second request for the same identity/purpose.
    first = request_rotation(service, "admin-primary", treasury_key, new_key_id="key_rot_open_1", now=NOW + 4)
    with pytest.raises(KeyStoreError) as exc:
        request_rotation(service, "admin-primary", treasury_key, new_key_id="key_rot_open_2", now=NOW + 5)
    assert exc.value.code == "rotation_in_progress"
    assert store.get_key("key_rot_open_2") is None
    rot_id = first["rotation"]["rotation_id"]
    # State machine order is enforced.
    with pytest.raises(KeyManagementError) as exc:
        activate_rotation(service, "admin-primary", rot_id, now=NOW + 6)
    assert exc.value.code == "invalid_rotation_state"
    with pytest.raises(KeyManagementError) as exc:
        complete_rotation(service, "admin-primary", rot_id, now=NOW + 6)
    assert exc.value.code == "invalid_rotation_state"
    authorize_rotation(service, "admin-primary", rot_id, now=NOW + 7)
    with pytest.raises(KeyManagementError) as exc:
        authorize_rotation(service, "admin-primary", rot_id, now=NOW + 8)
    assert exc.value.code == "invalid_rotation_state"
    activate_rotation(service, "admin-primary", rot_id, now=NOW + 9)
    with pytest.raises(KeyManagementError) as exc:
        rollback_rotation(service, "admin-primary", rot_id, reason="too late", now=NOW + 10)
    assert exc.value.code == "invalid_rotation_state"
    with pytest.raises(KeyManagementError) as exc:
        authorize_rotation(service, "admin-primary", rot_id, now=NOW + 10)
    assert exc.value.code == "invalid_rotation_state"
    # Rotating a SUSPENDED identity is refused.
    service.set_identity_status("admin-primary", "treasury-1", "SUSPENDED", reason="hold", now=NOW + 20)
    with pytest.raises(KeyManagementError) as exc:
        request_rotation(service, "admin-primary", "key_rot_open_1", now=NOW + 21)
    assert exc.value.code == "identity_not_active"


def test_rollback_before_activation_keeps_old_key_active(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    old_key_id = env["treasury"]["key"]["key_id"]
    requested = request_rotation(service, "admin-primary", old_key_id, new_key_id="key_rot_rb", now=NOW + 10)
    rot_id = requested["rotation"]["rotation_id"]
    # Rollback directly from PENDING requires a reason.
    with pytest.raises(KeyManagementError) as exc:
        rollback_rotation(service, "admin-primary", rot_id, reason=" ", now=NOW + 11)
    assert exc.value.code == "invalid_reason"
    rolled = rollback_rotation(service, "admin-primary", rot_id, reason="change cancelled", now=NOW + 12)
    assert rolled["status"] == ROTATION_FAILED and rolled["failed_at"] == NOW + 12
    assert rolled["failure_reason"] == "change cancelled"
    new_key = store.get_key("key_rot_rb")
    assert new_key["status"] == STATUS_REVOKED and new_key["material_deleted"] is True
    assert new_key["revocation_reason"].startswith("rotation_rolled_back")
    assert store.get_key(old_key_id)["status"] == STATUS_ACTIVE
    assert provider.get_key_status("key_rot_rb").material_present is False
    assert service.sign_with_key(old_key_id, b"still works", required_role="treasury", now=NOW + 13).key_id == old_key_id
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key("key_rot_rb", b"x", required_role="treasury", now=NOW + 13)
    assert exc.value.code == "key_material_deleted"
    # Rollback after AUTHORIZED also works and frees the open-rotation slot.
    requested2 = request_rotation(service, "admin-primary", old_key_id, new_key_id="key_rot_rb2", now=NOW + 20)
    rot2 = requested2["rotation"]["rotation_id"]
    authorize_rotation(service, "admin-primary", rot2, now=NOW + 21)
    rolled2 = rollback_rotation(service, "admin-primary", rot2, reason="approver rejected", now=NOW + 22)
    assert rolled2["status"] == ROTATION_FAILED
    assert store.get_key("key_rot_rb2")["status"] == STATUS_REVOKED and store.get_key("key_rot_rb2")["material_deleted"] is True
    # Can request again after rollback; old key still active.
    requested3 = request_rotation(service, "admin-primary", old_key_id, new_key_id="key_rot_ok", now=NOW + 30)
    assert requested3["rotation"]["status"] == ROTATION_PENDING
    assert store.get_key(old_key_id)["status"] == STATUS_ACTIVE
    # Rollback on an unknown/missing replacement key fails safely.
    assert EV_ROTATION_ROLLED_BACK in [event["event_type"] for event in events(store)]
    assert store.verify_audit_chain().valid is True


def test_activation_failure_rolls_back_transaction_and_keeps_old_key_active(tmp_path, monkeypatch):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    old_key_id = env["treasury"]["key"]["key_id"]
    requested = request_rotation(service, "admin-primary", old_key_id, new_key_id="key_rot_fail", now=NOW + 10)
    rot_id = requested["rotation"]["rotation_id"]
    authorize_rotation(service, "admin-primary", rot_id, now=NOW + 11)

    original_update = store.update_key_conn
    calls = {"count": 0}

    def failing_update(conn, key_id, **fields):
        calls["count"] += 1
        if calls["count"] == 2:  # first update retires old key, second would activate new key
            raise RuntimeError("simulated storage failure")
        return original_update(conn, key_id, **fields)

    monkeypatch.setattr(store, "update_key_conn", failing_update)
    with pytest.raises(KeyManagementError) as exc:
        activate_rotation(service, "admin-primary", rot_id, now=NOW + 12)
    assert exc.value.code == "rotation_activation_failed"
    monkeypatch.setattr(store, "update_key_conn", original_update)
    # Database transaction rolled back completely: old ACTIVE, new PENDING, rotation AUTHORIZED.
    assert store.get_key(old_key_id)["status"] == STATUS_ACTIVE and store.get_key(old_key_id)["retired_at"] is None
    assert store.get_key("key_rot_fail")["status"] == STATUS_PENDING
    rotation = store.require_rotation(rot_id)
    assert rotation["status"] == ROTATION_AUTHORIZED and rotation["activated_at"] is None
    assert service.sign_with_key(old_key_id, b"still active", required_role="treasury", now=NOW + 13).key_id == old_key_id
    # Rollback/failure recovery works after the failed activation and does not disturb the old key.
    failed = rollback_rotation(service, "admin-primary", rot_id, reason="activation failed", now=NOW + 14)
    assert failed["status"] == ROTATION_FAILED
    assert store.get_key("key_rot_fail")["status"] == STATUS_REVOKED
    assert store.get_key(old_key_id)["status"] == STATUS_ACTIVE
    assert store.verify_audit_chain().valid is True


def test_activation_refused_when_old_key_no_longer_active(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    old_key_id = env["treasury"]["key"]["key_id"]
    requested = request_rotation(service, "admin-primary", old_key_id, new_key_id="key_rot_oldrev", now=NOW + 10)
    rot_id = requested["rotation"]["rotation_id"]
    authorize_rotation(service, "admin-primary", rot_id, now=NOW + 11)
    revoke_key(service, "admin-primary", old_key_id, reason="compromise during rotation", now=NOW + 12)
    with pytest.raises(KeyManagementError) as exc:
        activate_rotation(service, "admin-primary", rot_id, now=NOW + 13)
    assert exc.value.code == "old_key_not_active"
    assert store.get_key(old_key_id)["status"] == STATUS_REVOKED
    assert store.get_key("key_rot_oldrev")["status"] == STATUS_PENDING
    assert store.require_rotation(rot_id)["status"] == ROTATION_AUTHORIZED
    rollback_rotation(service, "admin-primary", rot_id, reason="old key revoked", now=NOW + 14)
    assert store.get_key("key_rot_oldrev")["status"] == STATUS_REVOKED


def test_rotation_allowed_for_expired_active_key(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    service.create_identity("admin-primary", "exp-rot", "Expiring Rotation", now=NOW)
    service.assign_role("admin-primary", "exp-rot", "treasury", now=NOW)
    key = service.generate_key("admin-primary", "exp-rot", expires_at=NOW + 50, now=NOW)
    result = rotate_key(service, "admin-primary", key["key_id"], reason="expired replacement", new_key_id="key_exp_rot_new", now=NOW + 100)
    assert result["old_key"]["status"] == STATUS_RETIRED and result["new_key"]["status"] == STATUS_ACTIVE
    assert service.sign_with_key("key_exp_rot_new", b"x", required_role="treasury", now=NOW + 101).key_id == "key_exp_rot_new"


def test_concurrent_rotation_attempts_allow_only_one_replacement(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    old_key_id = env["treasury"]["key"]["key_id"]

    def attempt(index: int):
        try:
            return ("ok", rotate_key(service, "admin-primary", old_key_id, new_key_id=f"key_race_rot_{index}", now=NOW + 10 + index)["new_key"]["key_id"])
        except KeyManagementError as exc:
            return ("error", exc.code)

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(attempt, range(5)))
    successes = [value for status, value in results if status == "ok"]
    failures = {value for status, value in results if status == "error"}
    assert len(successes) == 1, results
    assert failures <= {"key_not_rotatable", "rotation_in_progress"}, failures
    active = [key for key in store.list_keys(identity_id="treasury-1") if key["status"] == STATUS_ACTIVE]
    assert len(active) == 1 and active[0]["key_id"] == successes[0]
    retired = [key for key in store.list_keys(identity_id="treasury-1") if key["status"] == STATUS_RETIRED]
    assert len(retired) == 1 and retired[0]["key_id"] == old_key_id
    assert store.verify_audit_chain().valid is True


def test_concurrent_activation_calls_are_linearized(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    old_key_id = env["risk"]["key"]["key_id"]
    requested = request_rotation(service, "admin-primary", old_key_id, new_key_id="key_conc_activate", now=NOW + 10)
    rot_id = requested["rotation"]["rotation_id"]
    authorize_rotation(service, "admin-primary", rot_id, now=NOW + 11)

    def activate(index: int):
        try:
            activate_rotation(service, "admin-primary", rot_id, now=NOW + 12 + index)
            return "ok"
        except KeyManagementError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(activate, range(4)))
    assert results.count("ok") == 1
    assert {code for code in results if code != "ok"} == {"invalid_rotation_state"}
    assert store.get_key("key_conc_activate")["status"] == STATUS_ACTIVE
    assert store.get_key(old_key_id)["status"] == STATUS_RETIRED
    assert len([k for k in store.list_keys(identity_id="risk-1") if k["status"] == STATUS_ACTIVE]) == 1


# ---------------------------------------------------------------------------
# Suspension / revocation / expiry / deletion
# ---------------------------------------------------------------------------


def test_suspend_resume_revoke_state_rules_and_idempotency(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    key_id = env["treasury"]["key"]["key_id"]
    # Suspension requires an admin and a reason; missing confirmation is a service/CLI concern (tested in CLI).
    with pytest.raises(KeyManagementError) as exc:
        suspend_key(service, "compliance-1", key_id, reason="test", now=NOW)
    assert exc.value.code == "actor_not_authorized"
    with pytest.raises(KeyManagementError) as exc:
        suspend_key(service, "admin-primary", key_id, reason="", now=NOW)
    assert exc.value.code == "reason_required"
    suspended = suspend_key(service, "admin-primary", key_id, reason="investigation", now=NOW + 10)
    assert suspended["status"] == STATUS_SUSPENDED and suspended["status_reason"] == "investigation"
    events_before = len(events(store, EV_KEY_SUSPENDED))
    assert suspend_key(service, "admin-primary", key_id, reason="again", now=NOW + 11)["status"] == STATUS_SUSPENDED
    assert len(events(store, EV_KEY_SUSPENDED)) == events_before  # idempotent: no duplicate event
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 12)
    assert exc.value.code == "key_suspended"
    resumed = resume_key(service, "admin-primary", key_id, reason="cleared", now=NOW + 13)
    assert resumed["status"] == STATUS_ACTIVE and resumed["status_reason"] == "cleared"
    assert service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 14).key_id == key_id
    with pytest.raises(KeyManagementError) as exc:
        resume_key(service, "admin-primary", key_id, now=NOW + 15)
    assert exc.value.code == "invalid_key_state"

    revoked = revoke_key(service, "admin-primary", key_id, reason="compromise", now=NOW + 20)
    assert revoked["status"] == STATUS_REVOKED and revoked["revoked_at"] == NOW + 20 and revoked["revocation_reason"] == "compromise"
    event_count = len(events(store, EV_KEY_REVOKED))
    repeated = revoke_key(service, "admin-primary", key_id, reason="other reason", now=NOW + 30)
    assert repeated["status"] == STATUS_REVOKED and repeated["revoked_at"] == NOW + 20 and repeated["revocation_reason"] == "compromise"
    assert len(events(store, EV_KEY_REVOKED)) == event_count  # idempotent, original reason/timestamp preserved
    # Revoked keys can never be resumed/suspended/deleted-from-active-flow; replacement requires rotation/new key.
    with pytest.raises(KeyManagementError) as exc:
        resume_key(service, "admin-primary", key_id, now=NOW + 31)
    assert exc.value.code == "key_revoked_irrecoverable"
    with pytest.raises(KeyManagementError) as exc:
        suspend_key(service, "admin-primary", key_id, reason="x", now=NOW + 31)
    assert exc.value.code == "invalid_key_state"
    with pytest.raises(KeyManagementError):
        service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 32)
    # Public key and metadata remain after revocation.
    key = store.get_key(key_id)
    assert key["public_key"] == env["treasury"]["key"]["public_key"]
    assert key["status"] == STATUS_REVOKED
    assert [h["new_status"] for h in store.list_status_history(key_id)] == [
        STATUS_PENDING, STATUS_ACTIVE, STATUS_SUSPENDED, STATUS_ACTIVE, STATUS_REVOKED
    ]
    # Suspending an unknown key fails.
    with pytest.raises(KeyStoreError) as exc:
        suspend_key(service, "admin-primary", "key_missing", reason="x", now=NOW)
    assert exc.value.code == "key_not_found"


def test_resume_suspended_key_that_expired_transitions_to_expired(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    service.create_identity("admin-primary", "exp-susp", "Expiring Suspended", now=NOW)
    service.assign_role("admin-primary", "exp-susp", "treasury", now=NOW)
    key = service.generate_key("admin-primary", "exp-susp", expires_at=NOW + 50, now=NOW)
    suspend_key(service, "admin-primary", key["key_id"], reason="hold", now=NOW + 10)
    with pytest.raises(KeyManagementError) as exc:
        resume_key(service, "admin-primary", key["key_id"], now=NOW + 60)
    assert exc.value.code == "key_expired"
    stored = store.get_key(key["key_id"])
    assert stored["status"] == STATUS_EXPIRED
    assert store.list_status_history(key["key_id"])[-1]["new_status"] == STATUS_EXPIRED
    assert events(store, EV_KEY_EXPIRED)[-1]["key_id"] == key["key_id"]
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key["key_id"], b"x", required_role="treasury", now=NOW + 61)
    assert exc.value.code == "key_expired"


def test_signing_denied_in_every_inactive_state_and_historical_signature_still_verifies(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    key_id = env["treasury"]["key"]["key_id"]
    message = b"historical approval payload"
    historical_signature = service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 1)
    public_b64 = env["treasury"]["key"]["public_key"]

    suspend_key(service, "admin-primary", key_id, reason="hold", now=NOW + 10)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 11)
    assert exc.value.code == "key_suspended"
    resume_key(service, "admin-primary", key_id, now=NOW + 12)
    revoke_key(service, "admin-primary", key_id, reason="compromise", now=NOW + 13)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, message, required_role="treasury", now=NOW + 14)
    assert exc.value.code == "key_revoked"
    # Historical signature remains cryptographically valid after suspension and revocation.
    Ed25519PublicKey.from_public_bytes(raw_pub(public_b64)).verify(historical_signature.signature.signature, message)
    # Denials and the original success are all audited; signature digest only, never message content.
    denied_codes = [event["reason_code"] for event in events(store, EV_SIGN_DENIED)]
    assert "key_suspended" in denied_codes and "key_revoked" in denied_codes
    success_events = events(store, EV_SIGN_SUCCEEDED)
    assert len(success_events) == 1 and "message" not in success_events[0]["details"]
    assert success_events[0]["details"]["message_sha256"] == hashlib.sha256(message).hexdigest()
    # Provider failure (material missing) is audited as SIGN_FAILED and fails closed.
    provider_file = tmp_path / "kms-keys" / "keys" / f"{env['risk']['key']['key_id']}.key.json"
    provider_file.unlink()
    with pytest.raises(Exception) as exc:
        service.sign_with_key(env["risk"]["key"]["key_id"], b"x", required_role="risk", now=NOW + 20)
    assert getattr(exc.value, "code", None) == "key_material_missing"
    failed = events(store, EV_SIGN_FAILED)
    assert failed[-1]["reason_code"] == "key_material_missing" and failed[-1]["key_id"] == env["risk"]["key"]["key_id"]
    assert store.verify_audit_chain().valid is True


def test_delete_key_material_rules_and_metadata_retention(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    key_id = env["treasury"]["key"]["key_id"]
    # Confirmation and authorization required.
    with pytest.raises(KeyManagementError) as exc:
        delete_key_material(service, "admin-primary", key_id, now=NOW)
    assert exc.value.code == "confirmation_required"
    with pytest.raises(KeyManagementError) as exc:
        delete_key_material(service, "compliance-1", key_id, confirm=True, now=NOW)
    assert exc.value.code == "actor_not_authorized"
    # Active keys are protected.
    with pytest.raises(KeyManagementError) as exc:
        delete_key_material(service, "admin-primary", key_id, confirm=True, now=NOW)
    assert exc.value.code == "invalid_key_state"
    # Revoke -> deletion allowed; metadata/public key/status history retained.
    revoke_key(service, "admin-primary", key_id, reason="compromise", now=NOW + 10)
    deleted = delete_key_material(service, "admin-primary", key_id, confirm=True, now=NOW + 11)
    assert deleted["material_deleted"] is True and deleted["status"] == STATUS_REVOKED
    assert provider.get_key_status(key_id).material_present is False
    key = store.get_key(key_id)
    assert key["public_key"] == env["treasury"]["key"]["public_key"]
    assert key["status"] == STATUS_REVOKED and len(store.list_status_history(key_id)) >= 3
    assert events(store, EV_KEY_DELETED)[-1]["key_id"] == key_id
    # Idempotent second call.
    assert delete_key_material(service, "admin-primary", key_id, confirm=True, now=NOW + 12)["material_deleted"] is True
    # Signing denied as material deleted (explicitly distinguished from revocation).
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 13)
    assert exc.value.code == "key_material_deleted"
    # Missing provider file is handled gracefully and audited.
    other_key = env["compliance"]["key"]["key_id"]
    revoke_key(service, "admin-primary", other_key, reason="test", now=NOW + 20)
    (tmp_path / "kms-keys" / "keys" / f"{other_key}.key.json").unlink()
    result = delete_key_material(service, "admin-primary", other_key, confirm=True, now=NOW + 21)
    assert result["material_deleted"] is True
    last_delete = events(store, EV_KEY_DELETED)[-1]
    assert last_delete["key_id"] == other_key and last_delete["reason_code"] == "key_material_already_missing"
    # Suspended keys cannot have material deleted.
    risk_key = env["risk"]["key"]["key_id"]
    suspend_key(service, "admin-primary", risk_key, reason="hold", now=NOW + 30)
    with pytest.raises(KeyManagementError) as exc:
        delete_key_material(service, "admin-primary", risk_key, confirm=True, now=NOW + 31)
    assert exc.value.code == "invalid_key_state"
    # Retired keys can have material deleted; public metadata stays.
    resume_key(service, "admin-primary", risk_key, now=NOW + 40)
    rotated = rotate_key(service, "admin-primary", risk_key, new_key_id="key_risk_rot_del", now=NOW + 41)
    retired_delete = delete_key_material(service, "admin-primary", risk_key, confirm=True, now=NOW + 42)
    assert retired_delete["status"] == STATUS_RETIRED and retired_delete["material_deleted"] is True
    assert store.get_key(risk_key)["public_key"] == env["risk"]["key"]["public_key"]
    assert store.verify_audit_chain().valid is True
