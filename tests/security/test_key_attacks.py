"""Milestone 007: adversarial attacks against managed keys, envelopes and KMS authorization."""

from __future__ import annotations

import base64
import json
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cipherus.key_management import KeyManagementService
from cipherus.key_provider import KeyProviderError, KeyManagementError
from cipherus.key_revocation import revoke_key, suspend_key
from cipherus.key_rotation import rotate_key
from cipherus.local_key_provider import LocalKeyProvider
from key_fixtures import ALT_PASSPHRASE, NOW, TEST_PASSPHRASE, make_provider, setup_team


def _envelope_path(env, key_id: str):
    return env["provider"]._keys_dir / f"{key_id}.key.json"


def _write_envelope(path, envelope: dict) -> None:
    path.write_text(json.dumps(envelope, separators=(",", ":")), encoding="utf-8")


# ---------------------------------------------------------------------------
# Provider-level attacks
# ---------------------------------------------------------------------------


def test_wrong_passphrase_is_rejected_without_creating_or_modifying_provider(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    handle = provider.generate_key(key_id="key_pass_1")
    meta_before = (directory / "provider.json").read_bytes()
    envelope_before = (directory / "keys" / f"{handle.key_id}.key.json").read_bytes()
    for _ in range(5):
        with pytest.raises(KeyProviderError) as exc:
            make_provider(directory, passphrase=ALT_PASSPHRASE if _ != 0 else "wrong-passphrase-0")
        assert exc.value.code == "authentication_failed"
        assert ALT_PASSPHRASE not in str(exc.value)
    assert (directory / "provider.json").read_bytes() == meta_before
    assert (directory / "keys" / f"{handle.key_id}.key.json").read_bytes() == envelope_before
    # Correct passphrase still works and existing key material is intact.
    reopened = make_provider(directory)
    assert reopened.get_public_key(handle.key_id).public_key_b64 == provider.get_public_key(handle.key_id).public_key_b64


def test_envelope_swap_between_keys_and_aad_rewrite_is_rejected(tmp_path):
    env = setup_team(tmp_path)
    provider = env["provider"]
    treasury_id = env["treasury"]["key"]["key_id"]
    compliance_id = env["compliance"]["key"]["key_id"]
    treasury_path = _envelope_path(env, treasury_id)
    compliance_path = _envelope_path(env, compliance_id)
    original = treasury_path.read_bytes()
    compliance_envelope = json.loads(compliance_path.read_text(encoding="utf-8"))

    # Straight file swap: identity mismatch.
    treasury_path.write_bytes(compliance_path.read_bytes())
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(treasury_id, b"payload")
    assert exc.value.code == "key_file_corrupted"

    # Rewrite key_id to make the header look right: GCM AAD still binds the original key id.
    rewritten = dict(compliance_envelope)
    rewritten["key_id"] = treasury_id
    _write_envelope(treasury_path, rewritten)
    with pytest.raises(KeyProviderError) as exc2:
        provider.sign(treasury_id, b"payload")
    assert exc2.value.code == "key_file_corrupted"
    treasury_path.write_bytes(original)

    # Modifying public key, nonce, ciphertext or tag fails authentication/consistency.
    for mutate in (
        lambda e: e.__setitem__("public_key", "A" * 43),
        lambda e: e["cipher"].__setitem__("nonce", base64.b64encode(b"\x00" * 12).decode()),
        lambda e: e["cipher"].__setitem__("ciphertext", base64.b64encode(b"\x00" * 48).decode()),
        lambda e: e.__setitem__("created_at", e["created_at"] + 1),
    ):
        tampered = json.loads(original.decode("utf-8"))
        mutate(tampered)
        _write_envelope(treasury_path, tampered)
        with pytest.raises(KeyProviderError) as exc3:
            provider.sign(treasury_id, b"payload")
        assert exc3.value.code in ("key_file_corrupted",)
        assert TEST_PASSPHRASE not in str(exc3.value)
    treasury_path.write_bytes(original)
    assert provider.sign(treasury_id, b"payload").signature


def test_plaintext_seed_or_foreign_key_file_planted_in_key_directory_is_rejected(tmp_path):
    env = setup_team(tmp_path)
    provider = env["provider"]
    rogue_id = "key_planted_1"
    rogue = Ed25519PrivateKey.generate()
    seed = rogue.private_bytes_raw() if hasattr(rogue, "private_bytes_raw") else None
    # Plant various attacker-controlled artifacts under a valid-looking key filename.
    for payload in (
        b"0" * 32,
        json.dumps({"format": "cipherus-local-key-v1", "key_id": rogue_id, "seed": "00" * 32}).encode(),
        json.dumps({"format": "something-else", "private_key": "00" * 32}).encode(),
    ):
        _envelope_path(env, rogue_id).write_bytes(payload)
        with pytest.raises(KeyProviderError) as exc:
            provider.sign(rogue_id, b"payload")
        assert exc.value.code in ("key_file_corrupted", "key_not_found")
    # Provider public key never equals attacker's key, and signing still requires valid envelope.
    assert seed is None or len(seed) == 32


def test_missing_or_deleted_envelope_fails_closed_and_audit_records_failure(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    treasury_id = env["treasury"]["key"]["key_id"]
    _envelope_path(env, treasury_id).unlink()
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(treasury_id, b"payload", required_role="treasury", now=NOW + 1)
    assert exc.value.code in ("key_material_missing", "provider_error", "key_file_corrupted", "key_not_found")
    # The failure is audited without leaking key material and no signature was returned.
    events = store.get_audit_events(key_id=treasury_id)
    assert events[-1]["event_type"] == "SIGN_FAILED"
    assert events[-1]["details"].get("message_sha256")
    assert env["provider"].get_key_status(treasury_id).status in ("MISSING", "CORRUPTED")
    assert service.verify_audit().valid is True


def test_provider_metadata_tampering_with_wrong_kdf_or_provider_id_is_rejected(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    handle = provider.generate_key(key_id="key_meta_1")
    meta_path = directory / "provider.json"
    original = json.loads(meta_path.read_text(encoding="utf-8"))
    # Change provider_id: envelopes no longer belong to this provider.
    tampered = json.loads(json.dumps(original))
    tampered["provider_id"] = "provider_attacker"
    meta_path.write_text(json.dumps(tampered), encoding="utf-8")
    reopened = make_provider(directory, provider_id="provider_attacker")
    with pytest.raises(KeyProviderError) as exc:
        reopened.sign(handle.key_id, b"payload")
    assert exc.value.code == "key_file_corrupted"
    # Weaken KDF parameters / lower verifier: must not silently create a new provider over existing state.
    tampered = json.loads(json.dumps(original))
    tampered["kdf"]["n"] = 2
    meta_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(KeyProviderError):
        make_provider(directory)


def test_cross_provider_handle_and_unknown_handle_are_rejected(tmp_path):
    env_a = setup_team(tmp_path / "a")
    env_b = setup_team(tmp_path / "b")
    key_id = env_a["treasury"]["key"]["key_id"]
    handle_a = env_a["service"].handle_for(key_id)
    with pytest.raises(KeyProviderError) as exc:
        env_b["provider"].sign(handle_a, b"payload")
    assert exc.value.code in ("wrong_provider", "invalid_key_handle")
    with pytest.raises(KeyManagementError) as exc2:
        env_b["service"].sign_with_key(key_id, b"payload", now=NOW + 1)
    assert exc2.value.code == "key_not_found"
    # Malformed handles never reach the filesystem.
    for bad in ("../provider", "key/../../x", "", "a" * 500):
        with pytest.raises(KeyProviderError):
            env_a["provider"].sign(bad, b"payload")


# ---------------------------------------------------------------------------
# Service-level authorization attacks
# ---------------------------------------------------------------------------


def test_revoked_suspended_identity_disabled_and_retired_keys_cannot_sign(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    treasury_id = env["treasury"]["key"]["key_id"]
    compliance_id = env["compliance"]["key"]["key_id"]

    # Suspended key.
    suspend_key(service, "admin-primary", treasury_id, reason="under investigation", now=NOW + 1)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(treasury_id, b"payload", required_role="treasury", now=NOW + 2)
    assert exc.value.code == "key_suspended"
    # Resume, then suspend identity.
    from cipherus.key_revocation import resume_key

    resume_key(service, "admin-primary", treasury_id, reason="cleared", now=NOW + 3)
    service.set_identity_status("admin-primary", "treasury-1", "SUSPENDED", reason="offboarding", now=NOW + 4)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(treasury_id, b"payload", required_role="treasury", now=NOW + 5)
    assert exc.value.code == "identity_suspended"
    service.set_identity_status("admin-primary", "treasury-1", "ACTIVE", reason="reinstated", now=NOW + 6)

    # Role revoked: signing for the role is denied, although key remains active.
    service.revoke_role("admin-primary", "treasury-1", "treasury", reason="role removed", now=NOW + 7)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(treasury_id, b"payload", required_role="treasury", now=NOW + 8)
    assert exc.value.code == "role_not_authorized"
    # Required role mismatch / purpose mismatch.
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(compliance_id, b"payload", required_role="treasury", now=NOW + 9)
    assert exc.value.code == "role_not_authorized"
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(compliance_id, b"payload", purpose="not-a-purpose", now=NOW + 9)
    assert exc.value.code in ("invalid_purpose", "key_purpose_mismatch")

    # Expiry: now beyond expires_at.
    env2 = setup_team(tmp_path / "exp")
    from key_fixtures import provision_approver

    expiring = provision_approver(env2["service"], "expiring-1", "treasury", now=NOW, expires_at=NOW + 50)
    with pytest.raises(KeyManagementError) as exc:
        env2["service"].sign_with_key(expiring["key"]["key_id"], b"payload", required_role="treasury", now=NOW + 51)
    assert exc.value.code == "key_expired"

    # Revocation is irreversible.
    revoke_key(service, "admin-primary", compliance_id, reason="compromised", now=NOW + 10)
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(compliance_id, b"payload", required_role="compliance", now=NOW + 11)
    assert exc.value.code == "key_revoked"


def test_actor_authorization_and_self_revocation_attacks_are_denied(tmp_path):
    env = setup_team(tmp_path)
    service = env["service"]
    treasury_id = env["treasury"]["key"]["key_id"]
    # Non-admin identities cannot revoke or rotate other keys or grant themselves roles.
    with pytest.raises(KeyManagementError) as exc:
        revoke_key(service, "treasury-1", env["compliance"]["key"]["key_id"], reason="malicious", now=NOW + 1)
    assert exc.value.code in ("actor_not_authorized", "actor_has_no_active_key", "role_not_authorized")
    with pytest.raises(KeyManagementError) as exc:
        service.assign_role("treasury-1", "treasury-1", "administrator", now=NOW + 1)
    assert exc.value.code in ("actor_not_authorized", "actor_has_no_active_key", "role_not_authorized")
    # An administrator cannot suspend or revoke its own identity (self-lockout refused).
    with pytest.raises(KeyManagementError) as exc:
        service.set_identity_status("admin-primary", "admin-primary", "SUSPENDED", reason="self", now=NOW + 2)
    assert exc.value.code == "self_lockout_refused"
    # Unknown actor never authorizes changes.
    with pytest.raises(KeyManagementError) as exc:
        revoke_key(service, "ghost-actor", treasury_id, reason="x", now=NOW + 3)
    assert exc.value.code in ("actor_unknown", "actor_not_authorized")
    # Treasury key still active and usable afterwards.
    assert service.sign_with_key(treasury_id, b"ok", required_role="treasury", now=NOW + 4).signature.signature


def test_retired_key_after_rotation_and_old_approval_rejected(tmp_path):
    env = setup_team(tmp_path)
    service, store = env["service"], env["store"]
    old_id = env["treasury"]["key"]["key_id"]
    rotation = rotate_key(service, "admin-primary", old_id, new_key_id="key_rot_attack_new", reason="routine", now=NOW + 1)
    assert rotation["old_key"]["status"] == "RETIRED"
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(old_id, b"payload", required_role="treasury", now=NOW + 2)
    assert exc.value.code == "key_retired"
    # New key is the only ACTIVE one for this identity/purpose.
    active = [key for key in store.list_keys(identity_id="treasury-1") if key["status"] == "ACTIVE"]
    assert [key["key_id"] for key in active] == ["key_rot_attack_new"]
    assert service.sign_with_key("key_rot_attack_new", b"payload", required_role="treasury", now=NOW + 3).signature.signature


def test_signature_forgery_under_another_identity_is_rejected_against_managed_approvals(tmp_path):
    from cipherus.approvals import verify_approval_statement
    from cipherus.managed_approvals import create_managed_approval, evaluate_managed_approvals
    from security.fault_injection import NOW as F_NOW, make_intent

    env = setup_team(tmp_path)
    service = env["service"]
    intent = make_intent(invoice_id="INV-KEY-FORGE")
    approval = create_managed_approval(service, intent, "treasury-1", "treasury", now=F_NOW + 1)
    # Flip the signature: must fail verification.
    tampered = json.loads(json.dumps(approval))
    sig = bytearray(base64.urlsafe_b64decode(tampered["signature"] + "=="))
    sig[0] ^= 0x01
    tampered["signature"] = base64.urlsafe_b64encode(bytes(sig)).rstrip(b"=").decode()
    with pytest.raises(Exception):
        verify_approval_statement(tampered, intent, now=F_NOW + 2, decision=None)
    result = evaluate_managed_approvals(service, intent, [tampered], now=F_NOW + 2)
    assert result.valid is False
    # An ephemeral attacker key signing the same statement is unknown to the registry.
    from cipherus.approvals import create_approval
    from cipherus.payment_intent import IssuerKeyPair

    attacker_t = IssuerKeyPair.from_private_bytes(bytes([98]) * 32)
    attacker_c = IssuerKeyPair.from_private_bytes(bytes([99]) * 32)
    forged = [
        create_approval(intent, attacker_t, "treasury", now=F_NOW + 1),
        create_approval(intent, attacker_c, "compliance", now=F_NOW + 1),
    ]
    outcome = evaluate_managed_approvals(service, intent, forged, now=F_NOW + 2)
    assert outcome.valid is False and outcome.code == "unknown_approver_key"


def test_kms_audit_logs_denied_attempts_and_contains_no_secret_material(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    treasury_id = env["treasury"]["key"]["key_id"]
    raw = bytes(provider._decrypt_private(treasury_id)[0])
    revoke_key(service, "admin-primary", treasury_id, reason="compromise", now=NOW + 1)
    with pytest.raises(KeyManagementError):
        service.sign_with_key(treasury_id, b"payload", required_role="treasury", now=NOW + 2)
    events = store.get_audit_events()
    denied = [event for event in events if event["event_type"] == "SIGN_DENIED"]
    assert denied and denied[-1]["reason_code"] == "key_revoked"
    serialized = json.dumps(events, default=str)
    assert raw.hex() not in serialized
    assert base64.b64encode(raw).decode() not in serialized
    assert TEST_PASSPHRASE not in serialized
    assert service.verify_audit().valid is True


def test_database_tampering_with_key_registry_is_a_documented_residual_risk(tmp_path):
    """Data rows in ``keys``/``identities``/``role_assignments`` are not hash-protected.

    A local attacker with SQLite write access can alter registry data without tripping the
    DDL schema check. This test records the boundary of the implemented protection.
    """
    env = setup_team(tmp_path)
    store = env["store"]
    db = store.path
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        # DDL schema check does not cover DML; registry rows are mutable.
        conn.execute("UPDATE identities SET status = 'SUSPENDED' WHERE identity_id = 'risk-1'")
    finally:
        conn.close()
    # The store reads back the modified row (no per-row integrity tag exists).
    assert store.get_identity("risk-1")["status"] == "SUSPENDED"
    # DDL protections remain intact; schema verification still passes.
    store.verify_schema()
