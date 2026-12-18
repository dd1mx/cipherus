from __future__ import annotations

import json
import os
import sqlite3

import pytest

from cipherus import cli
from key_fixtures import ALT_PASSPHRASE, NOW, TEST_PASSPHRASE


def run(capsys, argv):
    code = cli.main(argv)
    out = capsys.readouterr().out
    return code, json.loads(out), out


@pytest.fixture
def kms_env(tmp_path, monkeypatch):
    monkeypatch.setenv("CIPHERUS_KMS_PASSPHRASE", TEST_PASSPHRASE)
    return {
        "db": str(tmp_path / "kms.sqlite3"),
        "keys": str(tmp_path / "keys"),
        "tmp": tmp_path,
    }


def io_args(env, now: int | None = NOW):
    args = ["--db", env["db"], "--keys-dir", env["keys"]]
    if now is not None:
        args += ["--now", str(now)]
    return args


def bootstrap_cli(capsys, env, now: int = NOW):
    return run(
        capsys,
        ["keys", "register-identity", "admin-primary", "--name", "CLI Administrator", "--bootstrap-admin", *io_args(env, now)],
    )


def test_keys_demo_command(capsys):
    code = cli.main(["keys-demo"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 0 and payload["ok"] is True
    assert payload["demo"] == "kms-key-management"
    assert payload["provider"]["security_level"] == "software_encrypted_local"
    assert payload["provider"]["hardware_backed"] is False
    assert payload["provider"]["encrypted_at_rest"] is True
    assert "NOT an HSM" in payload["provider"]["warning"]
    assert len(payload["steps"]) == 11 and all(step["ok"] for step in payload["steps"])
    step_names = [step["step"] for step in payload["steps"]]
    for required in (
        "bootstrap_administrator", "create_managed_approver_identities", "policy_decision",
        "create_managed_v2_approvals", "verify_managed_approvals", "rotate_treasury_key",
        "historical_verification_after_rotation", "revoke_treasury_key",
        "revoked_key_cannot_authorize_new_payment", "verify_audit_chain",
    ):
        assert required in step_names
    assert TEST_PASSPHRASE not in out
    assert "PRIVATE KEY" not in out and "ciphertext" not in out
    ledger = next(step for step in payload["steps"] if step["step"] == "verify_audit_chain")
    assert ledger["event_count"] == payload["steps"][-1]["event_count"]
    assert len(ledger["head_hash"]) == 64


def test_cli_bootstrap_generate_list_and_inspect(kms_env, capsys):
    env = kms_env
    code, payload, out = bootstrap_cli(capsys, env)
    assert code == 0 and payload["ok"] is True and payload["bootstrap"] is True
    admin_key_id = payload["key"]["key_id"]
    assert payload["key"]["status"] == "ACTIVE" and payload["identity"]["identity_id"] == "admin-primary"
    assert payload["provider"]["security_level"] == "software_encrypted_local"
    assert payload["provider"]["hardware_backed"] is False and "NOT an HSM" in payload["provider"]["notice"]
    assert TEST_PASSPHRASE not in out

    # Second bootstrap is refused.
    code, err, _ = bootstrap_cli(capsys, env)
    assert code == 2 and err["error"]["code"] == "bootstrap_already_initialized"

    code, payload, _ = run(
        capsys, ["keys", "register-identity", "treasury-1", "--name", "Treasury One", "--actor", "admin-primary", *io_args(env)]
    )
    assert code == 0 and payload["identity"]["created_by"] == "admin-primary"
    code, payload, out = run(
        capsys,
        ["keys", "generate", "--identity", "treasury-1", "--actor", "admin-primary", "--key-id", "key_treasury_cli", *io_args(env)],
    )
    assert code == 0 and payload["key"]["status"] == "ACTIVE" and payload["key"]["public_key"]
    assert payload["provider"]["security_level"] == "software_encrypted_local" and TEST_PASSPHRASE not in out
    code, payload, _ = run(
        capsys, ["keys", "assign-role", "treasury-1", "treasury", "--actor", "admin-primary", "--reason", "cli test", *io_args(env)]
    )
    assert code == 0 and payload["assignment"]["role"] == "treasury" and payload["assignment"]["granted_by"] == "admin-primary"
    code, err, _ = run(capsys, ["keys", "assign-role", "treasury-1", "treasury", "--actor", "admin-primary", *io_args(env)])
    assert code == 2 and err["error"]["code"] == "role_already_assigned"
    # Unauthorized actor cannot perform administrative actions.
    code, err, _ = run(capsys, ["keys", "assign-role", "treasury-1", "compliance", "--actor", "treasury-1", *io_args(env)])
    assert code == 2 and err["error"]["code"] == "actor_not_authorized"

    code, payload, out = run(capsys, ["keys", "list", *io_args(env)])
    assert code == 0 and payload["count"] == 2
    by_id = {item["key_id"]: item for item in payload["keys"]}
    assert by_id[admin_key_id]["effective_status"] == "ACTIVE" and by_id["key_treasury_cli"]["effective_status"] == "ACTIVE"
    assert "private_key" not in out.lower() and "PRIVATE KEY" not in out and TEST_PASSPHRASE not in out
    assert all("public_key" in item and "private_key" not in item for item in payload["keys"])

    code, payload, out = run(capsys, ["keys", "inspect", "key_treasury_cli", *io_args(env)])
    assert code == 0 and payload["key_id"] == "key_treasury_cli"
    assert payload["identity"]["identity_id"] == "treasury-1" and payload["active_roles"] == ["treasury"]
    assert payload["effective_status"] == "ACTIVE" and payload["authorized_for_new_signatures"] is True
    assert payload["provider"]["capabilities"]["hardware_backed"] is False
    assert [row["new_status"] for row in payload["status_history"]] == ["PENDING", "ACTIVE"]
    assert TEST_PASSPHRASE not in out and "ciphertext" not in out
    code, err, _ = run(capsys, ["keys", "inspect", "key_missing", *io_args(env)])
    assert code == 2 and err["error"]["code"] == "key_not_found"

    # Metadata list/inspect do not require the passphrase environment variable.
    code, payload, _ = run(capsys, ["keys", "list", *io_args(env, None)])
    assert code == 0 and payload["count"] == 2


def test_cli_rotate_suspend_resume_revoke_and_confirmation(kms_env, capsys):
    env = kms_env
    bootstrap_cli(capsys, env)
    run(capsys, ["keys", "register-identity", "treasury-1", "--name", "Treasury", "--actor", "admin-primary", *io_args(env)])
    run(capsys, ["keys", "generate", "--identity", "treasury-1", "--actor", "admin-primary", "--key-id", "key_rot_old", *io_args(env)])
    run(capsys, ["keys", "assign-role", "treasury-1", "treasury", "--actor", "admin-primary", *io_args(env)])

    code, payload, out = run(
        capsys,
        ["keys", "rotate", "key_rot_old", "--actor", "admin-primary", "--new-key-id", "key_rot_new", "--reason", "routine", *io_args(env, NOW + 10)],
    )
    assert code == 0 and payload["ok"] is True
    assert payload["rotation"]["status"] == "RETIRED" and payload["old_key"]["status"] == "RETIRED" and payload["new_key"]["status"] == "ACTIVE"
    assert payload["steps"] == ["PENDING", "AUTHORIZED", "ACTIVE", "RETIRED"]
    assert payload["provider"]["security_level"] == "software_encrypted_local" and TEST_PASSPHRASE not in out

    # Suspension requires explicit confirmation flag.
    code, err, _ = run(capsys, ["keys", "suspend", "key_rot_new", "--actor", "admin-primary", "--reason", "investigation", *io_args(env)])
    assert code == 2 and err["error"]["code"] == "confirmation_required"
    code, payload, _ = run(capsys, ["keys", "suspend", "key_rot_new", "--actor", "admin-primary", "--reason", "investigation", "--yes", *io_args(env, NOW + 20)])
    assert code == 0 and payload["key"]["status"] == "SUSPENDED"
    code, err, _ = run(capsys, ["keys", "resume", "key_rot_new", "--actor", "admin-primary", *io_args(env, NOW + 21)])
    assert code == 2 and err["error"]["code"] == "confirmation_required"
    code, payload, _ = run(capsys, ["keys", "resume", "key_rot_new", "--actor", "admin-primary", "--yes", *io_args(env, NOW + 22)])
    assert code == 0 and payload["key"]["status"] == "ACTIVE"

    # Revocation requires explicit confirmation flag and reason; repeated revocation is idempotent.
    code, err, _ = run(capsys, ["keys", "revoke", "key_rot_new", "--actor", "admin-primary", "--reason", "compromise", *io_args(env)])
    assert code == 2 and err["error"]["code"] == "confirmation_required"
    code, payload, _ = run(capsys, ["keys", "revoke", "key_rot_new", "--actor", "admin-primary", "--reason", "compromise", "--yes", *io_args(env, NOW + 30)])
    assert code == 0 and payload["key"]["status"] == "REVOKED" and payload["key"]["revoked_at"] == NOW + 30
    code, payload, _ = run(capsys, ["keys", "revoke", "key_rot_new", "--actor", "admin-primary", "--reason", "again", "--yes", *io_args(env, NOW + 40)])
    assert code == 0 and payload["key"]["status"] == "REVOKED" and payload["key"]["revoked_at"] == NOW + 30

    # delete-material also requires explicit confirmation and only works on inactive keys.
    code, err, _ = run(capsys, ["keys", "delete-material", "key_rot_new", "--actor", "admin-primary", *io_args(env)])
    assert code == 2 and err["error"]["code"] == "confirmation_required"
    code, payload, _ = run(capsys, ["keys", "delete-material", "key_rot_new", "--actor", "admin-primary", "--yes", *io_args(env, NOW + 41)])
    assert code == 0 and payload["key"]["material_deleted"] is True and payload["key"]["public_key"]
    code, err, _ = run(capsys, ["keys", "delete-material", "key_rot_old", "--actor", "admin-primary", "--yes", *io_args(env, NOW + 42)])
    assert code == 0  # retired key material can be deleted, public metadata stays
    # Rotation of a retired key is refused.
    code, err, _ = run(capsys, ["keys", "rotate", "key_rot_new", "--actor", "admin-primary", *io_args(env, NOW + 43)])
    assert code == 2 and err["error"]["code"] == "key_not_rotatable"


def test_cli_audit_and_verify_audit_including_tamper_detection(kms_env, capsys):
    env = kms_env
    bootstrap_cli(capsys, env)
    run(capsys, ["keys", "register-identity", "risk-1", "--name", "Risk One", "--actor", "admin-primary", *io_args(env)])
    run(capsys, ["keys", "generate", "--identity", "risk-1", "--actor", "admin-primary", "--key-id", "key_audit_cli", *io_args(env)])
    run(capsys, ["keys", "assign-role", "risk-1", "risk", "--actor", "admin-primary", *io_args(env)])

    code, payload, _ = run(capsys, ["keys", "audit", "--db", env["db"], "--limit", "5"])
    assert code == 0 and payload["ok"] is True and payload["count"] == 5
    assert payload["checkpoint"]["event_count"] > 5 and len(payload["checkpoint"]["head_hash"]) == 64
    assert all(event["event_type"] for event in payload["events"])
    code, payload, _ = run(capsys, ["keys", "audit", "--db", env["db"], "--key-id", "key_audit_cli", "--event-type", "KEY_GENERATED"])
    assert code == 0 and payload["count"] == 1 and payload["events"][0]["key_id"] == "key_audit_cli"

    code, payload, _ = run(capsys, ["keys", "verify-audit", "--db", env["db"]])
    assert code == 0 and payload["ok"] is True and payload["verification"]["valid"] is True
    checkpoint = payload["checkpoint"]
    code, payload, _ = run(
        capsys,
        ["keys", "verify-audit", "--db", env["db"], "--expected-head", checkpoint["head_hash"], "--expected-count", str(checkpoint["event_count"])],
    )
    assert code == 0 and payload["verification"]["valid"] is True
    # Wrong checkpoint is detected: exit code 1 with chain_truncated/checkpoint errors.
    code, payload, _ = run(
        capsys, ["keys", "verify-audit", "--db", env["db"], "--expected-head", checkpoint["head_hash"], "--expected-count", str(checkpoint["event_count"] + 5)]
    )
    assert code == 1 and payload["ok"] is False and payload["verification"]["valid"] is False
    codes = {error["code"] for error in payload["verification"]["errors"]}
    assert "checkpoint_event_count_mismatch" in codes and "chain_truncated" in codes

    # Tamper with an audit event after dropping the append-only trigger; verify-audit detects it.
    conn = sqlite3.connect(env["db"], isolation_level=None)
    try:
        conn.execute("DROP TRIGGER key_audit_events_no_update")
        conn.execute("UPDATE key_audit_events SET details_json = ? WHERE seq = 2", (json.dumps({"tampered": True}),))
    finally:
        conn.close()
    code, payload, _ = run(capsys, ["keys", "verify-audit", "--db", env["db"]])
    assert code == 1 and payload["ok"] is False and payload["verification"]["valid"] is False
    assert "event_hash_mismatch" in {error["code"] for error in payload["verification"]["errors"]}
    # Audit remains readable after tamper so operators can investigate.
    code, payload, _ = run(capsys, ["keys", "audit", "--db", env["db"], "--limit", "2"])
    assert code == 0 and payload["count"] == 2


def test_cli_passphrase_handling_never_uses_arguments_or_leaks(kms_env, capsys, monkeypatch):
    env = kms_env
    # Missing passphrase in non-interactive execution fails closed before creating keys.
    monkeypatch.delenv("CIPHERUS_KMS_PASSPHRASE", raising=False)
    code, payload, out = run(capsys, ["keys", "register-identity", "admin-x", "--name", "Admin X", "--bootstrap-admin", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "passphrase_required"
    assert "CIPHERUS_KMS_PASSPHRASE" in payload["error"]["message"]
    assert not os.path.exists(env["keys"])
    assert not os.path.exists(env["db"])

    # Wrong passphrase is an explicit authentication failure; passphrase is never included in the output.
    monkeypatch.setenv("CIPHERUS_KMS_PASSPHRASE", TEST_PASSPHRASE)
    bootstrap_cli(capsys, env)
    monkeypatch.setenv("CIPHERUS_KMS_PASSPHRASE", ALT_PASSPHRASE)
    code, payload, out = run(
        capsys, ["keys", "register-identity", "treasury-x", "--name", "Treasury X", "--actor", "admin-primary", *io_args(env)]
    )
    assert code == 2 and payload["error"]["code"] == "authentication_failed"
    assert ALT_PASSPHRASE not in out and TEST_PASSPHRASE not in out

    # Restore passphrase; ensure normal output and generated files contain no secrets.
    monkeypatch.setenv("CIPHERUS_KMS_PASSPHRASE", TEST_PASSPHRASE)
    code, payload, out = run(capsys, ["keys", "generate", "--identity", "admin-primary", "--actor", "admin-primary", "--purpose", "recovery", *io_args(env)])
    assert code == 0 and payload["key"]["status"] == "ACTIVE"
    assert TEST_PASSPHRASE not in out and "PRIVATE KEY" not in out and "ciphertext" not in out
    for path in (env["tmp"] / "keys").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert TEST_PASSPHRASE.encode() not in data
            if path.name.endswith(".key.json"):
                envelope = json.loads(data.decode("utf-8"))
                assert set(envelope["cipher"]) == {"name", "nonce", "ciphertext"}
                assert "private" not in envelope and "seed" not in envelope
    db_bytes = (env["tmp"] / "kms.sqlite3").read_bytes()
    assert TEST_PASSPHRASE.encode() not in db_bytes and b"PRIVATE KEY" not in db_bytes


def test_cli_generate_and_role_errors(kms_env, capsys):
    env = kms_env
    bootstrap_cli(capsys, env)
    code, payload, _ = run(capsys, ["keys", "generate", "--identity", "missing-identity", "--actor", "admin-primary", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "identity_not_found"
    code, payload, _ = run(capsys, ["keys", "generate", "--identity", "admin-primary", "--actor", "ghost-actor", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "actor_unknown"
    code, payload, _ = run(capsys, ["keys", "generate", "--identity", "admin-primary", "--actor", "admin-primary", "--key-id", "bad key", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "invalid_key_id"
    code, payload, _ = run(capsys, ["keys", "register-identity", "Bad ID", "--name", "Bad", "--actor", "admin-primary", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "invalid_identity_id"
    # A second active approval key for the same identity is refused.
    code, payload, _ = run(capsys, ["keys", "generate", "--identity", "admin-primary", "--actor", "admin-primary", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "active_key_exists"
    # revoke-role on a missing assignment.
    code, payload, _ = run(capsys, ["keys", "revoke-role", "admin-primary", "risk", "--actor", "admin-primary", "--reason", "none", *io_args(env)])
    assert code == 2 and payload["error"]["code"] == "role_assignment_not_found"
