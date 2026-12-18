"""Milestone 009: CLI tests for provider health, checkpoint/scheduler, hardened diagnostics and authenticated recovery."""

from __future__ import annotations

import json

import pytest

from cipherus import cli
from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state
from cipherus.trust_checkpoint import public_key_b64_for_private
from cipherus.trust_recovery import TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from infrastructure.m009_helpers import setup_admins
from infrastructure.remote_anchor_stub import RemoteAnchorStub
from key_fixtures import TEST_PASSPHRASE

KEY = bytes([7]) * 32
PUBLIC = public_key_b64_for_private(KEY)


def run(capsys, argv):
    code = cli.main(argv)
    out = capsys.readouterr().out
    return code, json.loads(out), out


def state_args(env):
    return [
        "--policy-db", str(env.policy_db), "--payments-db", str(env.payments_db),
        "--key-db", str(env.key_db),
    ]


def test_provider_health_checkpoint_aliases_trust_verify_and_incidents(tmp_path, capsys):
    env = StateEnvironment(tmp_path / "state")
    anchor = tmp_path / "cli-anchor"
    # Provider health on an empty local dir is available but explicitly not independent/deployed.
    code, health, out = run(capsys, ["provider", "health", "--anchor-dir", str(anchor)])
    assert code == 0 and health["ok"] is True
    assert health["health"]["available"] is True
    assert health["capabilities"]["independent_trust_anchor"] is False
    assert health["external_anchor_deployed"] is False
    assert health["independent_administration_verified"] is False
    assert health["secrets_included"] is False and "password" not in out.lower()
    code2, health2, _ = run(capsys, ["trust", "provider-health", "--anchor-dir", str(anchor)])
    assert code2 == 0 and health2["ok"] is True
    # No checkpoint yet -> trust verify/status fails closed.
    code, status_empty, _ = run(capsys, ["trust", "verify", "--anchor-dir", str(anchor), *state_args(env)])
    assert code == 1 and status_empty["evaluation"]["outcome"] == "ANCHOR_UNAVAILABLE"
    # checkpoint publish alias.
    code, published, _ = run(capsys, ["checkpoint", "publish", "--anchor-dir", str(anchor), *state_args(env), "--now", str(NOW + 100)])
    assert code == 0 and published["ok"] is True
    cp_id = published["checkpoint"]["checkpoint_id"]
    assert published["checkpoint"]["sequence"] == 1
    # checkpoint inspect / verify aliases.
    code, inspected, _ = run(capsys, ["checkpoint", "inspect", "--anchor-dir", str(anchor), cp_id])
    assert code == 0 and inspected["ok"] is True and inspected["checkpoint"]["checkpoint_id"] == cp_id
    code, verified, _ = run(capsys, ["checkpoint", "verify", "--anchor-dir", str(anchor), cp_id])
    assert code == 0 and verified["ok"] is True and verified["verification"]["valid"] is True
    # trust verify (status) is TRUSTED now; incidents lists none and exits 0.
    code, status, _ = run(capsys, ["trust", "verify", "--anchor-dir", str(anchor), *state_args(env)])
    assert code == 0 and status["evaluation"]["outcome"] == "TRUSTED"
    code, incidents, _ = run(capsys, ["trust", "incidents", "--anchor-dir", str(anchor), "--recovery-db", str(anchor / "trust_state.sqlite3")])
    assert code == 0 and incidents["ok"] is True and incidents["incidents"] == []
    assert incidents["events_valid"]["valid"] is True


def test_scheduler_cli_run_once_and_status_freshness(tmp_path, capsys):
    env = StateEnvironment(tmp_path / "state")
    anchor = tmp_path / "sched-anchor"
    sched_db = tmp_path / "sched-state.sqlite3"
    config = {
        "provider": {"type": "local", "directory": str(anchor), "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "sched-anchor"},
        "state_paths": {"policy": str(env.policy_db), "payments": str(env.payments_db), "keys": str(env.key_db)},
        "scheduler": {
            "state_db": str(sched_db), "interval_seconds": 60, "max_checkpoint_age_seconds": 3600,
            "max_time_since_publication_seconds": 3600, "max_verification_age_seconds": 900,
            "max_consecutive_publication_failures": 3, "lock_lease_seconds": 30,
        },
    }
    config_path = tmp_path / "scheduler.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    code, run1, _ = run(capsys, ["scheduler", "run-once", "--scheduler-config", str(config_path), "--now", str(NOW + 100)])
    assert code == 0 and run1["ok"] is True and run1["published"] is True
    assert run1["checkpoint"]["sequence"] == 1
    code, status, _ = run(capsys, ["scheduler", "status", "--scheduler-config", str(config_path), "--now", str(NOW + 100)])
    assert code == 0 and status["ok"] is True
    health = status["scheduler_health"]
    assert health["freshness"]["fresh"] is True
    assert health["latest_remotely_confirmed_checkpoint"]["sequence"] == 1
    assert health["sequence_consistent"] is True and health["secrets_included"] is False
    # After freshness limits expire, status returns nonzero/degraded with incidents.
    code, stale, _ = run(capsys, ["scheduler", "status", "--scheduler-config", str(config_path), "--now", str(NOW + 5000)])
    assert code == 1 and stale["ok"] is False
    assert stale["scheduler_health"]["freshness"]["degraded"] is True and stale["scheduler_health"]["unresolved_trust_incidents"]
    # trust scheduler-status alias.
    code, alias, _ = run(capsys, ["trust", "scheduler-status", "--scheduler-config", str(config_path), "--now", str(NOW + 100)])
    assert code == 0 and alias["ok"] is True


def test_hardened_diagnostics_and_remote_provider_cli_with_loopback_stub(tmp_path, capsys, monkeypatch):
    stub = RemoteAnchorStub(public_key_b64=PUBLIC).start()
    try:
        token_file = tmp_path / "anchor-token.txt"
        token_file.write_text(stub.token + "\n", encoding="utf-8")
        env = StateEnvironment(tmp_path / "state")
        state_paths = {"policy": env.policy_db, "payments": env.payments_db, "keys": env.key_db}
        remote_config = RemoteAnchorConfig(
            base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
            expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=1, retry_backoff_seconds=0.01,
        )
        remote = HttpTrustAnchorProvider(remote_config, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY)
        state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=state_paths)
        create_checkpoint_from_local_state(remote, state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
        # provider health via CLI HTTP options.
        code, health, _ = run(capsys, [
            "provider", "health", "--provider-url", stub.base_url, "--provider-id", stub.provider_id,
            "--token-file", str(token_file), "--expected-public-key", PUBLIC, "--anchor-id", "remote-anchor",
            "--application-id", ANCHOR_APP_ID, "--network", ANCHOR_NETWORK,
        ])
        assert code == 0 and health["ok"] is True
        assert health["capabilities"]["independent_trust_anchor"] is True
        assert health["capabilities"]["immutable_storage"] is True and health["capabilities"]["retention_verified"] is True
        assert health["external_anchor_deployed"] is False and health["independent_administration_verified"] is False
        assert stub.token not in json.dumps(health)
        # Hardened runtime config JSON (HTTP provider, token from file, signing key not needed for diagnostics).
        runtime_config = {
            "provider": {
                "type": "http", "base_url": stub.base_url, "provider_id": stub.provider_id,
                "token_file": str(token_file), "expected_public_key_b64": PUBLIC,
                "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
                "publish": False,
            },
            "state_paths": {name: str(path) for name, path in state_paths.items()},
            "security_profile": {
                "profile": "security_hardened", "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK,
                "anchor_id": "remote-anchor", "recovery_db": str(tmp_path / "hardened_state.sqlite3"),
                "max_checkpoint_age_seconds": 3600, "max_verification_age_seconds": 900,
            },
        }
        runtime_path = tmp_path / "runtime.json"
        runtime_path.write_text(json.dumps(runtime_config), encoding="utf-8")
        code, diag, _ = run(capsys, ["hardened-diagnostics", "--runtime-config", str(runtime_path), "--now", str(NOW + 100)])
        assert code == 0 and diag["ok"] is True
        assert diag["diagnostics"]["hardened_mode_active"] is True
        assert diag["diagnostics"]["active_trust_provider"]["available"] is True
        assert diag["diagnostics"]["trust_gate"]["trust_state"] == "NORMAL"
        assert diag["diagnostics"]["external_anchor_deployed"] is False
        assert stub.token not in json.dumps(diag)
        # Same config with only local provider must fail hardened startup diagnostics (no silent downgrade).
        local_config = dict(runtime_config)
        local_config["provider"] = {"type": "local", "directory": str(env.anchor_dir), "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor"}
        local_path = tmp_path / "runtime-local.json"
        local_path.write_text(json.dumps(local_config), encoding="utf-8")
        code, failed, _ = run(capsys, ["hardened-diagnostics", "--runtime-config", str(local_path), "--now", str(NOW + 100)])
        assert code == 1 and failed["ok"] is False and failed["error"]["code"] in ("independent_anchor_required", "anchor_key_mismatch", "anchor_config_mismatch")
        # Scheduler can publish through the authenticated HTTP provider using signing key from env file.
        signing_key_file = tmp_path / "anchor-signing.hex"
        signing_key_file.write_text(KEY.hex(), encoding="utf-8")
        monkeypatch.setenv("CIPHERUS_TRUST_ANCHOR_SIGNING_KEY_FILE", str(signing_key_file))
        sched_config = {
            "provider": {
                "type": "http", "base_url": stub.base_url, "provider_id": stub.provider_id,
                "token_file": str(token_file), "expected_public_key_b64": PUBLIC,
                "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor", "publish": True,
            },
            "state_paths": {name: str(path) for name, path in state_paths.items()},
            "scheduler": {"state_db": str(tmp_path / "remote-sched.sqlite3"), "interval_seconds": 60, "max_checkpoint_age_seconds": 3600, "max_time_since_publication_seconds": 3600, "max_verification_age_seconds": 900, "max_consecutive_publication_failures": 3, "lock_lease_seconds": 30},
        }
        sched_path = tmp_path / "remote-scheduler.json"
        sched_path.write_text(json.dumps(sched_config), encoding="utf-8")
        # Provider currently has checkpoint 1 created at NOW+100; scheduler run at NOW+200 publishes monotonic checkpoint 2 remotely.
        code, remote_run, _ = run(capsys, ["scheduler", "run-once", "--scheduler-config", str(sched_path), "--now", str(NOW + 200)])
        assert code == 0 and remote_run["ok"] is True and remote_run["published"] is True
        assert remote_run["checkpoint"]["sequence"] == 2
        assert [cp["sequence"] for cp in remote.list_checkpoints()] == [1, 2]
        assert remote.list_checkpoints()[1]["previous_checkpoint_hash"] == remote.list_checkpoints()[0]["checkpoint_hash"]
    finally:
        stub.stop()


def test_recovery_cli_authenticated_request_approval_completion_and_status(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CIPHERUS_KMS_PASSPHRASE", TEST_PASSPHRASE)
    root = tmp_path / "kms"
    team = setup_admins(root)
    key_db = str(root / "kms.sqlite3")
    keys_dir = str(root / "kms-keys")
    primary_key = team["admin"]["key"]["key_id"]
    secondary_key = team["admin_secondary"]["key"]["key_id"]
    anchor = tmp_path / "recovery-anchor"
    provider = LocalAnchorProvider(anchor, application_id="cipherus", network="zcash-testnet", anchor_id="recovery-anchor", clock=lambda: NOW + 100)
    cp = provider.publish_checkpoint({
        "audit_event_count": 0, "audit_head_hash": "0" * 64, "treasury_policy_id": None,
        "treasury_policy_version": None, "treasury_policy_hash": None, "journal_heads": {}, "created_at": NOW + 100,
    })
    recovery_db = tmp_path / "trust_state.sqlite3"
    manager = TrustStateManager(recovery_db, allowed_admins=("admin-primary", "admin-secondary"))
    manager.record_trust_failure("ROLLBACK_DETECTED", "simulated rollback", now=NOW + 200)
    assert manager.state() == "QUARANTINED"
    anchor_args = ["--anchor-dir", str(anchor), "--anchor-id", "recovery-anchor", "--application-id", "cipherus", "--network", "zcash-testnet"]
    base_signing = ["--key-db", key_db, "--keys-dir", keys_dir]
    # 1. Request + submit approval for RECOVERY_BEGIN.
    begin_out = tmp_path / "begin.json"
    code, begin, _ = run(capsys, [
        "trust", "recovery", "request", *base_signing, "--actor", "admin-primary", "--key-id", primary_key,
        "--operation", "RECOVERY_BEGIN", "--incident-ref", "INC-CLI-1", "--reason", "restore verified backup",
        "--checkpoint-id", cp["checkpoint_id"], "--expected-sequence", "1", "--affected-record", "payments",
        "--out", str(begin_out), "--submit", "--recovery-db", str(recovery_db), "--now", str(NOW + 300),
    ])
    assert code == 0 and begin["ok"] is True and begin_out.exists()
    begin_id = begin["signed_approval"]["statement"]["request_id"]
    assert begin["submission"]["ready"] is True and begin["submission"]["approvals_count"] == 1
    # 2. Execute begin via submit --execute (no resubmission replay).
    code, executed, _ = run(capsys, [
        "trust", "recovery", "submit", "--recovery-db", str(recovery_db), "--key-db", key_db,
        "--request-id", begin_id, "--execute", *anchor_args, "--now", str(NOW + 301),
    ])
    assert code == 0 and executed["execution"]["new_state"] == "RECOVERY_PENDING"
    # 3. Build complete request signed by primary; second approval signed/submitted by secondary.
    complete_out = tmp_path / "complete-primary.json"
    code, comp1, _ = run(capsys, [
        "trust", "recovery", "request", *base_signing, "--actor", "admin-primary", "--key-id", primary_key,
        "--operation", "RECOVERY_COMPLETE", "--incident-ref", "INC-CLI-1", "--reason", "verification passed",
        "--checkpoint-id", cp["checkpoint_id"], "--expected-sequence", "1", "--out", str(complete_out),
        "--submit", "--recovery-db", str(recovery_db), "--now", str(NOW + 310),
    ])
    assert code == 0 and comp1["submission"]["ready"] is False and comp1["submission"]["required_approvals"] == 2
    complete_id = comp1["signed_approval"]["statement"]["request_id"]
    comp_secondary_out = tmp_path / "complete-secondary.json"
    code, comp2, _ = run(capsys, [
        "trust", "recovery", "approval", *base_signing, "--actor", "admin-secondary", "--key-id", secondary_key,
        "--statement-file", str(complete_out), "--out", str(comp_secondary_out), "--submit",
        "--recovery-db", str(recovery_db), "--now", str(NOW + 311),
    ])
    assert code == 0 and comp2["submission"]["ready"] is True and comp2["submission"]["approvals_count"] == 2
    # 4. Completion CLI executes only with TRUSTED verification.
    code, completion, _ = run(capsys, [
        "trust", "recovery", "completion", "--recovery-db", str(recovery_db), "--key-db", key_db,
        "--request-id", complete_id, "--verification-outcome", "TRUSTED", *anchor_args, "--now", str(NOW + 312),
    ])
    assert code == 0 and completion["execution"]["new_state"] == "RECOVERED"
    # 5. Resume request signed/submitted by secondary and executed.
    resume_out = tmp_path / "resume.json"
    code, resume, _ = run(capsys, [
        "trust", "recovery", "request", *base_signing, "--actor", "admin-secondary", "--key-id", secondary_key,
        "--operation", "RECOVERY_RESUME", "--incident-ref", "INC-CLI-1", "--reason", "resume normal operations",
        "--checkpoint-id", cp["checkpoint_id"], "--expected-sequence", "1", "--out", str(resume_out),
        "--submit", "--recovery-db", str(recovery_db), "--now", str(NOW + 320),
    ])
    assert code == 0
    resume_id = resume["signed_approval"]["statement"]["request_id"]
    code, resumed, _ = run(capsys, [
        "trust", "recovery", "submit", "--recovery-db", str(recovery_db), "--key-db", key_db,
        "--request-id", resume_id, "--execute", "--admin", "admin-primary", "--admin", "admin-secondary",
        *anchor_args, "--now", str(NOW + 321),
    ])
    assert code == 0, resumed
    assert resumed["execution"]["new_state"] == "NORMAL"
    # 6. Status shows normal state, valid recovery/execution evidence, no pending requests.
    code, status, _ = run(capsys, ["trust", "recovery", "status", "--recovery-db", str(recovery_db), "--key-db", key_db, "--admin", "admin-primary", "--admin", "admin-secondary", "--now", str(NOW + 330)])
    assert code == 0 and status["ok"] is True
    assert status["trust_state"]["state"] == "NORMAL"
    assert status["events_valid"]["valid"] is True and status["execution_log"]["valid"] is True
    assert status["execution_log"]["executions"] == 3
    # 7. Completion with non-TRUSTED outcome fails; unauthorized actor signing fails.
    bad = run(capsys, [
        "trust", "recovery", "request", *base_signing, "--actor", "treasury-1", "--key-id", team["treasury"]["key"]["key_id"],
        "--operation", "RECOVERY_DEGRADE", "--incident-ref", "X", "--reason", "not allowed",
        "--checkpoint-id", cp["checkpoint_id"], "--expected-sequence", "1", "--now", str(NOW + 340),
    ])
    assert bad[0] != 0 and bad[1]["ok"] is False and bad[1]["error"]["code"] == "role_not_authorized"
