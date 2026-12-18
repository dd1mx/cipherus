"""Milestone 008: CLI contract for infrastructure, trust and integrity commands."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from cipherus import cli
from cipherus.infrastructure_lab import STEP_NAMES
from infrastructure.helpers import NOW, StateEnvironment


def run(capsys, argv):
    code = cli.main(argv)
    out = capsys.readouterr().out
    return code, json.loads(out), out


def path_args(env):
    args = ["--policy-db", str(env.policy_db), "--payments-db", str(env.payments_db)]
    for flag, path in (("--invoice-db", env.invoice_db), ("--fraud-db", env.fraud_db), ("--key-db", env.key_db)):
        if path.exists():
            args += [flag, str(path)]
    return args


def test_infrastructure_info_and_backend_info_are_honest_and_offline(capsys):
    code, payload, out = run(capsys, ["infrastructure-info"])
    assert code == 0 and payload["ok"] is True
    assert payload["backend"] == "zecd" and payload["runtime_connected"] is False
    assert payload["verified_backend_version"] is None
    caps = payload["capabilities"]
    assert caps["network"] == "zcash-testnet" and caps["supports_shielded"] is True
    assert caps["supports_transparent"] is False and caps["supports_ironwood"] is None
    assert caps["fee_reporting"] is False
    assert payload["provider_is_hardware_backed"] is False
    assert "NOT an independent trust anchor" in payload["trust_anchor_note"]
    assert payload["secrets_displayed"] is False
    assert "password" not in out.lower()
    code2, payload2, _ = run(capsys, ["backend-info"])
    assert code2 == 0 and payload2["ok"] is True and payload2["backend"] == "zecd"


def test_infrastructure_demo_cli_reports_all_fourteen_steps(capsys):
    code, payload, _ = run(capsys, ["infrastructure-demo"])
    assert code == 0 and payload["ok"] is True
    assert payload["demo"] == "infrastructure-external-trust-layer"
    assert payload["fake_backend_only"] is True
    assert payload["independent_trust_anchor"] is False and payload["rollback_protected"] is False
    assert payload["trust_anchor_provider"] == "local_development_file_store"
    assert payload["passed"] == 14 and payload["failed"] == 0 and payload["total"] == 14
    assert [step["step"] for step in payload["steps"]] == list(STEP_NAMES)
    assert all(step["status"] == "PASS" and step["passed"] is True for step in payload["steps"])
    steps = {step["step"]: step for step in payload["steps"]}
    assert steps["detect_rollback_with_trusted_checkpoint"]["evidence"]["outcome"] == "ROLLBACK_DETECTED"
    assert steps["enter_quarantine"]["evidence"]["state"] == "QUARANTINED"
    assert steps["safe_recovery_with_explicit_authorization"]["evidence"]["final_state"] == "NORMAL"
    assert steps["verify_final_integrity_state"]["evidence"]["trust_outcome"] == "TRUSTED"
    assert "real Zcash transaction" not in json.dumps(payload).lower() or "no real zcash transaction" in json.dumps(payload).lower()


def test_infrastructure_bench_cli_returns_measured_sections(capsys):
    code, payload, _ = run(capsys, ["infrastructure-bench"])
    assert code == 0 and payload["ok"] is True
    results = payload["results"]
    for section in ("backend_rpc", "transaction_reconciliation", "trust_checkpoint", "record_integrity", "sqlite_contention", "startup_verification"):
        assert section in results
    assert results["sqlite_contention"]["chain_valid"] is True and results["sqlite_contention"]["errors"] == []
    assert results["backend_rpc"]["loopback_stub_http_rpc"]["get_network_info_3_rpc_calls"]["ops_per_second"] > 0


def test_trust_cli_checkpoint_status_chain_and_record_verification_flow(tmp_path, capsys):
    env = StateEnvironment(tmp_path)
    anchor = tmp_path / "cli-anchor"
    args = ["--anchor-dir", str(anchor), *path_args(env)]
    # No checkpoint yet -> ANCHOR_UNAVAILABLE, nonzero exit.
    code, payload, _ = run(capsys, ["trust", "status", *args])
    assert code == 1 and payload["ok"] is False
    assert payload["evaluation"]["outcome"] == "ANCHOR_UNAVAILABLE"
    # Create checkpoint via CLI.
    code, created, _ = run(capsys, ["trust", "create-checkpoint", *args, "--now", str(NOW + 100)])
    assert code == 0 and created["ok"] is True
    assert created["provider"]["provider_type"] == "local_development_file_store"
    assert created["provider"]["independent_trust_anchor"] is False
    cp = created["checkpoint"]
    assert cp["sequence"] == 1 and cp["previous_checkpoint_hash"] == "0" * 64
    assert cp["application_id"] == "cipherus" and cp["network"] == "zcash-testnet"
    assert cp["journal_heads"]["payments"]["count"] > 0
    cp_id = cp["checkpoint_id"]
    # Status is TRUSTED and exit 0.
    code, status, _ = run(capsys, ["trust", "status", *args])
    assert code == 0 and status["ok"] is True and status["evaluation"]["outcome"] == "TRUSTED"
    assert status["local_anchor_independent"] is False
    # Verify checkpoint, chain and inspect.
    code, verified, _ = run(capsys, ["trust", "verify-checkpoint", *args, cp_id])
    assert code == 0 and verified["ok"] is True and verified["verification"]["valid"] is True
    code, chain, _ = run(capsys, ["trust", "verify-chain", *args])
    assert code == 0 and chain["ok"] is True and chain["chain_verification"]["count"] == 1
    code, inspected, _ = run(capsys, ["trust", "inspect", *args, cp_id])
    assert code == 0 and inspected["ok"] is True and inspected["checkpoint"]["checkpoint_id"] == cp_id
    code, missing, _ = run(capsys, ["trust", "inspect", *args, "cp_" + "0" * 24])
    assert code == 1 and missing["ok"] is False and missing["error"]["code"] == "checkpoint_not_found"
    # Record verification via trust and integrity commands.
    code, records, _ = run(capsys, ["trust", "verify-records", *path_args(env)[0:]])
    assert code == 0 and records["ok"] is True and records["record_integrity"]["valid"] is True
    code, pay_verify, _ = run(capsys, ["integrity", "verify", "--store", "payments", "--db", str(env.payments_db)])
    assert code == 0 and pay_verify["ok"] is True and pay_verify["record_integrity"]["valid"] is True
    code, inspect_record_out, _ = run(capsys, ["integrity", "inspect", env.intent["intent_id"], "--store", "payments", "--db", str(env.payments_db)])
    assert code == 0 and inspect_record_out["ok"] is True and inspect_record_out["record"]["found"] is True
    assert len(inspect_record_out["record"]["versions"]) >= 3
    # Tamper a payment row: record verification fails nonzero, inspect of local journal still shows the chain.
    conn = sqlite3.connect(str(env.payments_db), isolation_level=None)
    try:
        conn.execute("UPDATE payments SET amount_zatoshis = 1 WHERE intent_id = ?", (env.intent["intent_id"],))
    finally:
        conn.close()
    code, records_bad, _ = run(capsys, ["trust", "verify-records", *path_args(env)[0:]])
    assert code == 1 and records_bad["ok"] is False
    code, pay_bad, _ = run(capsys, ["integrity", "verify", "--store", "payments", "--db", str(env.payments_db)])
    assert code == 1 and pay_bad["ok"] is False
    # create-checkpoint refuses to anchor tampered local records.
    code, refused, _ = run(capsys, ["trust", "create-checkpoint", *args, "--now", str(NOW + 200)])
    assert code == 1 and refused["ok"] is False and refused["error"]["code"] == "record_integrity_error"
    # Chain still length 1 (no tampered checkpoint was published).
    code, chain2, _ = run(capsys, ["trust", "verify-chain", *args])
    assert code == 0 and chain2["chain_verification"]["count"] == 1


def test_trust_cli_detects_rollback_and_supports_enforce_quarantine(tmp_path, capsys):
    env = StateEnvironment(tmp_path)
    anchor = tmp_path / "cli-anchor"
    args = ["--anchor-dir", str(anchor), *path_args(env)]
    code, created1, _ = run(capsys, ["trust", "create-checkpoint", *args, "--now", str(NOW + 100)])
    assert code == 0
    cp1 = created1["checkpoint"]
    snap = tmp_path / "snap-cp1"
    snap.mkdir()
    for name, path in (("policy", env.policy_db), ("payments", env.payments_db), ("kms", env.key_db), ("invoice", env.invoice_db), ("fraud", env.fraud_db)):
        if path.exists():
            shutil.copyfile(path, snap / f"{name}.sqlite3")
    # Advance state (new payment + new audit event), create cp2 via CLI.
    env.add_payment("INV-M008-CLI-ROLLBACK", now=NOW + 30)
    env.team["service"].sign_with_key(env.team["treasury"]["key"]["key_id"], b"later", required_role="treasury", now=NOW + 31)
    code, created2, _ = run(capsys, ["trust", "create-checkpoint", *args, "--now", str(NOW + 200)])
    assert code == 0
    cp2 = created2["checkpoint"]
    assert cp2["sequence"] == 2 and cp2["previous_checkpoint_hash"] == cp1["checkpoint_hash"]
    # Restore old snapshot -> rollback detected.
    for name, path in (("policy", env.policy_db), ("payments", env.payments_db), ("kms", env.key_db), ("invoice", env.invoice_db), ("fraud", env.fraud_db)):
        backup = snap / f"{name}.sqlite3"
        if backup.exists():
            shutil.copyfile(backup, path)
        elif path.exists():
            path.unlink()
    code, status, _ = run(capsys, ["trust", "status", *args])
    assert code == 1 and status["ok"] is False and status["evaluation"]["outcome"] == "ROLLBACK_DETECTED"
    # Enforce quarantines and blocks operations / reports state.
    code, enforced, _ = run(capsys, ["trust", "status", *args, "--enforce", "--admin", "admin-primary"])
    assert code == 1 and enforced["trust_state"] == "QUARANTINED"
    # CLI trust-status with tampered anchor checkpoint file fails verification (nonzero).
    cp2_path = Path(anchor) / "checkpoints" / f"{cp2['checkpoint_id']}.json"
    data = json.loads(cp2_path.read_text(encoding="utf-8"))
    data["audit_event_count"] += 1
    cp2_path.write_text(json.dumps(data), encoding="utf-8")
    code, bad, _ = run(capsys, ["trust", "verify-checkpoint", *args, cp2["checkpoint_id"]])
    assert code == 1 and bad["ok"] is False
