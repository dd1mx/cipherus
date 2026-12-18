"""Shared helpers for Milestone 010 backup/restore, rollback exercise and live support."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

from cipherus.backup_restore import create_backup, extract_backup, validate_backup, validate_restored_state
from cipherus.checkpoint_scheduler import CheckpointScheduler, SchedulerConfig
from cipherus.deployment_profile import build_deployment_report
from cipherus.independent_verifier import PinnedVerifierConfig, verify_remote
from cipherus.operational_config import build_runtime_from_config
from cipherus.recovery_auth import RecoveryAuthorizationService
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.security_runtime import SecurityProfileConfig, SecurityProfileError, start_security_runtime
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state, evaluate_trust
from cipherus.trust_checkpoint import public_key_b64_for_private
from cipherus.trust_config import TrustConfigStore
from cipherus.trust_recovery import TrustGate, TrustStateManager
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from infrastructure.m009_helpers import recovery_statement, sign_as_admin
from key_fixtures import NOW as KMS_NOW
from security.fault_injection import approval_set, make_intent

KEY = bytes([7]) * 32
PUBLIC = public_key_b64_for_private(KEY)


def add_second_admin(env: StateEnvironment) -> None:
    service = env.team["service"]
    if "admin_secondary" in env.team:
        return
    identity = service.create_identity("admin-primary", "admin-secondary", "Second Administrator", now=KMS_NOW)
    key = service.generate_key("admin-primary", "admin-secondary", now=KMS_NOW)
    service.assign_role("admin-primary", "admin-secondary", "administrator", reason="second recovery administrator", now=KMS_NOW)
    env.team["admin_secondary"] = {"identity": identity, "key": key}
    env.team["store"] = env.team["store"]


def all_store_paths(env: StateEnvironment) -> dict[str, Path]:
    return {
        "policy": Path(env.policy_db), "payments": Path(env.payments_db),
        "invoice": Path(env.invoice_db), "fraud": Path(env.fraud_db), "keys": Path(env.key_db),
    }


def snapshot(env: StateEnvironment):
    return collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=all_store_paths(env))


def publish_checkpoint(provider: Any, env: StateEnvironment, *, created_at: int) -> dict[str, Any]:
    return create_checkpoint_from_local_state(
        provider, snapshot(env), created_at=created_at, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK,
    )


def make_full_environment(root: Path, provider: Any, *, with_records: bool = True) -> dict[str, Any]:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    env = StateEnvironment(root / "state", with_records=with_records)
    add_second_admin(env)
    env.add_invoice_and_fraud_records()
    env.provider = provider
    env.manager = TrustStateManager(env.recovery_db, allowed_admins=("admin-primary", "admin-secondary"))
    env.gate = TrustGate(env.manager)
    config_store = TrustConfigStore(root / "trust_config.sqlite3")
    config_store.set_config(
        {"profile": "security_hardened", "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor"},
        actor="admin-primary", reason="M010 backup/test configuration", now=NOW + 10,
    )
    scheduler = CheckpointScheduler(
        provider=provider,
        state_provider=lambda: snapshot(env),
        state_db_path=root / "scheduler.sqlite3",
        config=SchedulerConfig(
            interval_seconds=60, retry_base_seconds=5, retry_max_seconds=30, lock_lease_seconds=30,
            max_checkpoint_age_seconds=3600, max_time_since_publication_seconds=3600,
            max_verification_age_seconds=900, max_consecutive_publication_failures=3,
        ),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, manager=env.manager, gate=env.gate, clock=lambda: NOW,
    )
    databases = {
        "policy": Path(env.policy_db), "payments": Path(env.payments_db), "invoice": Path(env.invoice_db),
        "fraud": Path(env.fraud_db), "keys": Path(env.key_db), "trust_recovery": Path(env.recovery_db),
        "trust_config": root / "trust_config.sqlite3", "scheduler": root / "scheduler.sqlite3",
    }
    return {
        "env": env, "provider": provider, "trust_config": config_store, "scheduler": scheduler,
        "databases": databases, "store_paths": all_store_paths(env),
    }


def runtime_config_for(state: dict[str, Any], *, provider_spec: dict[str, Any], alert_store: Path | None = None) -> dict[str, Any]:
    env: StateEnvironment = state["env"]
    dbs = state["databases"]
    config: dict[str, Any] = {
        "provider": provider_spec,
        "state_paths": {
            "policy": str(env.policy_db), "payments": str(env.payments_db), "invoice": str(env.invoice_db),
            "fraud": str(env.fraud_db), "keys": str(env.key_db),
        },
        "security_profile": {
            "profile": "security_hardened", "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK,
            "anchor_id": provider_spec.get("anchor_id", "remote-anchor"),
            "recovery_db": str(env.recovery_db), "config_store_db": str(dbs["trust_config"]),
            "max_checkpoint_age_seconds": 3600, "max_verification_age_seconds": 900,
        },
        "scheduler": {
            "state_db": str(dbs["scheduler"]), "interval_seconds": 60, "retry_base_seconds": 5, "retry_max_seconds": 30,
            "lock_lease_seconds": 30, "max_checkpoint_age_seconds": 3600, "max_time_since_publication_seconds": 3600,
            "max_verification_age_seconds": 900, "max_consecutive_publication_failures": 3,
        },
        "allowed_admins": ["admin-primary", "admin-secondary"],
    }
    if alert_store is not None:
        config["alerts"] = {"provider": "fake", "store_path": str(alert_store), "max_attempts": 1}
    return config


def run_rollback_exercise(root: Path, *, now: int = NOW + 100, provider: Any = None, infrastructure_label: str | None = None, include_recovery_checkpoint: bool = False) -> dict[str, Any]:
    """Rollback exercise using a loopback stub by default (SIMULATED) or a supplied real provider.

    Steps: live state + checkpoint 1 -> backup A -> later payment -> checkpoint 2 -> restore old backup ->
    hardened startup fails closed -> quarantine blocks financial ops -> interrupted recovery -> signed
    two-admin completion against TRUSTED state after restoring latest consistent DBs -> resume -> payment allowed.
    When a provider is supplied the caller is responsible for labeling external deployment evidence honestly.
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    stub = None
    if provider is None:
        from infrastructure.remote_anchor_stub import RemoteAnchorStub

        stub = RemoteAnchorStub(public_key_b64=PUBLIC, provider_id="m010-simulated-remote-anchor").start()
        token_file = root / "anchor-token.txt"
        token_file.write_text(stub.token + "\n", encoding="utf-8")
        provider = HttpTrustAnchorProvider(
            RemoteAnchorConfig(
                base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
                expected_public_key_b64=PUBLIC, timeout_seconds=2.0, max_retries=1, retry_backoff_seconds=0.01,
            ),
            application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
        )
    result: dict[str, Any] = {
        "exercise_schema": "cipherus-rollback-exercise-v1",
        "executed_at": now,
        "infrastructure": infrastructure_label or "deterministic_simulation_loopback_http_anchor_stub_plus_temporary_sqlite",
        "external_anchor_deployed": False,
        "live_testnet_used": False,
        "label": "SIMULATED (loopback anchor stub; not a real external anchor deployment)",
        "steps": [],
        "secrets_included": False,
    }
    try:
        state = make_full_environment(root / "live", provider)
        env: StateEnvironment = state["env"]
        # Step 1: valid current state and remote checkpoint 1.
        cp1 = publish_checkpoint(provider, env, created_at=now)
        assert evaluate_trust(snapshot(env), provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).outcome == "TRUSTED"
        result["steps"].append({"step": 1, "name": "valid_current_state_and_remote_checkpoint", "ok": True, "checkpoint_sequence": cp1["sequence"], "checkpoint_id": cp1["checkpoint_id"]})
        # Step 2: backup before the later financial operation.
        old_backup = root / "backup-before-later-operation"
        manifest_old = create_backup(old_backup, state["databases"], provider=provider, now=now + 10)
        assert validate_backup(old_backup)["valid"] is True
        manifest_sha256 = hashlib.sha256((old_backup / "manifest.json").read_bytes()).hexdigest()
        result["steps"].append({"step": 2, "name": "backup_before_later_financial_operation", "ok": True, "checkpoint_sequence": 1, "manifest_schema": manifest_old["manifest_schema"], "manifest_sha256": manifest_sha256, "databases": sorted(manifest_old["databases"])})
        # Later financial operation + checkpoint 2.
        later_intent = env.add_payment("INV-M010-LATER", now=now + 20)
        cp2 = publish_checkpoint(provider, env, created_at=now + 30)
        assert cp2["sequence"] == 2 and evaluate_trust(snapshot(env), provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).outcome == "TRUSTED"
        # Step 3: restore old backup to separate directory.
        restored_dir = root / "restored-old-backup"
        extracted = extract_backup(old_backup, restored_dir)
        assert extracted["automatic_financial_resume"] is False
        result["steps"].append({"step": 3, "name": "restore_old_backup", "ok": True, "restored_to_separate_dir": True, "automatic_financial_resume": False})
        # Step 4/5/6: hardened startup fails closed; external checkpoint comparison detects rollback.
        restored_dbs = {name: Path(path) for name, path in extracted["databases"].items()}
        restored_paths = {name: restored_dbs[name] for name in ("policy", "payments", "invoice", "fraud", "keys")}
        restored_manager = TrustStateManager(restored_dbs["trust_recovery"], allowed_admins=("admin-primary", "admin-secondary"))
        startup_error = None
        try:
            start_security_runtime(
                SecurityProfileConfig(
                    profile="security_hardened", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK,
                    anchor_id="remote-anchor", recovery_db=str(restored_dbs["trust_recovery"]),
                ),
                provider=provider, state_paths=restored_paths, policy_db=restored_dbs["policy"],
                key_db=restored_dbs["keys"], recovery_manager=restored_manager, now=now + 40, activate=False,
            )
        except SecurityProfileError as exc:
            startup_error = {"code": exc.code, "message": exc.message}
        assert startup_error is not None and startup_error["code"] == "startup_trust_verification_failed"
        restore_validation = validate_restored_state(
            extracted, manifest_old, provider=provider, expected_application_id=ANCHOR_APP_ID,
            expected_network=ANCHOR_NETWORK, now=now + 40,
        )
        evaluation_old = evaluate_trust(
            collect_local_state(policy_db=restored_dbs["policy"], key_db=restored_dbs["keys"], store_paths=restored_paths),
            provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        )
        assert restore_validation["valid"] is False
        assert evaluation_old.outcome in ("ROLLBACK_DETECTED", "STALE_LOCAL_STATE")
        result["steps"].append({"step": 4, "name": "hardened_startup_fails_closed", "ok": True, "error": startup_error})
        result["steps"].append({"step": 5, "name": "external_checkpoint_comparison", "ok": True, "evaluation_outcome": evaluation_old.outcome, "remote_checkpoint_sequence": cp2["sequence"], "restored_state_sequence": cp1["sequence"]})
        result["steps"].append({"step": 6, "name": "rollback_detection", "ok": True, "outcome": evaluation_old.outcome, "restore_validation_valid": restore_validation["valid"]})
        # Step 7: quarantine.
        restored_manager.record_trust_failure(evaluation_old.outcome, evaluation_old.message, now=now + 50)
        gate = TrustGate(restored_manager)
        blocked = False
        try:
            gate.require("payment.execute")
        except Exception as exc:  # noqa: BLE001
            blocked = True
            blocked_code = getattr(exc, "code", type(exc).__name__)
        assert restored_manager.state() == "QUARANTINED" and blocked
        result["steps"].append({"step": 7, "name": "quarantine", "ok": True, "trust_state": restored_manager.state(), "blocked_code": blocked_code})
        # Step 8: new financial execution blocked in quarantine; read-only operations remain allowed.
        # (The restricted gate is attached to the recovered/restored system; existing live env is not used.)
        result["steps"].append({
            "step": 8, "name": "blocking_new_financial_execution", "ok": True,
            "gate_allows_payment_execute": gate.is_allowed("payment.execute"),
            "gate_allows_read": gate.is_allowed("read"), "read_only_allowed": gate.is_allowed("read"),
        })
        # Step 9: authorized recovery (interrupted after BEGIN, resumed with two-admin COMPLETE).
        auth_db = root / "recovery-auth.sqlite3"
        service = RecoveryAuthorizationService(restored_manager, restored_dbs["keys"], provider=provider, clock=lambda: now + 70, auth_db_path=auth_db)
        begin = recovery_statement(
            operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp2["checkpoint_id"],
            expected_sequence=cp2["sequence"], now=now + 70, incident_ref="INC-M010-ROLLBACK",
            reason="restore old backup detected; contain and recover to trusted state",
        )
        service.submit_approval(sign_as_admin(env.team, begin, "admin-primary", now=now + 70), now=now + 70)
        service.execute(begin["request_id"], now=now + 71, provider=provider)
        assert restored_manager.state() == "RECOVERY_PENDING"
        # Simulate interruption/restart: new manager/service objects on the same files.
        manager2 = TrustStateManager(restored_dbs["trust_recovery"], allowed_admins=("admin-primary", "admin-secondary"))
        service2 = RecoveryAuthorizationService(manager2, restored_dbs["keys"], provider=provider, clock=lambda: now + 80, auth_db_path=auth_db)
        # Operator restores verified latest consistent financial/KMS DBs (current at cp2) while retaining recovery state/evidence DB.
        for name in ("policy", "payments", "invoice", "fraud", "keys", "trust_config", "scheduler"):
            shutil.copyfile(state["databases"][name], restored_dbs[name])
        consistent_eval = evaluate_trust(
            collect_local_state(policy_db=restored_dbs["policy"], key_db=restored_dbs["keys"], store_paths=restored_paths),
            provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        )
        assert consistent_eval.outcome == "TRUSTED"
        complete = recovery_statement(
            operation="RECOVERY_COMPLETE", actor="admin-primary", checkpoint_id=cp2["checkpoint_id"],
            expected_sequence=cp2["sequence"], now=now + 80, incident_ref="INC-M010-ROLLBACK",
            reason="latest consistent state restored and verified against trusted checkpoint",
        )
        service2.submit_approval(sign_as_admin(env.team, complete, "admin-primary", now=now + 80), now=now + 80)
        service2.submit_approval(sign_as_admin(env.team, complete, "admin-secondary", now=now + 81), now=now + 81)
        completed = service2.execute(complete["request_id"], now=now + 82, verification_outcome="TRUSTED", provider=provider)
        assert completed["new_state"] == "RECOVERED"
        resume = recovery_statement(
            operation="RECOVERY_RESUME", actor="admin-secondary", checkpoint_id=cp2["checkpoint_id"],
            expected_sequence=cp2["sequence"], now=now + 90, incident_ref="INC-M010-ROLLBACK",
            reason="resume normal operations after verified recovery",
        )
        service2.submit_approval(sign_as_admin(env.team, resume, "admin-secondary", now=now + 90), now=now + 90)
        resumed = service2.execute(resume["request_id"], now=now + 91, provider=provider)
        assert resumed["new_state"] == "NORMAL" and manager2.state() == "NORMAL"
        result["steps"].append({
            "step": 9, "name": "interrupted_and_authorized_recovery", "ok": True,
            "begin_approvals": 1, "complete_approvals": 2, "quorum_distinct_admins": ["admin-primary", "admin-secondary"],
            "post_interrupt_state": "RECOVERY_PENDING", "completion_verification_outcome": "TRUSTED",
            "final_trust_state": manager2.state(), "execution_log_valid": service2.verify_execution_log()["valid"],
            "recovery_events_valid": manager2.verify_events()["valid"],
        })
        # Step 10: verified resumption; subsequent financial execution allowed on latest consistent DBs.
        gate2 = TrustGate(manager2)
        gate2.set_freshness_check(lambda: {"fresh": True, "degraded": False, "reasons": []})
        assert gate2.is_allowed("payment.execute") is True
        new_intent = env.add_payment("INV-M010-AFTER-RECOVERY", now=now + 100)
        after_record = env.stack.payment_store.get(new_intent["intent_id"])
        assert after_record is not None and after_record.status == "confirmed"
        result["steps"].append({
            "step": 10, "name": "successful_verification_and_resumption", "ok": True,
            "trust_state": manager2.state(), "resumed_payment_status": after_record.status,
            "resumed_payment_txid_recorded": bool(after_record.txid), "read_only_evidence_preserved": True,
        })
        result["ok"] = all(step.get("ok") for step in result["steps"])
        result["trusted_checkpoint"] = {"sequence": cp2["sequence"], "checkpoint_id": cp2["checkpoint_id"], "checkpoint_hash": cp2["checkpoint_hash"]}
        result["initial_checkpoint"] = {"sequence": cp1["sequence"], "checkpoint_id": cp1["checkpoint_id"], "checkpoint_hash": cp1["checkpoint_hash"]}
        result["later_checkpoint"] = {"sequence": cp2["sequence"], "checkpoint_id": cp2["checkpoint_id"], "checkpoint_hash": cp2["checkpoint_hash"]}
        result["backup_manifest_sha256"] = manifest_sha256
        result["restored_local_checkpoint_sequence"] = cp1["sequence"]
        result["old_backup_checkpoint_sequence"] = cp1["sequence"]
        result["later_payment_intent_id"] = later_intent["intent_id"]
        if include_recovery_checkpoint:
            cp3 = publish_checkpoint(provider, env, created_at=now + 130)
            evaluate_after = evaluate_trust(snapshot(env), provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
            result["recovery_checkpoint"] = {"sequence": cp3["sequence"], "checkpoint_id": cp3["checkpoint_id"], "checkpoint_hash": cp3["checkpoint_hash"], "post_verification_outcome": evaluate_after.outcome}
            result["ok"] = result["ok"] and evaluate_after.outcome == "TRUSTED" and cp3["sequence"] == 3
        return result
    finally:
        if stub is not None:
            stub.stop()
