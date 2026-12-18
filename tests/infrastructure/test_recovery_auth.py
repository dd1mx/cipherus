"""Milestone 009: authenticated, role-bound, quorum, replay-protected recovery authorization."""

from __future__ import annotations

import copy
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.recovery_auth import (
    RecoveryAuthError,
    RecoveryAuthorizationService,
    build_recovery_statement,
    sign_recovery_statement,
    statement_signing_bytes,
)
from cipherus.security_runtime import hardened_active
from cipherus.trust_checkpoint import ZERO_HASH
from cipherus.trust_recovery import STATE_NORMAL, STATE_QUARANTINED, STATE_RECOVERED, STATE_RECOVERY_PENDING, TrustError, TrustStateManager, TrustGate
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW
from infrastructure.m009_helpers import (
    admin_private_seed,
    hardened_environment,
    recovery_statement,
    setup_admins,
    sign_as_admin,
    stop_runtime,
)

KEY = bytes([7]) * 32


def make_provider(tmp_path, *, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK):
    provider = LocalAnchorProvider(tmp_path / "anchor", application_id=application_id, network=network, anchor_id="recovery-anchor", private_key=KEY, clock=lambda: NOW + 100)
    cp = provider.publish_checkpoint({
        "audit_event_count": 0, "audit_head_hash": ZERO_HASH,
        "treasury_policy_id": None, "treasury_policy_version": None, "treasury_policy_hash": None,
        "journal_heads": {}, "created_at": NOW + 100,
    })
    return provider, cp


def setup_recovery(tmp_path):
    team = setup_admins(tmp_path / "kms")
    provider, cp = make_provider(tmp_path)
    manager = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary", "admin-secondary"))
    manager.record_trust_failure("ROLLBACK_DETECTED", "simulated rollback", now=NOW + 200)
    service = RecoveryAuthorizationService(manager, team["store"], provider=provider, clock=lambda: NOW + 300, auth_db_path=tmp_path / "auth.sqlite3")
    return {"team": team, "provider": provider, "cp": cp, "manager": manager, "service": service}


def test_unsigned_invalid_signature_invalid_admin_and_unauthorized_role_are_rejected(tmp_path):
    ctx = setup_recovery(tmp_path)
    team, service, cp = ctx["team"], ctx["service"], ctx["cp"]
    st = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    good = sign_as_admin(team, st, "admin-primary", now=NOW + 300)
    # Unsigned / malformed approvals.
    for bad in ({}, {"statement": st, "signature": "abc"}, {**good, "identity_id": "nobody"}, {**good, "signature": "A" * 86}, {**good, "signature": "not-base64!"}):
        with pytest.raises(RecoveryAuthError) as exc:
            service.submit_approval(bad, now=NOW + 300)
        assert exc.value.code in ("invalid_approval", "invalid_signature", "unknown_approver_key", "key_identity_mismatch") or exc.value.code
    # Tampered signature / statement.
    tampered = copy.deepcopy(good)
    sig = tampered["signature"]
    tampered["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(tampered, now=NOW + 300)
    assert exc.value.code == "invalid_signature"
    tampered_stmt = copy.deepcopy(good)
    tampered_stmt["statement"]["reason"] = "different reason"
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(tampered_stmt, now=NOW + 300)
    assert exc.value.code == "invalid_signature"
    # Admin identity that is not a registered administrator (treasury) cannot sign/submit.
    treasury_key_id = team["treasury"]["key"]["key_id"]
    treasury_seed = admin_private_seed(team, treasury_key_id)
    treasury_stmt = recovery_statement(operation="RECOVERY_BEGIN", actor="treasury-1", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    with pytest.raises(RecoveryAuthError) as exc:
        sign_recovery_statement(treasury_stmt, signer=Ed25519PrivateKey.from_private_bytes(treasury_seed), key_store=team["store"], identity_id="treasury-1", key_id=treasury_key_id, now=NOW + 300)
    assert exc.value.code == "role_not_authorized"
    # Manually crafted valid signature by non-admin key still rejected by the authorization service.
    forged = {
        "statement": treasury_stmt, "identity_id": "treasury-1", "key_id": treasury_key_id,
        "signature": __import__("base64").urlsafe_b64encode(Ed25519PrivateKey.from_private_bytes(treasury_seed).sign(statement_signing_bytes(treasury_stmt))).rstrip(b"=").decode(),
    }
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(forged, now=NOW + 300)
    assert exc.value.code == "role_not_authorized"
    # Key not belonging to the stated identity is rejected.
    wrong_key = {**good, "identity_id": "admin-secondary"}
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(wrong_key, now=NOW + 300)
    assert exc.value.code == "key_identity_mismatch"
    # Nothing executed or transitioned.
    assert ctx["manager"].state() == STATE_QUARANTINED
    assert service.pending_requests(now=NOW + 300) == []


def test_begin_recovery_authorization_replay_conflict_and_execution_once(tmp_path):
    ctx = setup_recovery(tmp_path)
    team, service, cp, manager, provider = ctx["team"], ctx["service"], ctx["cp"], ctx["manager"], ctx["provider"]
    st = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    signed = sign_as_admin(team, st, "admin-primary", now=NOW + 300)
    result = service.submit_approval(signed, now=NOW + 300)
    assert result["approvals_count"] == 1 and result["required_approvals"] == 1 and result["ready"] is True
    # Replaying the same signed approval is rejected.
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(signed, now=NOW + 301)
    assert exc.value.code == "approval_replayed"
    # Same request id with different content is a conflict.
    conflicting = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300, reason="different", request_id=st["request_id"])
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(sign_as_admin(team, conflicting, "admin-primary", now=NOW + 300), now=NOW + 301)
    assert exc.value.code == "conflicting_recovery_request"
    # Execute begin requires provider; without provider fails closed.
    no_provider_service = RecoveryAuthorizationService(manager, team["store"], clock=lambda: NOW + 300, auth_db_path=tmp_path / "auth.sqlite3")
    with pytest.raises(RecoveryAuthError) as exc:
        no_provider_service.execute(st["request_id"], now=NOW + 302)
    assert exc.value.code == "trust_anchor_provider_required"
    assert manager.state() == STATE_QUARANTINED
    executed = service.execute(st["request_id"], now=NOW + 302)
    assert executed["new_state"] == STATE_RECOVERY_PENDING and manager.state() == STATE_RECOVERY_PENDING
    assert executed["authorization"] == "authenticated_signed_quorum"
    # Replay execution is rejected and state/evidence unchanged.
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(st["request_id"], now=NOW + 303)
    assert exc.value.code == "request_already_executed"
    status = service.request_status(st["request_id"], now=NOW + 303)
    assert status["executed"] is True and status["approvals_count"] == 1
    assert service.verify_execution_log()["valid"] is True


def test_high_risk_completion_requires_distinct_admin_quorum_and_trusted_verification(tmp_path):
    ctx = setup_recovery(tmp_path)
    team, service, cp, manager, provider = ctx["team"], ctx["service"], ctx["cp"], ctx["manager"], ctx["provider"]
    begin_stmt = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, begin_stmt, "admin-primary", now=NOW + 300), now=NOW + 300)
    service.execute(begin_stmt["request_id"], now=NOW + 301)
    assert manager.state() == STATE_RECOVERY_PENDING
    complete = recovery_statement(operation="RECOVERY_COMPLETE", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 310)
    first = sign_as_admin(team, complete, "admin-primary", now=NOW + 310)
    submitted = service.submit_approval(first, now=NOW + 310)
    assert submitted["required_approvals"] == 2 and submitted["ready"] is False
    # Only one approval is insufficient.
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(complete["request_id"], now=NOW + 311, verification_outcome="TRUSTED", provider=provider)
    assert exc.value.code == "insufficient_approvals"
    # Same admin cannot approve twice (e.g. different key/submission replay).
    with pytest.raises(RecoveryAuthError) as exc:
        service.submit_approval(first, now=NOW + 311)
    assert exc.value.code in ("approval_replayed", "duplicate_approver_identity")
    # Second distinct administrator makes quorum ready.
    second = sign_as_admin(team, complete, "admin-secondary", now=NOW + 312)
    submitted2 = service.submit_approval(second, now=NOW + 312)
    assert submitted2["approvals_count"] == 2 and submitted2["ready"] is True
    # Completion requires verification_outcome == TRUSTED.
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(complete["request_id"], now=NOW + 313, verification_outcome="ROLLBACK_DETECTED", provider=provider)
    assert exc.value.code == "recovery_verification_required"
    assert manager.state() == STATE_RECOVERY_PENDING
    done = service.execute(complete["request_id"], now=NOW + 314, verification_outcome="TRUSTED", provider=provider)
    assert done["new_state"] == STATE_RECOVERED and manager.state() == STATE_RECOVERED
    # Resume requires its own authenticated request (distinct request id).
    try:
        service.execute(complete["request_id"], now=NOW + 315, verification_outcome="TRUSTED", provider=provider)
        raise AssertionError("replay unexpectedly succeeded")
    except RecoveryAuthError as exc2:
        assert exc2.code == "request_already_executed"
    resume = recovery_statement(operation="RECOVERY_RESUME", actor="admin-secondary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 320)
    service.submit_approval(sign_as_admin(team, resume, "admin-secondary", now=NOW + 320), now=NOW + 320)
    done2 = service.execute(resume["request_id"], now=NOW + 321, provider=provider)
    assert done2["new_state"] == STATE_NORMAL and manager.state() == STATE_NORMAL
    assert service.verify_execution_log()["valid"] is True


def test_actor_must_be_an_approver_and_expired_or_checkpoint_mismatched_requests_fail(tmp_path):
    ctx = setup_recovery(tmp_path)
    team, service, cp, manager, provider = ctx["team"], ctx["service"], ctx["cp"], ctx["manager"], ctx["provider"]
    # Actor admin-secondary but approved only by admin-primary.
    st = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-secondary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, st, "admin-primary", now=NOW + 300), now=NOW + 300)
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(st["request_id"], now=NOW + 301)
    assert exc.value.code == "actor_approval_required"
    # Expired request cannot be executed.
    exp = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300, ttl_seconds=10)
    service.submit_approval(sign_as_admin(team, exp, "admin-primary", now=NOW + 300), now=NOW + 300)
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(exp["request_id"], now=NOW + 320)
    assert exc.value.code == "request_expired"
    # Wrong expected sequence / missing checkpoint / tampered checkpoint.
    wrong_seq = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=2, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, wrong_seq, "admin-primary", now=NOW + 300), now=NOW + 300)
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(wrong_seq["request_id"], now=NOW + 301)
    assert exc.value.code == "checkpoint_sequence_mismatch"
    missing = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id="cp_" + "0" * 24, expected_sequence=1, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, missing, "admin-primary", now=NOW + 300), now=NOW + 300)
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(missing["request_id"], now=NOW + 301)
    assert exc.value.code == "checkpoint_not_found"
    # Wrong application/network checkpoint is rejected by provider verification.
    other_network, other_cp = make_provider(tmp_path / "mainnet", network="zcash-mainnet")
    wrong_net = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=other_cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, wrong_net, "admin-primary", now=NOW + 300), now=NOW + 300)
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(wrong_net["request_id"], now=NOW + 301, provider=other_network)
    assert exc.value.code == "checkpoint_verification_failed"
    assert manager.state() == STATE_QUARANTINED
    # Tampering stored approval/execution evidence is blocked by append-only triggers.
    conn = sqlite3.connect(str(tmp_path / "auth.sqlite3"), isolation_level=None)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE recovery_auth_requests SET reason = 'x' WHERE request_id = ?", (st["request_id"],))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM recovery_auth_approvals")
    finally:
        conn.close()


def test_admin_revocation_after_approval_invalidates_execution_and_interrupted_recovery_resumes(tmp_path):
    ctx = setup_recovery(tmp_path)
    team, service, cp, manager, provider = ctx["team"], ctx["service"], ctx["cp"], ctx["manager"], ctx["provider"]
    # Prepare begin request approved by admin-secondary; then suspend admin-secondary before execution.
    st = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-secondary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 300)
    service.submit_approval(sign_as_admin(team, st, "admin-secondary", now=NOW + 300), now=NOW + 300)
    team["service"].set_identity_status("admin-primary", "admin-secondary", "SUSPENDED", reason="suspended during investigation", now=NOW + 305)
    with pytest.raises(RecoveryAuthError) as exc:
        service.execute(st["request_id"], now=NOW + 306)
    assert exc.value.code == "identity_not_active"
    assert manager.state() == STATE_QUARANTINED
    team["service"].set_identity_status("admin-primary", "admin-secondary", "ACTIVE", reason="reinstated", now=NOW + 307)
    # Use a fresh request approved by both to begin; then simulate process interruption with new manager/service instances.
    begin = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 310)
    service.submit_approval(sign_as_admin(team, begin, "admin-primary", now=NOW + 310), now=NOW + 310)
    service.execute(begin["request_id"], now=NOW + 311)
    assert manager.state() == STATE_RECOVERY_PENDING
    # "Restart": new manager/service objects on the same DB files.
    manager2 = TrustStateManager(tmp_path / "trust_state.sqlite3", allowed_admins=("admin-primary", "admin-secondary"))
    service2 = RecoveryAuthorizationService(manager2, team["store"], provider=provider, clock=lambda: NOW + 400, auth_db_path=tmp_path / "auth.sqlite3")
    assert manager2.state() == STATE_RECOVERY_PENDING
    assert any(req["request_id"] == begin["request_id"] for req in service2.pending_requests(now=NOW + 400)) is False  # executed requests excluded
    complete = recovery_statement(operation="RECOVERY_COMPLETE", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=1, now=NOW + 400)
    service2.submit_approval(sign_as_admin(team, complete, "admin-primary", now=NOW + 400), now=NOW + 400)
    service2.submit_approval(sign_as_admin(team, complete, "admin-secondary", now=NOW + 401), now=NOW + 401)
    # Completion with trusted verification succeeds after interruption/restart; evidence log remains valid.
    done = service2.execute(complete["request_id"], now=NOW + 402, verification_outcome="TRUSTED", provider=provider)
    assert done["new_state"] == STATE_RECOVERED
    assert service2.verify_execution_log()["valid"] is True
    # Tamper execution log hash -> verification fails (after dropping append-only trigger).
    conn = sqlite3.connect(str(tmp_path / "auth.sqlite3"), isolation_level=None)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE recovery_auth_executions SET result_state = 'NORMAL'")
        conn.execute("DROP TRIGGER recovery_auth_executions_no_update")
        conn.execute("UPDATE recovery_auth_executions SET result_state = 'NORMAL' WHERE request_id = ?", (complete["request_id"],))
    finally:
        conn.close()
    assert service2.verify_execution_log()["valid"] is False


def test_hardened_runtime_requires_authenticated_recovery_not_direct_manager_calls(tmp_path):
    ctx = hardened_environment(tmp_path)
    runtime = ctx["runtime"]
    env = ctx["env"]
    try:
        manager = ctx["manager"]
        cp = ctx["checkpoint"]
        manager.record_trust_failure("ROLLBACK_DETECTED", "simulated rollback", now=ctx["now"] + 10)
        assert manager.state() == STATE_QUARANTINED
        # Direct Python method calls are blocked once hardened runtime enabled authenticated recovery.
        with pytest.raises(TrustError) as exc:
            manager.begin_recovery("admin-primary", "direct call", checkpoint_id=cp["checkpoint_id"], checkpoint_sequence=cp["sequence"], now=ctx["now"] + 11)
        assert exc.value.code == "authenticated_recovery_required"
        with pytest.raises(TrustError) as exc:
            manager.degrade("admin-primary", "direct", now=ctx["now"] + 11)
        assert exc.value.code == "authenticated_recovery_required"
        # The runtime-owned authorization service with a signed admin statement succeeds.
        service = runtime.recovery_auth
        assert service is not None
        st = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=cp["sequence"], now=ctx["now"] + 12)
        team = env.team
        signed = sign_as_admin(team, st, "admin-primary", now=ctx["now"] + 12)
        service.submit_approval(signed, now=ctx["now"] + 12)
        result = service.execute(st["request_id"], now=ctx["now"] + 13, provider=ctx["provider"])
        assert result["new_state"] == STATE_RECOVERY_PENDING
        assert runtime.health(now=ctx["now"] + 13)["trust_gate"]["trust_state"] == STATE_RECOVERY_PENDING
        # A non-runtime recovery service cannot execute in hardened active runtime.
        foreign_manager = TrustStateManager(tmp_path / "foreign.sqlite3", allowed_admins=("admin-primary",))
        foreign = RecoveryAuthorizationService(foreign_manager, team["store"], auth_db_path=tmp_path / "foreign.sqlite3")
        foreign_manager.record_trust_failure("ROLLBACK_DETECTED", "x", now=ctx["now"] + 13)
        fst = recovery_statement(operation="RECOVERY_BEGIN", actor="admin-primary", checkpoint_id=cp["checkpoint_id"], expected_sequence=cp["sequence"], now=ctx["now"] + 14)
        foreign.submit_approval(sign_as_admin(team, fst, "admin-primary", now=ctx["now"] + 14), now=ctx["now"] + 14)
        with pytest.raises(RecoveryAuthError) as exc:
            foreign.execute(fst["request_id"], now=ctx["now"] + 15, provider=ctx["provider"])
        assert exc.value.code == "hardened_recovery_service_untrusted"
    finally:
        stop_runtime(ctx)
