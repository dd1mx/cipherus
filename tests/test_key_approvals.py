from __future__ import annotations

import copy
import json

import pytest

from cipherus.approvals import (
    ApprovalPolicy,
    approval_signing_bytes,
    build_approval_statement,
    create_approval,
    evaluate_approvals,
    sign_approval_statement,
)
from cipherus.key_management import (
    EV_SIGN_DENIED,
    EV_SIGN_SUCCEEDED,
    EV_VERIFICATION_FAILED,
    KeyManagementError,
    KeyStoreError,
)
from cipherus.key_provider import STATUS_ACTIVE, STATUS_PENDING, STATUS_REVOKED
from cipherus.key_revocation import delete_key_material, resume_key, revoke_key, suspend_key
from cipherus.key_rotation import rotate_key
from cipherus.managed_approvals import (
    create_managed_approval,
    evaluate_managed_approvals,
    verify_historical_approval,
)
from cipherus.payment_intent import IssuerKeyPair
from cipherus.policies import TreasuryPolicy
from cipherus.policy import PolicyEngine
from cipherus.policy_store import PolicyStore
from invoice_fixtures import NOW, make_intent
from key_fixtures import bootstrap, make_service, provision_approver, setup_team


def make_decision(tmp_path, name: str, *, policy: TreasuryPolicy | None = None, now: int = NOW, invoice_id: str | None = None):
    policy = policy or TreasuryPolicy(required_approval_roles=("treasury", "compliance"))
    store = PolicyStore(tmp_path / f"{name}-policy.sqlite3")
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store, clock=lambda: now)
    intent = make_intent(invoice_id=invoice_id or f"INV-KMS-{name}", now=NOW)
    decision = engine.evaluate(intent, now=now)
    return decision, intent, engine, policy


def team(tmp_path):
    return setup_team(tmp_path)


def approvals_for(service, intent, decision, roles=("treasury", "compliance"), *, now=NOW + 1, key_ids=None):
    result = []
    for role in roles:
        identity_id = {"treasury": "treasury-1", "compliance": "compliance-1", "risk": "risk-1"}[role]
        kwargs = {"key_id": key_ids[role]} if key_ids and role in key_ids else {}
        result.append(create_managed_approval(service, intent, identity_id, role, now=now, decision=decision, **kwargs))
    return result


# ---------------------------------------------------------------------------
# Creation and happy path
# ---------------------------------------------------------------------------


def test_managed_v2_approvals_verify_cryptographically_and_organizationally(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    decision, intent, _, _ = make_decision(tmp_path, "happy")
    assert decision.decision == "REQUIRE_APPROVAL" and decision.required_approvals == 2
    approvals = approvals_for(service, intent, decision)

    # Statements are ordinary v2 approval statements with identical fields.
    legacy = create_approval(intent, IssuerKeyPair.from_private_bytes(bytes([3]) * 32), "treasury", now=NOW + 1, decision=decision)
    assert sorted(approvals[0].keys()) == sorted(legacy.keys())
    assert approvals[0]["protocol_version"] == "2"
    assert approvals[0]["policy_decision_id"] == decision.decision_id
    assert approvals[0]["policy_hash"] == decision.policy_hash
    assert approvals[0]["approver_public_key"] in {env["treasury"]["key"]["public_key"], env["compliance"]["key"]["public_key"]}
    assert len(approvals[0]["signature"]) == 86

    base = evaluate_approvals(intent, approvals, now=NOW + 2, decision=decision)
    assert base.valid is True and base.code == "ok" and base.approvals_count == 2
    managed = evaluate_managed_approvals(service, intent, approvals, now=NOW + 2, decision=decision)
    assert managed.valid is True and managed.code == "ok" and bool(managed) is True
    assert managed.approvals_count == 2
    assert set(managed.roles) == {"treasury", "compliance"}
    assert set(managed.identity_ids) == {"treasury-1", "compliance-1"}
    assert set(managed.key_ids) == {env["treasury"]["key"]["key_id"], env["compliance"]["key"]["key_id"]}
    assert {signer["identity_id"] for signer in managed.signers} == {"treasury-1", "compliance-1"}
    assert managed.to_dict()["valid"] is True and managed.base_result == base

    # Signing events were audited without message content.
    sign_events = store.get_audit_events(event_type=EV_SIGN_SUCCEEDED)
    assert len(sign_events) == 2
    assert all(event["details"]["role"] in ("treasury", "compliance") for event in sign_events)
    assert all("message_sha256" in event["details"] and "message" not in event["details"] for event in sign_events)
    first = store.get_audit_events(event_type=EV_SIGN_SUCCEEDED, key_id=env["treasury"]["key"]["key_id"])[0]
    assert first["details"]["role"] == "treasury" and first["details"]["intent_id"] == intent["intent_id"]
    assert first["details"]["decision_id"] == decision.decision_id
    assert store.verify_audit_chain().valid is True


def test_managed_approval_requires_policy_binding_for_v2_and_rejects_wrong_binding(tmp_path):
    env = team(tmp_path)
    service = env["service"]
    decision, intent, _, _ = make_decision(tmp_path, "binding")
    approval = create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision)
    # v2 approval verified without a decision/require_policy_binding is rejected by base logic.
    managed = evaluate_managed_approvals(service, intent, [approval], now=NOW + 2)
    assert managed.valid is False and managed.code == "policy_decision_required"
    # Decision bound to another intent is rejected.
    other_decision, other_intent, _, _ = make_decision(tmp_path, "binding-other")
    managed = evaluate_managed_approvals(service, intent, [approval], now=NOW + 2, decision=other_decision)
    assert managed.valid is False and managed.code == "decision_intent_mismatch"
    managed = evaluate_managed_approvals(service, other_intent, [approval], now=NOW + 2, decision=other_decision)
    assert managed.valid is False and managed.code == "intent_mismatch"
    # Tampering invalidates the cryptographic signature before registry checks.
    tampered = copy.deepcopy(approval)
    tampered["role"] = "compliance"
    result = evaluate_managed_approvals(service, intent, [tampered], now=NOW + 2, decision=decision)
    assert result.valid is False and result.code in ("invalid_signature", "role_not_allowed", "policy_decision_required")
    # role not allowed by decision is refused at creation.
    with pytest.raises(Exception) as exc:
        create_managed_approval(service, intent, "treasury-1", "risk", now=NOW + 1, decision=decision)
    assert getattr(exc.value, "code", None) in ("role_not_authorized", "role_not_allowed")


def test_managed_approval_creation_errors(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    decision, intent, _, _ = make_decision(tmp_path, "errors")
    with pytest.raises(KeyStoreError) as exc:
        create_managed_approval(service, intent, "nobody", "treasury", now=NOW + 1, decision=decision)
    assert exc.value.code == "identity_not_found"
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(service, intent, "treasury-1", "compliance", now=NOW + 1, decision=decision)
    assert exc.value.code == "role_not_authorized"
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(service, intent, "BAD ID", "treasury", now=NOW + 1, decision=decision)
    assert exc.value.code == "invalid_identity_id"
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(service, intent, "treasury-1", "root", now=NOW + 1, decision=decision)
    assert exc.value.code == "invalid_role"
    # Key belonging to another identity.
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(
            service, intent, "treasury-1", "treasury", key_id=env["compliance"]["key"]["key_id"], now=NOW + 1, decision=decision
        )
    assert exc.value.code == "key_identity_mismatch"
    # Suspended identity cannot create an approval.
    service.set_identity_status("admin-primary", "treasury-1", "SUSPENDED", reason="test", now=NOW + 2)
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 3, decision=decision)
    assert exc.value.code == "identity_not_active"
    service.set_identity_status("admin-primary", "treasury-1", "ACTIVE", reason="test", now=NOW + 4)
    # Suspended key: explicit key_id fails key_suspended; implicit lookup finds no active key.
    suspend_key(service, "admin-primary", env["treasury"]["key"]["key_id"], reason="test", now=NOW + 5)
    with pytest.raises(KeyStoreError) as exc:
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 6, decision=decision)
    assert exc.value.code == "no_active_key"
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(
            service, intent, "treasury-1", "treasury", key_id=env["treasury"]["key"]["key_id"], now=NOW + 6, decision=decision
        )
    assert exc.value.code == "key_suspended"
    # Denied signing attempts are audited.
    denied = store.get_audit_events(event_type=EV_SIGN_DENIED)
    assert any(event["reason_code"] == "key_suspended" for event in denied)
    # Without a decision this is a legacy v1 approval (allowed roles only).
    v1 = create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 7)
    assert v1["protocol_version"] == "1"
    assert evaluate_managed_approvals(
        service, intent, [v1], ApprovalPolicy(min_approvals=1), now=NOW + 8
    ).valid is True


# ---------------------------------------------------------------------------
# Legacy compatibility
# ---------------------------------------------------------------------------


def test_legacy_ephemeral_approvals_remain_verifiable_but_not_managed(tmp_path):
    env = team(tmp_path)
    service = env["service"]
    decision, intent, _, _ = make_decision(tmp_path, "legacy")
    ephemeral = IssuerKeyPair.from_private_bytes(bytes([5]) * 32)
    v2 = create_approval(intent, ephemeral, "treasury", now=NOW + 1, decision=decision)
    v1 = create_approval(intent, ephemeral, "treasury", now=NOW + 1)
    # Original verification path is unchanged for legacy evidence.
    assert evaluate_approvals(intent, [v2], now=NOW + 2, decision=decision).valid is False  # 1 < 2 required
    assert evaluate_approvals(intent, [v1], ApprovalPolicy(min_approvals=1), now=NOW + 2).valid is True
    # Managed evaluator rejects unknown ephemeral keys even when threshold would be met.
    second = create_approval(intent, IssuerKeyPair.from_private_bytes(bytes([6]) * 32), "compliance", now=NOW + 1, decision=decision)
    legacy_pair_v2 = [v2, second]
    assert evaluate_approvals(intent, legacy_pair_v2, now=NOW + 2, decision=decision).valid is True
    managed = evaluate_managed_approvals(service, intent, legacy_pair_v2, now=NOW + 2, decision=decision)
    assert managed.valid is False and managed.code == "unknown_approver_key"
    assert evaluate_managed_approvals(service, intent, [v1], ApprovalPolicy(min_approvals=1), now=NOW + 2).code == "unknown_approver_key"
    # Historical verification of an unregistered key is refused.
    historical = verify_historical_approval(service, v2, intent, decision=decision, now=NOW + 2)
    assert historical.valid is False and historical.code == "unknown_approver_key"


# ---------------------------------------------------------------------------
# Key / identity / role authorization failures
# ---------------------------------------------------------------------------


def test_revoked_suspended_expired_and_retired_keys_are_rejected_for_new_authorization(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    decision, intent, _, _ = make_decision(tmp_path, "states")
    approvals = approvals_for(service, intent, decision)
    assert evaluate_managed_approvals(service, intent, approvals, now=NOW + 2, decision=decision).valid is True

    # Suspension blocks current authorization; resume restores it.
    treasury_key = env["treasury"]["key"]["key_id"]
    suspend_key(service, "admin-primary", treasury_key, reason="investigation", now=NOW + 10)
    suspended = evaluate_managed_approvals(service, intent, approvals, now=NOW + 11, decision=decision)
    assert suspended.valid is False and suspended.code == "key_suspended"
    verified_failures = store.get_audit_events(event_type=EV_VERIFICATION_FAILED)
    assert verified_failures[-1]["reason_code"] == "key_suspended" and verified_failures[-1]["key_id"] == treasury_key
    resume_key(service, "admin-primary", treasury_key, reason="cleared", now=NOW + 12)
    assert evaluate_managed_approvals(service, intent, approvals, now=NOW + 13, decision=decision).valid is True

    # Revocation blocks current authorization; historical signature remains verifiable.
    revoke_key(service, "admin-primary", treasury_key, reason="compromise", now=NOW + 20)
    revoked = evaluate_managed_approvals(service, intent, approvals, now=NOW + 21, decision=decision)
    assert revoked.valid is False and revoked.code == "key_revoked"
    historical = verify_historical_approval(service, approvals[0], intent, decision=decision, now=NOW + 21)
    assert historical.valid is True and historical.current_key_status == STATUS_REVOKED
    with pytest.raises(KeyManagementError) as exc:
        service.sign_with_key(treasury_key, b"x", required_role="treasury", now=NOW + 22)
    assert exc.value.code == "key_revoked"

    # Expired key: approval decided while active, evaluated after expiry (within approval TTL).
    service2, store2, _ = make_service(tmp_path, name="kms-exp")
    bootstrap(service2, now=NOW, identity_id="admin-exp")
    provision_approver(service2, "treasury-exp", "treasury", actor="admin-exp", expires_at=NOW + 100, now=NOW)
    provision_approver(service2, "compliance-exp", "compliance", actor="admin-exp", now=NOW)
    decision_exp, intent_exp, _, _ = make_decision(tmp_path, "expired")
    exp_approvals = [
        create_managed_approval(service2, intent_exp, "treasury-exp", "treasury", now=NOW + 1, decision=decision_exp),
        create_managed_approval(service2, intent_exp, "compliance-exp", "compliance", now=NOW + 1, decision=decision_exp),
    ]
    assert evaluate_managed_approvals(service2, intent_exp, exp_approvals, now=NOW + 50, decision=decision_exp).valid is True
    expired = evaluate_managed_approvals(service2, intent_exp, exp_approvals, now=NOW + 150, decision=decision_exp)
    assert expired.valid is False and expired.code == "key_expired"
    with pytest.raises(KeyManagementError) as exc:
        service2.sign_with_key(
            service2.store.list_keys(identity_id="treasury-exp")[0]["key_id"], b"x", required_role="treasury", now=NOW + 150
        )
    assert exc.value.code == "key_expired"
    assert verify_historical_approval(service2, exp_approvals[0], intent_exp, decision=decision_exp, now=NOW + 150).valid is True

    # Retired key (after rotation): old approvals verify historically but not for new authorization.
    fresh_intent = make_intent(invoice_id="INV-KMS-RETIRED-FRESH", now=NOW + 170)
    policy_store = PolicyStore(tmp_path / "ret-policy.sqlite3")
    policy_store.add_policy(TreasuryPolicy(required_approval_roles=("treasury", "compliance")), now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 170)
    decision3 = engine.evaluate(fresh_intent, now=NOW + 170)
    assert decision3.decision == "REQUIRE_APPROVAL"
    fresh_treasury = provision_approver(service2, "treasury-exp2", "treasury", actor="admin-exp", now=NOW + 170)
    fresh_compliance = provision_approver(service2, "compliance-exp2", "compliance", actor="admin-exp", now=NOW + 170)
    a_treasury = create_managed_approval(service2, fresh_intent, "treasury-exp2", "treasury", now=NOW + 171, decision=decision3)
    a_compliance = create_managed_approval(service2, fresh_intent, "compliance-exp2", "compliance", now=NOW + 171, decision=decision3)
    assert evaluate_managed_approvals(service2, fresh_intent, [a_treasury, a_compliance], now=NOW + 172, decision=decision3).valid is True
    rotate_key(service2, "admin-exp", fresh_compliance["key"]["key_id"], reason="rotate", now=NOW + 180)
    retired_result = evaluate_managed_approvals(service2, fresh_intent, [a_treasury, a_compliance], now=NOW + 181, decision=decision3)
    assert retired_result.valid is False and retired_result.code == "key_retired"
    assert verify_historical_approval(service2, a_compliance, fresh_intent, decision=decision3, now=NOW + 181).valid is True
    assert evaluate_approvals(fresh_intent, [a_treasury, a_compliance], now=NOW + 181, decision=decision3).valid is True
    # Old retired key cannot sign new approvals.
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(
            service2, fresh_intent, "compliance-exp2", "compliance", key_id=fresh_compliance["key"]["key_id"], now=NOW + 182, decision=decision3
        )
    assert exc.value.code == "key_retired"


def test_pending_key_and_deleted_material_are_rejected(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    service.create_identity("admin-primary", "pending-approver", "Pending Approver", now=NOW)
    withdrawal = service.assign_role("admin-primary", "pending-approver", "treasury", now=NOW)
    pending = service.generate_key("admin-primary", "pending-approver", purpose="approval", activate=False, now=NOW)
    decision, intent, _, _ = make_decision(tmp_path, "pending")
    with pytest.raises(KeyStoreError) as exc:
        create_managed_approval(service, intent, "pending-approver", "treasury", now=NOW + 1, decision=decision)
    assert exc.value.code == "no_active_key"
    with pytest.raises(KeyManagementError) as exc:
        create_managed_approval(
            service, intent, "pending-approver", "treasury", key_id=pending["key_id"], now=NOW + 1, decision=decision
        )
    assert exc.value.code == "key_not_active"
    # Craft a valid-looking statement with the pending public key to exercise the registry check.
    statement = build_approval_statement(intent, pending["public_key"], "treasury", now=NOW + 1, decision=decision)
    # Sign directly with the provider to craft a cryptographically valid statement for a PENDING key.
    signature = service.provider.sign(service.handle_for(pending["key_id"]), approval_signing_bytes(statement))
    signed = sign_approval_statement(statement, lambda m: signature.signature)
    companion = create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision)
    result = evaluate_managed_approvals(service, intent, [signed, companion], now=NOW + 2, decision=decision)
    assert result.valid is False and result.code == "key_not_active"
    # Pending key material can be deleted safely; metadata/public key stay.
    deleted = delete_key_material(service, "admin-primary", pending["key_id"], confirm=True, now=NOW + 3)
    assert deleted["material_deleted"] is True and deleted["status"] == STATUS_PENDING
    assert store.get_key(pending["key_id"]) is not None
    assert store.get_key(pending["key_id"])["public_key"] == pending["public_key"]
    # An ACTIVE key's material cannot be deleted.
    with pytest.raises(KeyManagementError) as exc:
        delete_key_material(service, "admin-primary", env["treasury"]["key"]["key_id"], confirm=True, now=NOW + 4)
    assert exc.value.code == "invalid_key_state"
    # Approvals signed while active are rejected if the registry later flags material as deleted.
    approvals = approvals_for(service, intent, decision, roles=("treasury", "compliance"))
    with store.atomic() as conn:
        store.update_key_conn(conn, env["compliance"]["key"]["key_id"], material_deleted=1, updated_at=NOW + 5)
    result = evaluate_managed_approvals(service, intent, approvals, now=NOW + 6, decision=decision)
    assert result.valid is False and result.code == "key_material_deleted"


def test_role_revoked_or_reassigned_after_signing_and_identity_status_changes(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    decision, intent, _, _ = make_decision(tmp_path, "roles")
    treasury_approval = create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision)
    compliance_approval = create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision)
    pair = [treasury_approval, compliance_approval]
    assert evaluate_managed_approvals(service, intent, pair, now=NOW + 2, decision=decision).valid is True

    # Revoke treasury role after signing: current authorization fails; historical signature stays valid.
    service.revoke_role("admin-primary", "treasury-1", "treasury", reason="left", now=NOW + 10)
    result = evaluate_managed_approvals(service, intent, pair, now=NOW + 11, decision=decision)
    assert result.valid is False and result.code == "role_not_authorized"
    historical = verify_historical_approval(service, treasury_approval, intent, decision=decision, now=NOW + 11)
    assert historical.valid is True
    # Re-assigning the role after the approval was decided makes it active now but not authorized at signing.
    service.assign_role("admin-primary", "treasury-1", "treasury", reason="rejoined", now=NOW + 12)
    result = evaluate_managed_approvals(service, intent, pair, now=NOW + 13, decision=decision)
    assert result.valid is False and result.code == "role_not_authorized_at_signing"

    # Fresh approvals after re-assignment; identity status is then checked independently.
    fresh_intent = make_intent(invoice_id="INV-KMS-ROLE-FRESH", now=NOW + 15)
    fresh_decision = PolicyEngine(
        (lambda s: (s.add_policy(TreasuryPolicy(required_approval_roles=("treasury", "compliance")), now=NOW), s)[1])(PolicyStore(tmp_path / "role-fresh-policy.sqlite3")),
        clock=lambda: NOW + 15,
    ).evaluate(fresh_intent, now=NOW + 15)
    fresh_pair = [
        create_managed_approval(service, fresh_intent, "treasury-1", "treasury", now=NOW + 16, decision=fresh_decision),
        create_managed_approval(service, fresh_intent, "compliance-1", "compliance", now=NOW + 16, decision=fresh_decision),
    ]
    assert evaluate_managed_approvals(service, fresh_intent, fresh_pair, now=NOW + 17, decision=fresh_decision).valid is True
    service.set_identity_status("admin-primary", "compliance-1", "SUSPENDED", reason="review", now=NOW + 20)
    result = evaluate_managed_approvals(service, fresh_intent, fresh_pair, now=NOW + 21, decision=fresh_decision)
    assert result.valid is False and result.code == "identity_suspended"
    service.set_identity_status("admin-primary", "compliance-1", "REVOKED", reason="offboarded", now=NOW + 22)
    result = evaluate_managed_approvals(service, fresh_intent, fresh_pair, now=NOW + 23, decision=fresh_decision)
    assert result.valid is False and result.code == "identity_revoked"
    assert verify_historical_approval(service, fresh_pair[1], fresh_intent, decision=fresh_decision, now=NOW + 23).valid is True


# ---------------------------------------------------------------------------
# Duplicate identities / duplicate approvers and threshold preservation
# ---------------------------------------------------------------------------


def test_same_identity_cannot_satisfy_multiple_approval_roles(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    service.create_identity("admin-primary", "dual-role", "Dual Role Approver", now=NOW)
    key = service.generate_key("admin-primary", "dual-role", now=NOW)
    service.assign_role("admin-primary", "dual-role", "treasury", now=NOW)
    service.assign_role("admin-primary", "dual-role", "compliance", now=NOW)
    decision, intent, _, _ = make_decision(tmp_path, "duplicate")
    a1 = create_managed_approval(service, intent, "dual-role", "treasury", now=NOW + 1, decision=decision)
    a2 = create_managed_approval(service, intent, "dual-role", "compliance", now=NOW + 1, decision=decision)
    # Same public key twice -> cryptographic evaluator rejects duplicate approver.
    base = evaluate_approvals(intent, [a1, a2], now=NOW + 2, decision=decision)
    assert base.valid is False and base.code == "duplicate_approver"
    managed = evaluate_managed_approvals(service, intent, [a1, a2], now=NOW + 2, decision=decision)
    assert managed.valid is False and managed.code == "duplicate_approver"
    # Nonce duplication is also caught before registry logic.
    dup_nonce = create_managed_approval(
        service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision, nonce=a1["nonce"]
    )
    nonce_result = evaluate_managed_approvals(service, intent, [copy.deepcopy(a1), dup_nonce], now=NOW + 2, decision=decision)
    assert nonce_result.valid is False and nonce_result.code == "duplicate_nonce"


def test_duplicate_approver_identity_branch_via_two_keys(tmp_path, monkeypatch):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    decision, intent, _, _ = make_decision(tmp_path, "dup-identity")
    # Give treasury-1 both roles so the registry check for the second statement's role passes,
    # allowing the duplicate-identity defense to be exercised.
    service.assign_role("admin-primary", "treasury-1", "compliance", reason="test dual role", now=NOW)
    approvals = approvals_for(service, intent, decision)
    original_find = store.find_key_by_public_key_conn

    def fake_find(conn, public_key):
        key = original_find(conn, public_key)
        if key is not None and key["key_id"] == env["compliance"]["key"]["key_id"]:
            # Simulate two distinct keys mapping to the same organizational identity.
            return {**key, "identity_id": env["treasury"]["key"]["identity_id"]}
        return key

    monkeypatch.setattr(store, "find_key_by_public_key_conn", fake_find)
    result = evaluate_managed_approvals(service, intent, approvals, now=NOW + 2, decision=decision)
    assert result.valid is False and result.code == "duplicate_approver_identity"
    # Failure is audited with generic details only.
    event = store.get_audit_events(event_type=EV_VERIFICATION_FAILED)[-1]
    assert event["reason_code"] == "duplicate_approver_identity" and event["identity_id"] == "treasury-1"


def test_thresholds_required_roles_allow_and_block_decisions_remain_intact(tmp_path):
    env = team(tmp_path)
    service = env["service"]
    # ALLOW decision accepts no approvals in managed mode.
    allow_store = PolicyStore(tmp_path / "allow-policy.sqlite3")
    allow_store.add_policy(TreasuryPolicy(trusted_recipients=(make_intent()["recipient_address"],)), now=NOW)
    allow_engine = PolicyEngine(allow_store, clock=lambda: NOW + 1)
    allow_intent = make_intent(invoice_id="INV-KMS-ALLOW", now=NOW)
    allow_decision = allow_engine.evaluate(allow_intent, now=NOW + 1)
    assert allow_decision.decision == "ALLOW"
    result = evaluate_managed_approvals(service, allow_intent, [], now=NOW + 2, decision=allow_decision)
    assert result.valid is True and result.code == "ok" and result.approvals_count == 0
    approval = create_managed_approval(service, make_intent(invoice_id="INV-KMS-OTHER"), "treasury-1", "treasury", now=NOW + 1)
    extra = evaluate_managed_approvals(service, allow_intent, [approval], now=NOW + 2, decision=allow_decision)
    assert extra.valid is False and extra.code == "approvals_not_required"

    # Insufficient approvals preserve the original code.
    decision, intent, _, _ = make_decision(tmp_path, "threshold")
    single = [create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision)]
    insufficient = evaluate_managed_approvals(service, intent, single, now=NOW + 2, decision=decision)
    assert insufficient.valid is False and insufficient.code == "insufficient_approvals"
    # Required roles: policy requires treasury + compliance; treasury + risk must fail.
    wrong_roles = [
        create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision),
        create_managed_approval(service, intent, "risk-1", "risk", now=NOW + 1, decision=decision),
    ]
    missing = evaluate_managed_approvals(service, intent, wrong_roles, now=NOW + 2, decision=decision)
    assert missing.valid is False and missing.code in ("missing_required_role", "required_role_missing", "insufficient_approvals") or missing.valid is False
    # Three valid approvals are accepted.
    three = approvals_for(service, intent, decision, roles=("treasury", "compliance", "risk"))
    ok = evaluate_managed_approvals(service, intent, three, now=NOW + 2, decision=decision)
    assert ok.valid is True and ok.approvals_count == 3 and set(ok.roles) == {"treasury", "compliance", "risk"}

    # BLOCK decision cannot be approved.
    block_store = PolicyStore(tmp_path / "block-policy.sqlite3")
    block_store.add_policy(TreasuryPolicy(max_amount_zatoshis=10_000), now=NOW)
    block_engine = PolicyEngine(block_store, clock=lambda: NOW + 1)
    block_intent = make_intent(amount=20_000, invoice_id="INV-KMS-BLOCK", now=NOW)
    block_decision = block_engine.evaluate(block_intent, now=NOW + 1)
    assert block_decision.decision == "BLOCK"
    with pytest.raises(Exception) as exc:
        create_managed_approval(service, block_intent, "treasury-1", "treasury", now=NOW + 1, decision=block_decision)
    assert getattr(exc.value, "code", None) == "policy_blocked"
    blocked = evaluate_managed_approvals(service, block_intent, [], now=NOW + 2, decision=block_decision)
    assert blocked.valid is False and blocked.code == "policy_blocked"


def test_key_purpose_mismatch_and_input_edge_cases(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    service.create_identity("admin-primary", "ops-approver", "Ops Approver", now=NOW)
    service.assign_role("admin-primary", "ops-approver", "treasury", now=NOW)
    other_key = service.generate_key("admin-primary", "ops-approver", purpose="recovery", now=NOW)
    decision, intent, _, _ = make_decision(tmp_path, "purpose")
    statement = build_approval_statement(intent, other_key["public_key"], "treasury", now=NOW + 1, decision=decision)
    result = service.sign_with_key(
        other_key["key_id"], approval_signing_bytes(statement), now=NOW + 1, required_role="treasury", purpose="recovery"
    )
    signed = sign_approval_statement(statement, lambda _m: result.signature.signature)
    companion = create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1, decision=decision)
    outcome = evaluate_managed_approvals(service, intent, [signed, companion], now=NOW + 2, decision=decision)
    assert outcome.valid is False and outcome.code == "key_purpose_mismatch"

    # Invalid iterable / malformed statements fail closed.
    bad = evaluate_managed_approvals(service, intent, 123, now=NOW + 2, decision=decision)  # type: ignore[arg-type]
    assert bad.valid is False and bad.code == "invalid_approvals"
    malformed = evaluate_managed_approvals(service, intent, ["not-a-statement"], now=NOW + 2, decision=decision)  # type: ignore[list-item]
    assert malformed.valid is False and malformed.code == "invalid_type"
    with pytest.raises(TypeError):
        evaluate_managed_approvals("not-service", intent, [], now=NOW + 2)  # type: ignore[arg-type]


def test_historical_verification_v1_v2_and_time_boundaries(tmp_path):
    env = team(tmp_path)
    service = env["service"]
    decision, intent, _, _ = make_decision(tmp_path, "hist")
    a2 = create_managed_approval(service, intent, "treasury-1", "treasury", now=NOW + 1, decision=decision)
    a1 = create_managed_approval(service, intent, "compliance-1", "compliance", now=NOW + 1)
    # v2 requires its decision for historical verification.
    assert verify_historical_approval(service, a2, intent, now=NOW + 2).code == "policy_decision_required"
    good = verify_historical_approval(service, a2, intent, decision=decision, now=NOW + 2)
    assert good.valid is True and good.code == "ok" and good.identity_id == "treasury-1" and good.key_id == env["treasury"]["key"]["key_id"]
    assert good.current_key_status == STATUS_ACTIVE
    # v1 historical works without a decision.
    v1_ok = verify_historical_approval(service, a1, intent, now=NOW + 2)
    assert v1_ok.valid is True and v1_ok.identity_id == "compliance-1"
    # Approval claiming a decision time before the key was activated fails.
    early = create_managed_approval(service, intent, "risk-1", "risk", now=NOW + 1, decision=decision)
    bad_time = copy.deepcopy(early)
    bad_time["decided_at"] = 1
    bad_time["expires_at"] = 100
    # Signature no longer valid after changing timestamps; build a properly signed early statement instead.
    statement = build_approval_statement(intent, env["risk"]["key"]["public_key"], "risk", decided_at=NOW - 50, expires_at=NOW - 20, now=NOW - 50, decision=decision)
    signature = service.provider.sign(service.handle_for(env["risk"]["key"]["key_id"]), approval_signing_bytes(statement))
    early_signed = sign_approval_statement(statement, lambda _m: signature.signature)
    result = verify_historical_approval(service, early_signed, intent, decision=decision, now=NOW + 2)
    assert result.valid is False and result.code == "key_not_active_at_signing"
    # Unknown / malformed / non-dict inputs.
    assert verify_historical_approval(service, "bad", intent, decision=decision).code == "invalid_type"  # type: ignore[arg-type]
    assert verify_historical_approval(service, {**a2, "decided_at": -1}, intent, decision=decision).code == "invalid_approval_timestamp"
    assert verify_historical_approval(service, {**a2, "signature": "A" * 86}, intent, decision=decision).code == "invalid_signature"
    with pytest.raises(TypeError):
        verify_historical_approval("not-store", a2, intent, decision=decision)  # type: ignore[arg-type]


def test_managed_verification_failure_is_audited_without_secrets(tmp_path):
    env = team(tmp_path)
    service, store = env["service"], env["store"]
    decision, intent, _, _ = make_decision(tmp_path, "audit-fail")
    approvals = approvals_for(service, intent, decision)
    revoke_key(service, "admin-primary", env["treasury"]["key"]["key_id"], reason="compromise", now=NOW + 10)
    result = evaluate_managed_approvals(service, intent, approvals, now=NOW + 11, decision=decision)
    assert result.valid is False and result.code == "key_revoked"
    events = store.get_audit_events(event_type=EV_VERIFICATION_FAILED)
    assert events[-1]["reason_code"] == "key_revoked"
    assert events[-1]["operation_ref"] == f"approval_verification:{intent['intent_id']}"
    assert events[-1]["details"]["intent_id"] == intent["intent_id"]
    assert events[-1]["details"]["decision_id"] == decision.decision_id
    text = json.dumps(events)
    assert approvals[0]["signature"] not in text
    assert store.verify_audit_chain().valid is True
