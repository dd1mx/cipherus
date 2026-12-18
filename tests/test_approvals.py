from __future__ import annotations

import base64
import copy
import json
import uuid

import pytest

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.approvals import (
    ALL_APPROVAL_FIELDS,
    APPROVAL_DOMAIN_SEPARATOR,
    ApprovalError,
    ApprovalPolicy,
    approval_signing_bytes,
    canonical_approval_bytes,
    create_approval,
    evaluate_approvals,
    intent_hash,
    verify_approval_statement,
)
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent

NOW = 1_800_000_000
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
INTENT_ID = "12345678-1234-4234-8234-123456789abc"


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def key(seed: int) -> IssuerKeyPair:
    return IssuerKeyPair.from_private_bytes(bytes([seed]) * 32)


@pytest.fixture
def issuer() -> IssuerKeyPair:
    return key(1)


@pytest.fixture
def treasury() -> IssuerKeyPair:
    return key(11)


@pytest.fixture
def compliance() -> IssuerKeyPair:
    return key(12)


@pytest.fixture
def risk() -> IssuerKeyPair:
    return key(13)


@pytest.fixture
def intent(issuer) -> dict:
    return create_payment_intent(
        issuer,
        recipient_address=RECIPIENT,
        amount=20_000,
        invoice_id="INV-APPROVAL-1",
        purpose="Two-wallet payable invoice",
        created_at=NOW,
        expires_at=NOW + 900,
        ttl_seconds=900,
        intent_id=INTENT_ID,
        nonce=b64u(bytes(32)),
        now=NOW,
    )


def approval(intent, approver, role="treasury", *, now=NOW, ttl=600, nonce=None):
    return create_approval(
        intent,
        approver,
        role,
        decided_at=now,
        expires_at=now + ttl,
        ttl_seconds=ttl,
        nonce=nonce,
        now=now,
    )


def test_intent_hash_is_sha256_of_signing_bytes(issuer, intent):
    import hashlib

    from cipherus.payment_intent import signing_bytes

    assert intent_hash(intent) == hashlib.sha256(signing_bytes(intent)).hexdigest()
    assert len(intent_hash(intent)) == 64


def test_two_of_three_any_two_roles_succeeds(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert result.valid and result.code == "ok"
    assert result.approvals_count == 2
    assert result.roles == ("treasury", "compliance")


def test_two_of_three_other_pair_succeeds(intent, compliance, risk):
    approvals = [approval(intent, compliance, "compliance"), approval(intent, risk, "risk")]
    assert evaluate_approvals(intent, approvals, now=NOW + 10).valid


def test_single_approval_is_insufficient(intent, treasury):
    result = evaluate_approvals(intent, [approval(intent, treasury)], now=NOW + 10)
    assert not result.valid and result.code == "insufficient_approvals"


def test_empty_approvals_is_insufficient(intent):
    result = evaluate_approvals(intent, [], now=NOW + 10)
    assert not result.valid and result.code == "insufficient_approvals"


def test_same_approver_twice_is_duplicate_approver(intent, treasury):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, treasury, "compliance")]
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "duplicate_approver"


def test_duplicate_exact_approval_is_duplicate_approver(intent, treasury, compliance):
    first = approval(intent, treasury, "treasury")
    approvals = [first, first, approval(intent, compliance, "compliance")]
    assert evaluate_approvals(intent, approvals, now=NOW + 10).code == "duplicate_approver"


def test_duplicate_nonce_with_different_approvers_is_rejected(intent, treasury, compliance):
    nonce = b64u(bytes([9]) * 32)
    approvals = [
        approval(intent, treasury, "treasury", nonce=nonce),
        approval(intent, compliance, "compliance", nonce=nonce),
    ]
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "duplicate_nonce"


def test_role_not_allowed_by_policy_is_rejected(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    policy = ApprovalPolicy(allowed_roles=frozenset({"treasury"}), min_approvals=1)
    assert evaluate_approvals(intent, approvals, policy=policy, now=NOW + 10).code == "role_not_allowed"


def test_required_roles_enforced(intent, treasury, compliance, risk):
    policy = ApprovalPolicy(min_approvals=2, required_roles=("treasury", "compliance"))
    assert evaluate_approvals(
        intent,
        [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")],
        policy=policy,
        now=NOW + 10,
    ).valid
    result = evaluate_approvals(
        intent,
        [approval(intent, treasury, "treasury"), approval(intent, risk, "risk")],
        policy=policy,
        now=NOW + 10,
    )
    assert not result.valid and result.code == "missing_required_role"


def test_single_required_role_policy(intent, treasury):
    policy = ApprovalPolicy(allowed_roles=frozenset({"treasury", "compliance"}), min_approvals=1, required_roles=("treasury",))
    assert evaluate_approvals(intent, [approval(intent, treasury, "treasury")], policy=policy, now=NOW + 10).valid
    assert (
        evaluate_approvals(intent, [approval(intent, treasury, "compliance")], policy=policy, now=NOW + 10).code
        == "missing_required_role"
    )


@pytest.mark.parametrize(
    "policy_kwargs",
    [
        {"allowed_roles": frozenset()},
        {"min_approvals": 0},
        {"min_approvals": 4},
        {"required_roles": ("treasury", "treasury")},
        {"required_roles": ("admin",)},
        {"required_roles": ("treasury", "compliance", "risk"), "min_approvals": 2},
        {"allowed_roles": frozenset({"Treasury"}), "min_approvals": 1},
    ],
)
def test_invalid_policy_is_rejected(policy_kwargs):
    with pytest.raises(ApprovalError) as exc:
        ApprovalPolicy(**policy_kwargs)
    assert exc.value.code == "invalid_policy"


def test_modified_intent_after_approval_invalidates_binding(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    tampered = copy.deepcopy(intent)
    tampered["amount"] += 1
    # Even if the tampered intent is signed by a different key, the hash changes.
    result = evaluate_approvals(tampered, approvals, now=NOW + 10)
    assert not result.valid
    assert result.code in ("intent_mismatch", "invalid_intent", "invalid_signature")


def test_approval_for_different_intent_is_rejected(intent, issuer, treasury, compliance):
    other = create_payment_intent(
        issuer,
        recipient_address=RECIPIENT,
        amount=20_000,
        invoice_id="INV-APPROVAL-2",
        purpose="Another invoice",
        created_at=NOW,
        expires_at=NOW + 900,
        ttl_seconds=900,
        intent_id=str(uuid.uuid4()),
        nonce=b64u(bytes([5]) * 32),
        now=NOW,
    )
    approvals = [approval(other, treasury, "treasury"), approval(other, compliance, "compliance")]
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "intent_mismatch"


def test_approval_with_wrong_intent_hash_is_rejected(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    approvals[0]["intent_hash"] = "00" * 32
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "intent_mismatch"


def test_modified_approval_role_invalidates_signature(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    approvals[0]["role"] = "risk"
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "invalid_signature"


def test_modified_approver_public_key_is_rejected(intent, treasury, compliance, risk):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    approvals[0]["approver_public_key"] = risk.public_key_b64
    assert evaluate_approvals(intent, approvals, now=NOW + 10).code == "invalid_signature"


def test_expired_approval_is_rejected(intent, treasury, compliance):
    approvals = [
        approval(intent, treasury, "treasury", ttl=60),
        approval(intent, compliance, "compliance", ttl=600),
    ]
    assert evaluate_approvals(intent, approvals, now=NOW + 59).valid
    result = evaluate_approvals(intent, approvals, now=NOW + 60)
    assert not result.valid and result.code == "approval_expired"


def test_future_approval_beyond_skew_is_rejected(intent, treasury, compliance):
    # Evaluated at NOW+100: intent is valid, approvals claim to have been made
    # at NOW+401, beyond the 300-second clock-skew allowance.
    approvals = [
        approval(intent, treasury, "treasury", now=NOW + 401, ttl=600),
        approval(intent, compliance, "compliance", now=NOW + 401, ttl=600),
    ]
    result = evaluate_approvals(intent, approvals, now=NOW + 100)
    assert not result.valid and result.code == "approval_not_yet_valid"


def test_expired_intent_rejected_even_with_valid_approvals(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury", ttl=86_400), approval(intent, compliance, "compliance", ttl=86_400)]
    result = evaluate_approvals(intent, approvals, now=NOW + 900)
    assert not result.valid and result.code == "invalid_intent"
    assert "expired" in result.message


def test_invalid_intent_signature_is_rejected(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    tampered = copy.deepcopy(intent)
    tampered["amount"] += 1
    result = evaluate_approvals(tampered, approvals, now=NOW + 10)
    assert not result.valid and result.code == "invalid_intent"


def test_tampered_approval_signature_is_rejected(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    sig = approvals[0]["signature"]
    approvals[0]["signature"] = sig[:-1] + ("A" if sig[-1] != "A" else "B")
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "invalid_signature"


@pytest.mark.parametrize("field", ALL_APPROVAL_FIELDS)
def test_missing_approval_field_is_rejected(intent, treasury, compliance, field):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    del approvals[0][field]
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "missing_field"


def test_unknown_approval_field_is_rejected(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    approvals[0]["extra"] = "field"
    result = evaluate_approvals(intent, approvals, now=NOW + 10)
    assert not result.valid and result.code == "unexpected_field"


def test_approval_canonical_bytes_exclude_signature_and_sort_keys(intent, treasury):
    statement = approval(intent, treasury, "treasury")
    canonical = canonical_approval_bytes(statement)
    assert canonical.startswith(b'{"approver_public_key":"')
    assert b'"signature"' not in canonical
    assert b", " not in canonical and b": " not in canonical
    assert canonical_approval_bytes(dict(reversed(list(statement.items())))) == canonical
    assert approval_signing_bytes(statement) == APPROVAL_DOMAIN_SEPARATOR + canonical
    parsed = json.loads(canonical)
    assert list(parsed) == sorted(ALL_APPROVAL_FIELDS[:-1])


def test_approval_statement_has_expected_shape(intent, treasury):
    statement = approval(intent, treasury, "treasury")
    assert set(statement) == set(ALL_APPROVAL_FIELDS)
    assert statement["intent_id"] == intent["intent_id"]
    assert statement["intent_hash"] == intent_hash(intent)
    assert statement["role"] == "treasury"
    assert statement["approver_public_key"] == treasury.public_key_b64
    assert len(statement["signature"]) == 86
    assert verify_approval_statement(statement, intent, now=NOW + 1) == treasury.public_key_b64


@pytest.mark.parametrize("bad_role", ["", "Treasury", "admin", "a", "treasury!", "x" * 40, None, 1])
def test_create_approval_rejects_bad_roles(intent, treasury, bad_role):
    with pytest.raises(ApprovalError) as exc:
        create_approval(intent, treasury, bad_role, now=NOW)
    assert exc.value.code == "invalid_role"


@pytest.mark.parametrize("ttl", [0, -1, 86_401, True, None])
def test_create_approval_rejects_bad_ttl(intent, treasury, ttl):
    with pytest.raises(ApprovalError) as exc:
        create_approval(intent, treasury, "treasury", ttl_seconds=ttl, expires_at=None, now=NOW)
    assert exc.value.code == "invalid_validity_window"


@pytest.mark.parametrize("nonce", ["", "=" * 43, b64u(bytes(31)), b64u(bytes(32)) + "A", 7])
def test_create_approval_rejects_bad_nonce(intent, treasury, nonce):
    with pytest.raises(ApprovalError) as exc:
        create_approval(intent, treasury, "treasury", nonce=nonce, now=NOW)
    assert exc.value.code == "invalid_nonce"


def test_create_approval_rejects_structurally_invalid_intent(treasury):
    with pytest.raises(ApprovalError) as exc:
        create_approval({"intent_id": "x"}, treasury, "treasury", now=NOW)
    assert exc.value.code == "invalid_intent"


def test_evaluate_rejects_malformed_intent_object(treasury):
    result = evaluate_approvals({"intent_id": "x"}, [], now=NOW)
    assert not result.valid and result.code == "invalid_intent"


def test_policy_can_skip_intent_verification_for_hash_only_checks(intent, treasury, compliance):
    approvals = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    tampered = copy.deepcopy(intent)
    tampered["amount"] += 1
    result = evaluate_approvals(tampered, approvals, now=NOW + 10, verify_intent=False)
    assert not result.valid and result.code == "intent_mismatch"


# ---------------------------------------------------------------------------
# v2 policy-bound approvals
# ---------------------------------------------------------------------------


def make_policy_decision(intent, *, policy=None, now=NOW + 1):
    from cipherus.policies import EvaluationContext, TreasuryPolicy
    from cipherus.policy import evaluate_policy

    return evaluate_policy(intent, EvaluationContext(), policy or TreasuryPolicy(), now)


def policy_approval(decision, intent, approver, role="treasury", *, now=NOW + 1, ttl=600):
    return create_approval(
        intent, approver, role, decided_at=now, expires_at=now + ttl, ttl_seconds=ttl, now=now, decision=decision
    )


def test_v2_approval_is_bound_to_decision_policy_and_config(intent, treasury, compliance):
    from cipherus.approvals import (
        ALL_APPROVAL_FIELDS_V2,
        APPROVAL_DOMAIN_SEPARATOR_V2,
        APPROVAL_PROTOCOL_VERSION_V2,
        SIGNED_APPROVAL_FIELDS_V2,
    )

    decision = make_policy_decision(intent)
    assert decision.decision == "REQUIRE_APPROVAL" and decision.required_approvals == 2
    statement = policy_approval(decision, intent, treasury, "treasury")
    assert set(statement) == set(ALL_APPROVAL_FIELDS_V2)
    assert statement["protocol_version"] == APPROVAL_PROTOCOL_VERSION_V2
    assert statement["policy_decision_id"] == decision.decision_id
    assert statement["policy_id"] == decision.policy_id
    assert statement["policy_version"] == decision.policy_version
    assert statement["policy_hash"] == decision.policy_hash
    assert statement["required_approvals"] == 2
    assert statement["required_roles"] == list(decision.required_roles)
    assert statement["allowed_roles"] == list(decision.allowed_roles)
    canonical = canonical_approval_bytes(statement)
    assert b'"signature"' not in canonical
    assert list(json.loads(canonical)) == sorted(SIGNED_APPROVAL_FIELDS_V2)
    assert approval_signing_bytes(statement).startswith(APPROVAL_DOMAIN_SEPARATOR_V2)
    assert verify_approval_statement(statement, intent, now=NOW + 2, decision=decision) == treasury.public_key_b64
    with pytest.raises(ApprovalError) as exc:
        verify_approval_statement(statement, intent, now=NOW + 2)  # no decision supplied
    assert exc.value.code == "policy_decision_required"


def test_v2_approvals_evaluate_without_explicit_policy_using_decision(intent, treasury, compliance):
    decision = make_policy_decision(intent)
    approvals = [
        policy_approval(decision, intent, treasury, "treasury"),
        policy_approval(decision, intent, compliance, "compliance"),
    ]
    result = evaluate_approvals(intent, approvals, now=NOW + 2, decision=decision)
    assert result.valid and result.code == "ok" and result.approvals_count == 2
    assert set(result.roles) == {"treasury", "compliance"}
    # The explicit ApprovalPolicy must match the decision's configuration.
    from cipherus.approvals import ApprovalPolicy

    matching = ApprovalPolicy(min_approvals=2)
    assert evaluate_approvals(intent, approvals, matching, now=NOW + 2, decision=decision).valid
    mismatched = ApprovalPolicy(min_approvals=3)
    result = evaluate_approvals(intent, approvals, mismatched, now=NOW + 2, decision=decision)
    assert not result.valid and result.code == "approval_policy_mismatch"


def test_v1_approvals_are_not_valid_for_policy_bound_decision(intent, treasury, compliance):
    decision = make_policy_decision(intent)
    legacy = [approval(intent, treasury, "treasury"), approval(intent, compliance, "compliance")]
    result = evaluate_approvals(intent, legacy, now=NOW + 2, decision=decision)
    assert not result.valid and result.code == "approval_not_bound_to_policy"
    result = evaluate_approvals(intent, legacy, now=NOW + 2, require_policy_binding=True)
    assert not result.valid and result.code == "policy_decision_required"


def test_approval_bound_to_wrong_decision_is_rejected(intent, treasury, compliance):
    from cipherus.policies import EvaluationContext, TreasuryPolicy
    from cipherus.policy import evaluate_policy

    decision_a = make_policy_decision(intent, now=NOW + 1)
    decision_b = evaluate_policy(intent, EvaluationContext(), TreasuryPolicy(), NOW + 2)
    assert decision_a.decision_id != decision_b.decision_id
    approvals = [
        policy_approval(decision_a, intent, treasury, "treasury"),
        policy_approval(decision_a, intent, compliance, "compliance"),
    ]
    result = evaluate_approvals(intent, approvals, now=NOW + 3, decision=decision_b)
    assert not result.valid and result.code == "decision_mismatch"
    # An approval created for one intent cannot be evaluated against another.
    other = create_payment_intent(
        key(1),
        recipient_address=RECIPIENT,
        amount=20_000,
        invoice_id="INV-OTHER",
        purpose="Another",
        created_at=NOW,
        expires_at=NOW + 900,
        ttl_seconds=900,
        intent_id=str(uuid.uuid4()),
        nonce=b64u(bytes([44]) * 32),
        now=NOW,
    )
    other_decision = make_policy_decision(other)
    result = evaluate_approvals(other, approvals, now=NOW + 3, decision=other_decision)
    assert not result.valid and result.code == "intent_mismatch"
    with pytest.raises(ApprovalError) as exc:
        policy_approval(other_decision, intent, treasury)
    assert exc.value.code == "decision_intent_mismatch"


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("policy_decision_id", "pd_" + "0" * 32, "decision_mismatch"),
        ("policy_id", "other-policy", "policy_version_mismatch"),
        ("policy_version", 99, "policy_version_mismatch"),
        ("policy_hash", "00" * 32, "policy_hash_mismatch"),
        ("required_approvals", 3, "approval_config_mismatch"),
        ("required_roles", ["compliance"], "approval_config_mismatch"),
        ("allowed_roles", ["treasury"], "approval_config_mismatch"),
    ],
)
def test_v2_approval_wrong_policy_or_config_fields_are_rejected(intent, treasury, compliance, field, value, expected):
    decision = make_policy_decision(intent)
    approvals = [
        policy_approval(decision, intent, treasury, "treasury"),
        policy_approval(decision, intent, compliance, "compliance"),
    ]
    approvals[0][field] = value
    result = evaluate_approvals(intent, approvals, now=NOW + 2, decision=decision)
    assert not result.valid and result.code == expected


def test_v2_wrong_role_for_decision_is_rejected_at_create_and_verify(intent, treasury, compliance):
    from cipherus.policies import TreasuryPolicy

    policy = TreasuryPolicy(
        allowed_approval_roles=("treasury", "compliance"),
        approval_tiers=((0, 1),),
        new_recipient_extra_approvals=0,
    )
    decision = make_policy_decision(intent, policy=policy)
    with pytest.raises(ApprovalError) as exc:
        policy_approval(decision, intent, treasury, "risk")
    assert exc.value.code == "role_not_allowed"
    # Mutating a signed role to another disallowed role fails binding before signature.
    statement = policy_approval(decision, intent, treasury, "treasury")
    statement["role"] = "risk"
    with pytest.raises(ApprovalError) as exc:
        verify_approval_statement(statement, intent, now=NOW + 2, decision=decision)
    assert exc.value.code == "role_not_allowed"


def test_v2_approval_for_block_decision_is_refused(intent, treasury):
    from cipherus.policies import TreasuryPolicy

    decision = make_policy_decision(intent, policy=TreasuryPolicy(max_amount_zatoshis=100))
    assert decision.decision == "BLOCK"
    with pytest.raises(ApprovalError) as exc:
        policy_approval(decision, intent, treasury)
    assert exc.value.code == "policy_blocked"
    result = evaluate_approvals(intent, [], now=NOW + 2, decision=decision)
    assert not result.valid and result.code == "policy_blocked"


def test_allow_decision_needs_no_approvals_and_rejects_extra_ones(intent, treasury):
    from cipherus.policies import TreasuryPolicy

    decision = make_policy_decision(intent, policy=TreasuryPolicy(trusted_recipients=(RECIPIENT,)))
    assert decision.decision == "ALLOW"
    assert evaluate_approvals(intent, [], now=NOW + 2, decision=decision).valid
    with pytest.raises(ApprovalError) as exc:
        policy_approval(decision, intent, treasury, "treasury")
    assert exc.value.code == "approvals_not_required"
    result = evaluate_approvals(intent, [{}], now=NOW + 2, decision=decision)
    assert not result.valid and result.code == "approvals_not_required"


def test_v2_approval_duplicate_approver_and_expiry(intent, treasury, compliance):
    decision = make_policy_decision(intent)
    approvals = [
        policy_approval(decision, intent, treasury, "treasury", ttl=60),
        policy_approval(decision, intent, compliance, "compliance", ttl=600),
    ]
    assert evaluate_approvals(intent, approvals, now=NOW + 60, decision=decision).valid
    expired = evaluate_approvals(intent, approvals, now=NOW + 61, decision=decision)
    assert not expired.valid and expired.code == "approval_expired"
    duplicate = [
        policy_approval(decision, intent, treasury, "treasury"),
        policy_approval(decision, intent, treasury, "compliance"),
    ]
    result = evaluate_approvals(intent, duplicate, now=NOW + 2, decision=decision)
    assert not result.valid and result.code == "duplicate_approver"


def test_v2_approval_modified_signature_or_intent_is_rejected(intent, treasury, compliance):
    decision = make_policy_decision(intent)
    approvals = [
        policy_approval(decision, intent, treasury, "treasury"),
        policy_approval(decision, intent, compliance, "compliance"),
    ]
    approvals[0]["signature"] = approvals[0]["signature"][:-1] + (
        "A" if approvals[0]["signature"][-1] != "A" else "B"
    )
    tampered_signature = evaluate_approvals(intent, approvals, now=NOW + 2, decision=decision)
    assert not tampered_signature.valid and tampered_signature.code == "invalid_signature"
    changed = copy.deepcopy(intent)
    changed["amount"] += 1
    assert evaluate_approvals(changed, approvals, now=NOW + 2, decision=decision).code == "decision_intent_mismatch"


def test_required_roles_policy_bound_approval(intent, treasury, compliance):
    from cipherus.approvals import ApprovalPolicy
    from cipherus.policies import TreasuryPolicy

    policy = TreasuryPolicy(
        approval_tiers=((0, 0),),
        required_approval_roles=("compliance",),
        new_recipient_extra_approvals=0,
    )
    decision = make_policy_decision(intent, policy=policy)
    assert decision.decision == "REQUIRE_APPROVAL" and decision.required_approvals == 1
    approval_policy = ApprovalPolicy(allowed_roles=frozenset(decision.allowed_roles), min_approvals=1, required_roles=("compliance",))
    statement = policy_approval(decision, intent, compliance, "compliance")
    assert evaluate_approvals(intent, [statement], approval_policy, now=NOW + 2, decision=decision).valid
    wrong_role = policy_approval(decision, intent, treasury, "treasury")
    result = evaluate_approvals(intent, [wrong_role], approval_policy, now=NOW + 2, decision=decision)
    assert not result.valid and result.code == "missing_required_role"
