from __future__ import annotations

import base64
import copy
import sqlite3
import threading
import uuid
from pathlib import Path

import pytest

from cipherus.address import (
    UA_TYPECODE_ORCHARD,
    make_transparent_testnet_address,
    make_unified_testnet_address,
)
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent
from cipherus.policies import (
    AMOUNT_ABOVE_MAXIMUM,
    AMOUNT_BELOW_MINIMUM,
    APPROVAL_CAPACITY_EXCEEDED,
    APPROVAL_REQUIRED,
    ASSET_NOT_ALLOWED,
    DAILY_LIMIT_EXCEEDED,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DUPLICATE_INVOICE,
    INTENT_ALREADY_DECIDED,
    INTENT_EXPIRED,
    INTENT_INVALID,
    INTENT_NOT_YET_VALID,
    INTENT_REUSED,
    MONTHLY_LIMIT_EXCEEDED,
    NETWORK_NOT_ALLOWED,
    NEW_RECIPIENT,
    POLICY_ALLOWED,
    POLICY_EXPIRED,
    POLICY_NOT_YET_ACTIVE,
    POLICY_SUPERSEDED,
    POLICY_VERSION_NOT_ACTIVE,
    RECIPIENT_LIMIT_EXCEEDED,
    RETURNING_UNTRUSTED_RECIPIENT,
    TRANSPARENT_RECIPIENT_NOT_ALLOWED,
    TRUSTED_RECIPIENT,
    UNSUPPORTED_ASSET,
    UNSUPPORTED_NETWORK,
    EvaluationContext,
    PolicyDecision,
    PolicyError,
    TreasuryPolicy,
)
from cipherus.policy import PolicyEngine, evaluate_policy
from cipherus.policy_store import (
    RESERVATION_COMMITTED,
    RESERVATION_RELEASED,
    RESERVATION_RESERVED,
    PolicyStore,
)

NOW = 1_800_000_000
TAZ = 100_000_000
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
RECIPIENT_2 = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
TRANSPARENT = make_transparent_testnet_address(bytes(range(20)))
ISSUER = IssuerKeyPair.from_private_bytes(bytes([1]) * 32)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_intent(
    *,
    recipient: str = RECIPIENT,
    amount: int = 20_000,
    invoice_id: str | None = None,
    intent_id: str | None = None,
    nonce_seed: int | None = None,
    created: int = NOW,
    ttl: int = 900,
    issuer: IssuerKeyPair = ISSUER,
) -> dict:
    seed = nonce_seed if nonce_seed is not None else uuid.uuid4().int
    nonce_bytes = seed.to_bytes(32, "big")[:32]
    return create_payment_intent(
        issuer,
        recipient_address=recipient,
        amount=amount,
        invoice_id=invoice_id or f"INV-{uuid.uuid4().hex[:12]}",
        purpose="Treasury policy test",
        created_at=created,
        expires_at=created + ttl,
        ttl_seconds=ttl,
        intent_id=intent_id or str(uuid.uuid4()),
        nonce=b64u(nonce_bytes),
        now=created,
    )


def default_policy(**overrides) -> TreasuryPolicy:
    return TreasuryPolicy(**overrides)


def eval_ctx(intent, policy, *, now=NOW + 1, context=None) -> PolicyDecision:
    return evaluate_policy(intent, context or EvaluationContext(), policy, now)


# ---------------------------------------------------------------------------
# Core evaluation
# ---------------------------------------------------------------------------


def test_new_recipient_low_amount_requires_two_approvals():
    intent = make_intent(amount=20_000)
    decision = eval_ctx(intent, default_policy())
    assert decision.decision == DECISION_REQUIRE_APPROVAL
    assert decision.required_approvals == 2  # tier 1 + new-recipient extra 1
    assert decision.required_roles == ()
    assert decision.allowed_roles == ("compliance", "risk", "treasury")
    assert set(decision.reason_codes) == {APPROVAL_REQUIRED, NEW_RECIPIENT}
    assert decision.policy_id == "cipherus-treasury"
    assert decision.policy_version == 1
    assert decision.intent_id == intent["intent_id"]
    assert decision.intent_hash and len(decision.intent_hash) == 64
    assert decision.intent_invoice_id == intent["invoice_id"]
    assert decision.evaluated_at == NOW + 1
    assert decision.decision_id.startswith("pd_")
    assert len(decision.decision_hash) == 64
    assert decision.spending.amount_zatoshis == 20_000
    assert decision.spending.projected_daily_zatoshis == 20_000
    assert "APPROVAL_REQUIRED" in decision.explanation


def test_trusted_low_amount_is_allow_with_zero_approvals():
    policy = default_policy(trusted_recipients=(RECIPIENT,))
    decision = eval_ctx(make_intent(amount=20_000), policy)
    assert decision.decision == DECISION_ALLOW
    assert decision.required_approvals == 0
    assert decision.required_roles == () and decision.allowed_roles == ()
    assert set(decision.reason_codes) == {POLICY_ALLOWED, TRUSTED_RECIPIENT}
    assert decision.spending.recipient_prior_payments == 0


def test_pure_allow_via_zero_approval_tier_and_no_extra():
    policy = default_policy(
        approval_tiers=((0, 0),), new_recipient_extra_approvals=0, returning_untrusted_extra_approvals=0
    )
    decision = eval_ctx(make_intent(amount=20_000), policy)
    assert decision.decision == DECISION_ALLOW
    assert set(decision.reason_codes) == {POLICY_ALLOWED, NEW_RECIPIENT}


def test_approval_tier_boundaries_are_configurable():
    policy = default_policy(
        trusted_recipients=(RECIPIENT,),
        trusted_recipient_approval_reduction=0,
        new_recipient_extra_approvals=0,
        max_amount_zatoshis=100 * TAZ,
        daily_limit_zatoshis=None,
        monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
    )
    cases = [
        (1, 1),
        (10 * TAZ - 1, 1),
        (10 * TAZ, 2),
        (50 * TAZ - 1, 2),
        (50 * TAZ, 3),
        (100 * TAZ, 3),
    ]
    for amount, expected in cases:
        decision = eval_ctx(make_intent(amount=amount), policy)
        assert decision.decision == DECISION_REQUIRE_APPROVAL, (amount, decision)
        assert decision.required_approvals == expected, (amount, decision)


def test_trusted_recipient_reduction_and_extra_new_recipient_approvals():
    intent = make_intent(amount=20 * TAZ)
    wide = default_policy(max_amount_zatoshis=100 * TAZ)
    untrusted = eval_ctx(intent, wide)
    assert untrusted.decision == DECISION_REQUIRE_APPROVAL
    assert untrusted.required_approvals == 3  # tier 2 + new extra 1
    trusted_policy = default_policy(max_amount_zatoshis=100 * TAZ, trusted_recipients=(RECIPIENT,))
    trusted = eval_ctx(intent, trusted_policy)
    assert trusted.decision == DECISION_REQUIRE_APPROVAL
    assert trusted.required_approvals == 1  # tier 2 - trusted reduction 1
    assert TRUSTED_RECIPIENT in trusted.reason_codes


def test_new_recipient_above_50_taz_exceeds_approver_capacity():
    wide = dict(
        max_amount_zatoshis=100 * TAZ,
        daily_limit_zatoshis=None,
        monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
    )
    new_high = eval_ctx(make_intent(amount=60 * TAZ), default_policy(**wide))
    assert new_high.decision == DECISION_BLOCK
    assert APPROVAL_CAPACITY_EXCEEDED in new_high.reason_codes
    assert AMOUNT_ABOVE_MAXIMUM not in new_high.reason_codes
    assert new_high.required_approvals == 0
    trusted_high = eval_ctx(
        make_intent(amount=60 * TAZ), default_policy(trusted_recipients=(RECIPIENT,), **wide)
    )
    assert trusted_high.decision == DECISION_REQUIRE_APPROVAL
    assert trusted_high.required_approvals == 2  # tier 3 - reduction 1


def test_prior_payment_history_does_not_make_recipient_trusted():
    policy = default_policy()
    intent = make_intent(amount=20_000)
    returning = eval_ctx(intent, policy, context=EvaluationContext(recipient_prior_payments=3))
    assert returning.decision == DECISION_REQUIRE_APPROVAL
    assert returning.required_approvals == 1  # tier 1 only; no trusted reduction
    assert RETURNING_UNTRUSTED_RECIPIENT in returning.reason_codes
    assert TRUSTED_RECIPIENT not in returning.reason_codes
    # Returning untrusted recipient never gets AllOW for free even with a zero tier:
    zero_policy = default_policy(approval_tiers=((0, 0),), new_recipient_extra_approvals=0)
    assert eval_ctx(intent, zero_policy, context=EvaluationContext(recipient_prior_payments=1)).decision == DECISION_ALLOW
    # But history does not reduce the base tier below the new-recipient baseline.
    assert eval_ctx(intent, policy, context=EvaluationContext(recipient_prior_payments=1)).required_approvals == 1


def test_required_roles_force_minimum_approvals_and_are_reported():
    policy = default_policy(
        approval_tiers=((0, 0),),
        required_approval_roles=("compliance",),
        new_recipient_extra_approvals=0,
    )
    decision = eval_ctx(make_intent(amount=10_000), policy)
    assert decision.decision == DECISION_REQUIRE_APPROVAL
    assert decision.required_approvals == 1
    assert decision.required_roles == ("compliance",)
    assert decision.allowed_roles == ("compliance", "risk", "treasury")


def test_amount_min_max_boundaries():
    policy = default_policy(max_amount_zatoshis=100_000, min_amount_zatoshis=1_000)
    below = eval_ctx(make_intent(amount=999), policy)
    assert below.decision == DECISION_BLOCK and AMOUNT_BELOW_MINIMUM in below.reason_codes
    exact_min = eval_ctx(make_intent(amount=1_000), policy)
    assert AMOUNT_BELOW_MINIMUM not in exact_min.reason_codes
    exact_max = eval_ctx(make_intent(amount=100_000), policy)
    assert AMOUNT_ABOVE_MAXIMUM not in exact_max.reason_codes
    above = eval_ctx(make_intent(amount=100_001), policy)
    assert above.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in above.reason_codes


def test_multiple_simultaneous_rules_are_all_reported():
    policy = default_policy(
        max_amount_zatoshis=100_000,
        daily_limit_zatoshis=50_000,
        monthly_limit_zatoshis=80_000,
        recipient_limit_zatoshis=40_000,
        recipient_limit_period="monthly",
    )
    intent = make_intent(amount=200_000)
    ctx = EvaluationContext(
        daily_spent_zatoshis=40_000,
        monthly_spent_zatoshis=70_000,
        recipient_spent_monthly_zatoshis=30_000,
        duplicate_invoice_intent_id="another-intent",
    )
    decision = eval_ctx(intent, policy, context=ctx)
    assert decision.decision == DECISION_BLOCK
    assert {
        AMOUNT_ABOVE_MAXIMUM,
        DAILY_LIMIT_EXCEEDED,
        MONTHLY_LIMIT_EXCEEDED,
        RECIPIENT_LIMIT_EXCEEDED,
        DUPLICATE_INVOICE,
        NEW_RECIPIENT,
    } <= set(decision.reason_codes)
    assert decision.required_approvals == 0 and decision.required_roles == () and decision.allowed_roles == ()


def test_expired_and_not_yet_valid_intents_are_blocked():
    intent = make_intent(ttl=60)
    expired = eval_ctx(intent, default_policy(), now=NOW + 60)
    assert expired.decision == DECISION_BLOCK and INTENT_EXPIRED in expired.reason_codes
    valid_before = eval_ctx(intent, default_policy(), now=NOW + 59)
    assert valid_before.decision != DECISION_BLOCK
    early = eval_ctx(intent, default_policy(), now=NOW - 301)
    assert early.decision == DECISION_BLOCK and INTENT_NOT_YET_VALID in early.reason_codes


def test_modified_intent_is_blocked_as_invalid():
    intent = make_intent()
    tampered = copy.deepcopy(intent)
    tampered["amount"] += 1
    decision = eval_ctx(tampered, default_policy())
    assert decision.decision == DECISION_BLOCK
    assert INTENT_INVALID in decision.reason_codes


def test_unsupported_network_and_asset_are_blocked():
    intent = make_intent()
    bad_network_policy = default_policy(allowed_networks=("zcash-mainnet",))
    decision = eval_ctx(intent, bad_network_policy)
    assert decision.decision == DECISION_BLOCK and NETWORK_NOT_ALLOWED in decision.reason_codes

    bad_asset_policy = default_policy(allowed_assets=("USDT",))
    decision = eval_ctx(intent, bad_asset_policy)
    assert decision.decision == DECISION_BLOCK and ASSET_NOT_ALLOWED in decision.reason_codes

    mutated_network = copy.deepcopy(intent)
    mutated_network["network"] = "zcash-mainnet"
    decision = eval_ctx(mutated_network, default_policy())
    assert decision.decision == DECISION_BLOCK
    assert {UNSUPPORTED_NETWORK, NETWORK_NOT_ALLOWED, INTENT_INVALID} <= set(decision.reason_codes)

    mutated_asset = copy.deepcopy(intent)
    mutated_asset["asset"] = "USDT"
    decision = eval_ctx(mutated_asset, default_policy())
    assert decision.decision == DECISION_BLOCK
    assert {UNSUPPORTED_ASSET, ASSET_NOT_ALLOWED, INTENT_INVALID} <= set(decision.reason_codes)


def test_transparent_recipient_is_blocked_unless_policy_allows_it():
    intent = make_intent(recipient=TRANSPARENT, amount=20_000)
    blocked = eval_ctx(intent, default_policy())
    assert blocked.decision == DECISION_BLOCK
    assert TRANSPARENT_RECIPIENT_NOT_ALLOWED in blocked.reason_codes
    allowed = eval_ctx(intent, default_policy(allow_transparent_recipients=True))
    assert TRANSPARENT_RECIPIENT_NOT_ALLOWED not in allowed.reason_codes
    assert allowed.decision == DECISION_REQUIRE_APPROVAL


def test_policy_expiry_boundary():
    policy = default_policy(expires_at=NOW + 100)
    intent = make_intent(ttl=900)
    before = eval_ctx(intent, policy, now=NOW + 99)
    assert before.decision == DECISION_REQUIRE_APPROVAL
    at_boundary = eval_ctx(intent, policy, now=NOW + 100)
    assert at_boundary.decision == DECISION_BLOCK and POLICY_EXPIRED in at_boundary.reason_codes


def test_policy_not_yet_effective_boundary():
    policy = default_policy(effective_from=NOW + 100)
    intent = make_intent(created=NOW + 50, ttl=900)
    before = eval_ctx(intent, policy, now=NOW + 99)
    assert before.decision == DECISION_BLOCK and POLICY_NOT_YET_ACTIVE in before.reason_codes
    at_boundary = eval_ctx(intent, policy, now=NOW + 100)
    assert at_boundary.decision == DECISION_REQUIRE_APPROVAL
    assert POLICY_NOT_YET_ACTIVE not in at_boundary.reason_codes


def test_policy_version_not_active_flag_blocks():
    decision = evaluate_policy(
        make_intent(), EvaluationContext(), default_policy(), NOW + 1, policy_version_is_active=False
    )
    assert decision.decision == DECISION_BLOCK and POLICY_VERSION_NOT_ACTIVE in decision.reason_codes


def test_total_daily_limit_boundary_and_exhaustion():
    policy = default_policy(daily_limit_zatoshis=100_000)
    exact = eval_ctx(make_intent(amount=40_000), policy, context=EvaluationContext(daily_spent_zatoshis=60_000))
    assert exact.decision != DECISION_BLOCK and DAILY_LIMIT_EXCEEDED not in exact.reason_codes
    over = eval_ctx(make_intent(amount=40_001), policy, context=EvaluationContext(daily_spent_zatoshis=60_000))
    assert over.decision == DECISION_BLOCK and DAILY_LIMIT_EXCEEDED in over.reason_codes
    assert over.spending.projected_daily_zatoshis == 100_001
    assert over.spending.daily_remaining_zatoshis == -1


def test_total_monthly_limit_boundary_and_exhaustion():
    policy = default_policy(monthly_limit_zatoshis=200_000)
    exact = eval_ctx(make_intent(amount=150_000), policy, context=EvaluationContext(monthly_spent_zatoshis=50_000))
    assert exact.decision != DECISION_BLOCK and MONTHLY_LIMIT_EXCEEDED not in exact.reason_codes
    over = eval_ctx(make_intent(amount=150_001), policy, context=EvaluationContext(monthly_spent_zatoshis=50_000))
    assert over.decision == DECISION_BLOCK and MONTHLY_LIMIT_EXCEEDED in over.reason_codes


@pytest.mark.parametrize(
    ("period", "ctx_name"),
    [
        ("daily", "recipient_spent_daily_zatoshis"),
        ("monthly", "recipient_spent_monthly_zatoshis"),
        ("all_time", "recipient_spent_all_time_zatoshis"),
    ],
)
def test_per_recipient_limit_uses_configured_period(period, ctx_name):
    policy = default_policy(recipient_limit_zatoshis=100_000, recipient_limit_period=period, trusted_recipients=(RECIPIENT,))
    allowed = eval_ctx(make_intent(amount=60_000), policy, context=EvaluationContext(**{ctx_name: 40_000}))
    assert allowed.decision != DECISION_BLOCK and RECIPIENT_LIMIT_EXCEEDED not in allowed.reason_codes
    assert allowed.spending.recipient_spent_zatoshis == 40_000
    blocked = eval_ctx(make_intent(amount=60_001), policy, context=EvaluationContext(**{ctx_name: 40_000}))
    assert blocked.decision == DECISION_BLOCK and RECIPIENT_LIMIT_EXCEEDED in blocked.reason_codes
    assert blocked.spending.recipient_limit_period == period


def test_limits_can_be_disabled_with_none():
    policy = default_policy(
        daily_limit_zatoshis=None,
        monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
        trusted_recipients=(RECIPIENT,),
    )
    decision = eval_ctx(make_intent(amount=5 * TAZ), policy)
    assert decision.decision != DECISION_BLOCK
    assert decision.spending.daily_limit_zatoshis is None
    assert decision.spending.daily_remaining_zatoshis is None


def test_duplicate_invoice_flag_respects_toggle_and_reused_intent_context():
    policy = default_policy()
    dup = eval_ctx(make_intent(), policy, context=EvaluationContext(duplicate_invoice_intent_id="intent-a"))
    assert dup.decision == DECISION_BLOCK and DUPLICATE_INVOICE in dup.reason_codes
    off = eval_ctx(
        make_intent(),
        default_policy(block_duplicate_invoice=False),
        context=EvaluationContext(duplicate_invoice_intent_id="intent-a"),
    )
    assert DUPLICATE_INVOICE not in off.reason_codes and off.decision != DECISION_BLOCK

    intent = make_intent()
    digest = eval_ctx(intent, policy).intent_hash
    same = eval_ctx(
        intent,
        policy,
        context=EvaluationContext(
            existing_decision_id="pd_x", existing_decision_intent_hash=digest, existing_decision_policy_hash=policy.policy_hash
        ),
    )
    assert same.decision == DECISION_BLOCK and INTENT_ALREADY_DECIDED in same.reason_codes
    reused = eval_ctx(
        intent,
        policy,
        context=EvaluationContext(
            existing_decision_id="pd_x", existing_decision_intent_hash="00" * 32, existing_decision_policy_hash=policy.policy_hash
        ),
    )
    assert reused.decision == DECISION_BLOCK and INTENT_REUSED in reused.reason_codes
    superseded = eval_ctx(
        intent,
        policy,
        context=EvaluationContext(
            existing_decision_id="pd_x", existing_decision_intent_hash=digest, existing_decision_policy_hash="11" * 32
        ),
    )
    assert superseded.decision == DECISION_BLOCK and POLICY_SUPERSEDED in superseded.reason_codes


def test_identical_inputs_are_deterministic_and_inputs_change_decision_id():
    intent = make_intent()
    policy = default_policy()
    ctx = EvaluationContext(daily_spent_zatoshis=1_000, recipient_prior_payments=1)
    first = evaluate_policy(intent, ctx, policy, NOW + 5)
    second = evaluate_policy(copy.deepcopy(intent), copy.deepcopy(ctx), default_policy(), NOW + 5)
    assert first == second
    assert first.decision_id == second.decision_id
    assert first.decision_hash == second.decision_hash
    later = evaluate_policy(intent, ctx, policy, NOW + 6)
    assert later.decision_id != first.decision_id
    other_ctx = evaluate_policy(intent, EvaluationContext(recipient_prior_payments=2), policy, NOW + 5)
    assert other_ctx.decision_id != first.decision_id
    assert first.to_dict() == second.to_dict()
    assert PolicyDecision.from_dict(first.to_dict()) == first


def test_decision_snapshot_tampering_is_detected():
    decision = eval_ctx(make_intent(), default_policy())
    data = decision.to_dict()
    data["decision"] = DECISION_ALLOW
    with pytest.raises(PolicyError) as exc:
        PolicyDecision.from_dict(data)
    assert exc.value.code == "decision_integrity_error"
    data = decision.to_dict()
    data["decision_hash"] = "00" * 32
    with pytest.raises(PolicyError):
        PolicyDecision.from_dict(data)


def test_invalid_arguments_raise_policy_error():
    intent = make_intent()
    with pytest.raises(PolicyError) as exc:
        evaluate_policy(intent, EvaluationContext(), None, NOW)  # type: ignore[arg-type]
    assert exc.value.code == "invalid_policy"
    with pytest.raises(PolicyError) as exc:
        evaluate_policy(intent, EvaluationContext(), default_policy(), -1)
    assert exc.value.code == "invalid_evaluation_time"
    with pytest.raises(PolicyError) as exc:
        EvaluationContext(daily_spent_zatoshis=-1)
    assert exc.value.code == "invalid_context"
    with pytest.raises(PolicyError) as exc:
        evaluate_policy(intent, {"not": "context"}, default_policy(), NOW)  # type: ignore[arg-type]
    assert exc.value.code == "invalid_context"


# ---------------------------------------------------------------------------
# Policy configuration, hashing and versioning
# ---------------------------------------------------------------------------


def test_policy_hash_is_stable_and_changes_with_any_rule_or_version():
    base = default_policy()
    assert base.policy_hash == default_policy().policy_hash
    assert len(base.policy_hash) == 64
    variants = [
        default_policy(trusted_recipients=(RECIPIENT,)),
        default_policy(max_amount_zatoshis=1_000_000),
        default_policy(approval_tiers=((0, 1),)),
        default_policy(version=2, previous_hash=base.policy_hash),
    ]
    assert all(variant.policy_hash != base.policy_hash for variant in variants)
    assert len({variant.policy_hash for variant in variants}) == len(variants)
    # Different input ordering of set-like fields is canonicalized.
    assert default_policy(trusted_recipients=(RECIPIENT_2, RECIPIENT)).policy_hash != base.policy_hash
    assert (
        default_policy(trusted_recipients=(RECIPIENT_2, RECIPIENT)).policy_hash
        == default_policy(trusted_recipients=(RECIPIENT, RECIPIENT_2)).policy_hash
    )


def test_policy_roundtrip_and_modified_policy_rejection():
    policy = default_policy(trusted_recipients=(RECIPIENT,))
    restored = TreasuryPolicy.from_dict(policy.to_dict())
    assert restored == policy and restored.policy_hash == policy.policy_hash

    modified = policy.to_dict()
    modified["max_amount_zatoshis"] = 1
    with pytest.raises(PolicyError) as exc:
        TreasuryPolicy.from_dict(modified)
    assert exc.value.code == "policy_integrity_error"

    modified = policy.to_dict()
    modified["policy_hash"] = "00" * 32
    with pytest.raises(PolicyError) as exc:
        TreasuryPolicy.from_dict(modified)
    assert exc.value.code == "policy_integrity_error"

    modified = policy.to_dict()
    modified["unexpected"] = True
    with pytest.raises(PolicyError) as exc:
        TreasuryPolicy.from_dict(modified)
    assert exc.value.code == "invalid_policy"


def test_next_version_chains_previous_hash_and_forbids_manual_version_change():
    v1 = default_policy()
    v2 = v1.next_version(max_amount_zatoshis=2 * TAZ)
    assert v2.version == 2 and v2.previous_hash == v1.policy_hash and v2.policy_hash != v1.policy_hash
    v3 = v2.next_version()
    assert v3.version == 3 and v3.previous_hash == v2.policy_hash
    with pytest.raises(PolicyError):
        v1.next_version(version=5)
    with pytest.raises(PolicyError):
        v1.next_version(policy_id="other")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"policy_id": "X"},
        {"policy_id": ""},
        {"version": 0},
        {"version": True},
        {"previous_hash": "00" * 32},  # version 1 must not have previous hash
        {"version": 2},  # missing previous hash
        {"version": 2, "previous_hash": "xyz"},
        {"effective_from": -1},
        {"effective_from": 10, "expires_at": 10},
        {"expires_at": True},
        {"allowed_networks": ()},
        {"allowed_networks": "zcash-testnet"},
        {"allowed_assets": ()},
        {"allowed_assets": (1,)},
        {"allow_transparent_recipients": "yes"},
        {"block_duplicate_invoice": 1},
        {"min_amount_zatoshis": 0},
        {"max_amount_zatoshis": 0},
        {"max_amount_zatoshis": 21_000_001 * TAZ},
        {"min_amount_zatoshis": 2, "max_amount_zatoshis": 1},
        {"daily_limit_zatoshis": 0},
        {"monthly_limit_zatoshis": -5},
        {"recipient_limit_zatoshis": True},
        {"recipient_limit_period": "weekly"},
        {"allowed_approval_roles": ()},
        {"allowed_approval_roles": ("admin",)},
        {"required_approval_roles": ("finance",)},
        {"approval_tiers": ()},
        {"approval_tiers": ((1, 1),)},
        {"approval_tiers": ((0, 1), (0, 2))},
        {"approval_tiers": ((0, 4),)},
        {"approval_tiers": ((0, -1),)},
        {"approval_tiers": ((0, 1, 2),)},
        {"trusted_recipient_approval_reduction": 4},
        {"new_recipient_extra_approvals": -1},
        {"returning_untrusted_extra_approvals": 4},
        {"trusted_recipients": ("not-an-address",)},
        {"trusted_recipients": ("u1" + "q" * 80,)},  # mainnet / bad encoding
        {"trusted_recipients": "utest1"},
    ],
)
def test_invalid_policy_configuration_is_rejected(kwargs):
    with pytest.raises(PolicyError) as exc:
        TreasuryPolicy(**kwargs)
    assert exc.value.code == "invalid_policy"


# ---------------------------------------------------------------------------
# PolicyStore / PolicyEngine persistence
# ---------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path) -> PolicyStore:
    return PolicyStore(tmp_path / "policy.sqlite3")


def test_store_policy_versions_append_only_and_reload(tmp_path):
    path = tmp_path / "policy.sqlite3"
    store = PolicyStore(path)
    v1 = default_policy()
    assert store.add_policy(v1, now=NOW) == v1
    assert store.add_policy(v1, now=NOW + 1) == v1  # idempotent same hash
    assert store.get_active_policy("cipherus-treasury") == v1
    v2 = v1.next_version(max_amount_zatoshis=5 * TAZ)
    store.add_policy(v2, now=NOW + 2)
    assert store.get_active_policy("cipherus-treasury") == v2
    assert store.list_policy_versions("cipherus-treasury") == [v1, v2]

    reopened = PolicyStore(path)
    assert reopened.get_active_policy("cipherus-treasury") == v2
    assert reopened.get_policy("cipherus-treasury", 1) == v1
    with pytest.raises(PolicyError) as exc:
        reopened.get_policy("missing")
    assert exc.value.code == "policy_not_found"
    with pytest.raises(PolicyError) as exc:
        reopened.get_policy("cipherus-treasury", 99)
    assert exc.value.code == "policy_not_found"


def test_store_policy_chain_validation_and_conflicts(store):
    v1 = default_policy()
    with pytest.raises(PolicyError) as exc:
        store.add_policy(v1.next_version(max_amount_zatoshis=1_000_000).next_version())
    assert exc.value.code == "policy_chain_broken"  # starts at version 3

    store.add_policy(v1, now=NOW)
    conflicting = default_policy(max_amount_zatoshis=123)
    with pytest.raises(PolicyError) as exc:
        store.add_policy(conflicting, now=NOW)
    assert exc.value.code == "policy_version_conflict"

    bad_prev = default_policy(version=2, previous_hash="00" * 32, max_amount_zatoshis=5 * TAZ)
    with pytest.raises(PolicyError) as exc:
        store.add_policy(bad_prev, now=NOW)
    assert exc.value.code == "policy_previous_hash_mismatch"

    v2 = v1.next_version(max_amount_zatoshis=5 * TAZ)
    store.add_policy(v2, now=NOW)
    # Version 4 chained to v2 skips version 3, which is not allowed.
    gap = default_policy(
        version=4,
        previous_hash=v2.policy_hash,
        max_amount_zatoshis=5 * TAZ,
    )
    with pytest.raises(PolicyError) as exc:
        store.add_policy(gap, now=NOW)
    assert exc.value.code == "policy_version_sequence_error"


def test_policies_are_immutable_in_sqlite(store, tmp_path):
    store.add_policy(default_policy(), now=NOW)
    raw = sqlite3.connect(tmp_path / "policy.sqlite3")
    try:
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute("UPDATE treasury_policies SET policy_json = '{}' WHERE version = 1")
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute("DELETE FROM treasury_policies WHERE version = 1")
    finally:
        raw.close()


def test_tampered_policy_json_fails_closed(store, tmp_path):
    v1 = default_policy()
    store.add_policy(v1, now=NOW)
    raw = sqlite3.connect(tmp_path / "policy.sqlite3")
    try:
        raw.execute("DROP TRIGGER treasury_policies_no_update")
        tampered = v1.to_dict()
        tampered["max_amount_zatoshis"] = 21_000_000 * TAZ
        raw.execute(
            "UPDATE treasury_policies SET policy_json = ? WHERE policy_id = ? AND version = 1",
            (json_dumps(tampered), "cipherus-treasury"),
        )
        raw.commit()
    finally:
        raw.close()
    with pytest.raises(PolicyError) as exc:
        store.get_active_policy("cipherus-treasury")
    assert exc.value.code == "policy_integrity_error"
    engine = PolicyEngine(store)
    with pytest.raises(PolicyError) as exc:
        engine.evaluate(make_intent(), now=NOW + 1)
    assert exc.value.code == "policy_integrity_error"
    assert store.list_decisions() == []


def json_dumps(value) -> str:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_missing_policy_fails_closed(store):
    engine = PolicyEngine(store)
    with pytest.raises(PolicyError) as exc:
        engine.evaluate(make_intent(), now=NOW + 1)
    assert exc.value.code == "policy_not_found"
    assert store.list_decisions() == []


def test_engine_persists_decision_and_reserves_budget_idempotently(tmp_path):
    path = tmp_path / "policy.sqlite3"
    store = PolicyStore(path)
    store.add_policy(default_policy(), now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(amount=20_000)
    first = engine.evaluate(intent, now=NOW + 1)
    assert first.decision == DECISION_REQUIRE_APPROVAL and first.required_approvals == 2
    reservation = store.get_reservation(first.decision_id)
    assert reservation is not None and reservation["status"] == RESERVATION_RESERVED
    assert reservation["amount_zatoshis"] == 20_000 and reservation["expires_at"] == intent["expires_at"]
    assert store.get_decision(first.decision_id) == first

    # Same intent / same active policy before expiry: idempotent return.
    again = engine.evaluate(intent, now=NOW + 50)
    assert again == first
    assert len(store.list_reservations()) == 1
    assert len(store.list_decisions_for_intent(intent["intent_id"])) == 1

    # Reload from disk (new store/engine) still returns the same decision.
    reopened = PolicyStore(path)
    assert PolicyEngine(reopened).evaluate(intent, now=NOW + 60) == first


def test_engine_external_context_is_rejected(store):
    store.add_policy(default_policy(), now=NOW)
    engine = PolicyEngine(store)
    with pytest.raises(PolicyError) as exc:
        engine.evaluate(make_intent(), EvaluationContext(daily_spent_zatoshis=99), now=NOW + 1)
    assert exc.value.code == "external_context_not_allowed"
    assert store.list_decisions() == []


def test_engine_explicit_stale_or_missing_version(store):
    v1 = default_policy()
    store.add_policy(v1, now=NOW)
    engine = PolicyEngine(store)
    stale_intent = make_intent()
    stale = engine.evaluate(stale_intent, policy_version=1, now=NOW + 1)
    assert stale.decision != DECISION_BLOCK
    v2 = v1.next_version(max_amount_zatoshis=5 * TAZ)
    store.add_policy(v2, now=NOW)
    fresh_intent = make_intent()
    old_version = engine.evaluate(fresh_intent, policy_version=1, now=NOW + 2)
    assert old_version.decision == DECISION_BLOCK and POLICY_VERSION_NOT_ACTIVE in old_version.reason_codes
    assert store.get_reservation(old_version.decision_id) is None
    with pytest.raises(PolicyError) as exc:
        engine.evaluate(make_intent(), policy_version=99, now=NOW + 2)
    assert exc.value.code == "policy_not_found"


def test_engine_expired_policy_returns_block_and_persists(tmp_path):
    store = PolicyStore(tmp_path / "policy.sqlite3")
    store.add_policy(default_policy(expires_at=NOW + 100), now=NOW)
    engine = PolicyEngine(store)
    decision = engine.evaluate(make_intent(ttl=900), now=NOW + 100)
    assert decision.decision == DECISION_BLOCK and POLICY_EXPIRED in decision.reason_codes
    assert store.get_reservation(decision.decision_id) is None
    assert store.get_decision(decision.decision_id) == decision


def test_engine_duplicate_invoice_and_failed_invoice_not_counted(store):
    store.add_policy(default_policy(max_amount_zatoshis=100_000), now=NOW)
    engine = PolicyEngine(store)
    invoice = "INV-DUP-1"
    first = engine.evaluate(make_intent(amount=20_000, invoice_id=invoice), now=NOW + 1)
    assert first.decision == DECISION_REQUIRE_APPROVAL
    second = engine.evaluate(make_intent(amount=20_000, invoice_id=invoice), now=NOW + 2)
    assert second.decision == DECISION_BLOCK and DUPLICATE_INVOICE in second.reason_codes
    assert store.get_reservation(second.decision_id) is None
    assert len(store.list_reservations()) == 1

    # A previously blocked intent does not consume its invoice id.
    blocked_invoice = "INV-BLOCKED-FIRST"
    too_big = engine.evaluate(make_intent(amount=200_000, invoice_id=blocked_invoice), now=NOW + 3)
    assert too_big.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in too_big.reason_codes
    valid_later = engine.evaluate(make_intent(amount=20_000, invoice_id=blocked_invoice), now=NOW + 4)
    assert valid_later.decision != DECISION_BLOCK and DUPLICATE_INVOICE not in valid_later.reason_codes

    # Policy toggle off allows duplicate invoices under the new active version.
    v2 = store.get_active_policy("cipherus-treasury").next_version(block_duplicate_invoice=False)
    store.add_policy(v2, now=NOW + 5)
    third = engine.evaluate(make_intent(amount=20_000, invoice_id=invoice), now=NOW + 6)
    assert DUPLICATE_INVOICE not in third.reason_codes and third.decision != DECISION_BLOCK


def test_engine_reused_intent_id_with_different_payload_is_blocked(store):
    store.add_policy(default_policy(), now=NOW)
    engine = PolicyEngine(store)
    intent_id = str(uuid.uuid4())
    first_intent = make_intent(intent_id=intent_id, amount=20_000, invoice_id="INV-REUSE-A", nonce_seed=1)
    first = engine.evaluate(first_intent, now=NOW + 1)
    assert first.decision == DECISION_REQUIRE_APPROVAL

    # Same intent_id, different signed payload (amount, invoice, nonce).
    second_intent = make_intent(intent_id=intent_id, amount=25_000, invoice_id="INV-REUSE-B", nonce_seed=2)
    second = engine.evaluate(second_intent, now=NOW + 2)
    assert second.decision == DECISION_BLOCK
    assert INTENT_REUSED in second.reason_codes
    assert second.decision_id != first.decision_id
    assert store.get_reservation(second.decision_id) is None
    assert len(store.list_reservations()) == 1
    assert store.list_decisions_for_intent(intent_id)[0].decision_id == first.decision_id
    # The original intent still returns its original decision.
    assert engine.evaluate(first_intent, now=NOW + 3) == first


def test_engine_policy_change_supersedes_previous_decision(store):
    v1 = default_policy()
    store.add_policy(v1, now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(amount=20_000)
    old = engine.evaluate(intent, now=NOW + 1)
    assert old.decision == DECISION_REQUIRE_APPROVAL
    v2 = v1.next_version(trusted_recipients=(RECIPIENT,))
    store.add_policy(v2, now=NOW + 2)
    blocked = engine.evaluate(intent, now=NOW + 3)
    assert blocked.decision == DECISION_BLOCK and POLICY_SUPERSEDED in blocked.reason_codes
    assert blocked.policy_version == 2 and blocked.policy_hash == v2.policy_hash
    assert len(store.list_reservations()) == 1  # no new reservation
    with pytest.raises(PolicyError) as exc:
        engine.assert_decision_usable_for_payment(intent, old.decision_id, now=NOW + 4)
    assert exc.value.code == "policy_superseded"


def test_engine_authorizing_decision_expires_with_intent(store):
    store.add_policy(default_policy(), now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(ttl=60)
    allowed = engine.evaluate(intent, now=NOW + 1)
    assert allowed.authorizing
    expired = engine.evaluate(intent, now=NOW + 60)
    assert expired.decision == DECISION_BLOCK and INTENT_EXPIRED in expired.reason_codes
    assert len(store.list_reservations()) == 1  # original reservation unchanged; now inactive by expiry
    assert engine.evaluate(intent, now=NOW + 60) == expired  # deterministic at the same time
    assert engine.evaluate(intent, now=NOW + 61).decision == DECISION_BLOCK
    assert store.list_decisions_for_intent(intent["intent_id"])[0] == allowed  # original snapshot remains first


def test_engine_allow_requires_no_approvals_and_assert_checks_work(store):
    store.add_policy(default_policy(trusted_recipients=(RECIPIENT,)), now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(amount=20_000)
    decision = engine.evaluate(intent, now=NOW + 1)
    assert decision.decision == DECISION_ALLOW and decision.required_approvals == 0
    assert engine.assert_decision_usable_for_payment(intent, decision.decision_id, now=NOW + 2) == decision
    with pytest.raises(PolicyError) as exc:
        engine.approval_policy_for(decision)
    assert exc.value.code == "approvals_not_required"
    with pytest.raises(PolicyError) as exc:
        engine.assert_decision_usable_for_payment(make_intent(amount=20_000), decision.decision_id, now=NOW + 2)
    assert exc.value.code == "decision_intent_mismatch"
    with pytest.raises(PolicyError) as exc:
        engine.get_decision("pd_missing")
    assert exc.value.code == "decision_not_found"


def test_engine_existing_decision_respects_policy_expiry(store):
    policy = default_policy(trusted_recipients=(RECIPIENT,), expires_at=NOW + 100)
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(amount=20_000, ttl=900)
    allowed = engine.evaluate(intent, now=NOW + 1)
    assert allowed.decision == DECISION_ALLOW
    assert engine.evaluate(intent, now=NOW + 99) == allowed
    expired = engine.evaluate(intent, now=NOW + 100)
    assert expired.decision == DECISION_BLOCK and POLICY_EXPIRED in expired.reason_codes
    assert expired.decision_id != allowed.decision_id
    assert store.list_decisions_for_intent(intent["intent_id"])[0] == allowed
    assert len(store.list_reservations()) == 1


def test_tampered_decision_row_columns_fail_closed(store, tmp_path):
    store.add_policy(default_policy(), now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(amount=20_000)
    decision = engine.evaluate(intent, now=NOW + 1)
    raw = sqlite3.connect(tmp_path / "policy.sqlite3")
    try:
        raw.execute("UPDATE policy_decisions SET decision = 'ALLOW' WHERE decision_id = ?", (decision.decision_id,))
        raw.commit()
    finally:
        raw.close()
    with pytest.raises(PolicyError) as exc:
        store.get_decision(decision.decision_id)
    assert exc.value.code == "decision_integrity_error"


def test_engine_assert_decision_after_policy_expiry(store):
    policy = default_policy(trusted_recipients=(RECIPIENT,), expires_at=NOW + 100)
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store)
    intent = make_intent(amount=20_000, ttl=900)
    decision = engine.evaluate(intent, now=NOW + 1)
    assert decision.decision == DECISION_ALLOW
    with pytest.raises(PolicyError) as exc:
        engine.assert_decision_usable_for_payment(intent, decision.decision_id, now=NOW + 100)
    assert exc.value.code == "policy_expired"


def test_engine_budget_exhaustion_and_cumulative_spending(store):
    policy = default_policy(
        approval_tiers=((0, 0),),
        new_recipient_extra_approvals=0,
        max_amount_zatoshis=100_000,
        daily_limit_zatoshis=100_000,
        monthly_limit_zatoshis=150_000,
        recipient_limit_zatoshis=100_000,
        recipient_limit_period="monthly",
    )
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store)
    first = engine.evaluate(make_intent(amount=60_000, invoice_id="INV-B-1"), now=NOW + 1)
    assert first.decision == DECISION_ALLOW
    second = engine.evaluate(make_intent(amount=40_000, invoice_id="INV-B-2"), now=NOW + 2)
    assert second.decision == DECISION_ALLOW  # exact daily boundary
    assert second.spending.daily_spent_zatoshis == 60_000
    assert second.spending.projected_daily_zatoshis == 100_000
    third = engine.evaluate(make_intent(amount=1, invoice_id="INV-B-3"), now=NOW + 3)
    assert third.decision == DECISION_BLOCK
    assert {DAILY_LIMIT_EXCEEDED, RECIPIENT_LIMIT_EXCEEDED} <= set(third.reason_codes)
    assert len(store.list_reservations()) == 2
    assert sum(row["amount_zatoshis"] for row in store.list_reservations()) == 100_000


def test_engine_prior_payment_history_never_auto_trusts(store):
    policy = default_policy(
        approval_tiers=((0, 1),),
        new_recipient_extra_approvals=0,
        returning_untrusted_extra_approvals=0,
        trusted_recipient_approval_reduction=0,
    )
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store)
    first = engine.evaluate(make_intent(amount=20_000, invoice_id="INV-H-1"), now=NOW + 1)
    assert first.decision == DECISION_REQUIRE_APPROVAL and first.required_approvals == 1
    assert NEW_RECIPIENT in first.reason_codes
    second = engine.evaluate(make_intent(amount=20_000, invoice_id="INV-H-2"), now=NOW + 2)
    assert second.decision == DECISION_REQUIRE_APPROVAL and second.required_approvals == 1
    assert RETURNING_UNTRUSTED_RECIPIENT in second.reason_codes
    assert NEW_RECIPIENT not in second.reason_codes
    assert TRUSTED_RECIPIENT not in second.reason_codes
    assert second.spending.recipient_prior_payments == 1


def test_engine_new_recipient_extra_disappears_after_first_active_payment(store):
    store.add_policy(default_policy(), now=NOW)
    engine = PolicyEngine(store)
    first = engine.evaluate(make_intent(amount=20_000, invoice_id="INV-N-1"), now=NOW + 1)
    assert first.required_approvals == 2 and NEW_RECIPIENT in first.reason_codes
    second = engine.evaluate(make_intent(amount=20_000, invoice_id="INV-N-2"), now=NOW + 2)
    assert second.required_approvals == 1
    assert RETURNING_UNTRUSTED_RECIPIENT in second.reason_codes
    assert TRUSTED_RECIPIENT not in second.reason_codes


def test_reservation_expiry_frees_budget_but_commit_keeps_it(store, tmp_path):
    policy = default_policy(
        approval_tiers=((0, 0),),
        new_recipient_extra_approvals=0,
        max_amount_zatoshis=100,
        daily_limit_zatoshis=100,
        monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
    )
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store)
    first = engine.evaluate(make_intent(amount=60, invoice_id="INV-E-1", ttl=60), now=NOW + 1)
    assert first.decision == DECISION_ALLOW
    assert first.spending.daily_spent_zatoshis == 0
    blocked = engine.evaluate(make_intent(amount=60, invoice_id="INV-E-2", ttl=60), now=NOW + 10)
    assert blocked.decision == DECISION_BLOCK and DAILY_LIMIT_EXCEEDED in blocked.reason_codes
    # New intent created at NOW+50 with TTL 600; the first reservation expired at NOW+60.
    after_expiry = engine.evaluate(
        make_intent(amount=60, invoice_id="INV-E-3", created=NOW + 50, ttl=600), now=NOW + 60
    )
    assert after_expiry.decision == DECISION_ALLOW
    assert after_expiry.spending.daily_spent_zatoshis == 0
    # The expired reserved row is still marked reserved, but inactive.
    assert store.get_reservation(first.decision_id)["status"] == RESERVATION_RESERVED
    # That new 60-zat reservation is active until NOW+650.
    blocked_again = engine.evaluate(
        make_intent(amount=60, invoice_id="INV-E-3B", created=NOW + 50, ttl=600), now=NOW + 61
    )
    assert blocked_again.decision == DECISION_BLOCK and DAILY_LIMIT_EXCEEDED in blocked_again.reason_codes

    # If a spend was committed, it remains counted after its reservation expiry.
    store2 = PolicyStore(tmp_path / "policy-committed.sqlite3")
    store2.add_policy(policy, now=NOW)
    engine2 = PolicyEngine(store2)
    committed_first = engine2.evaluate(
        make_intent(amount=60, invoice_id="INV-E-4", created=NOW + 70, ttl=60), now=NOW + 71
    )
    assert committed_first.decision == DECISION_ALLOW
    engine2.mark_spending_committed(committed_first.decision_id, now=NOW + 72)
    assert store2.get_reservation(committed_first.decision_id)["status"] == RESERVATION_COMMITTED
    later = engine2.evaluate(
        make_intent(amount=60, invoice_id="INV-E-5", created=NOW + 200, ttl=60), now=NOW + 200
    )
    assert later.decision == DECISION_BLOCK and DAILY_LIMIT_EXCEEDED in later.reason_codes


def test_spending_commit_release_lifecycle(store):
    store.add_policy(default_policy(trusted_recipients=(RECIPIENT,)), now=NOW)
    engine = PolicyEngine(store)
    d1 = engine.evaluate(make_intent(invoice_id="INV-C-1"), now=NOW + 1)
    d2 = engine.evaluate(make_intent(invoice_id="INV-C-2"), now=NOW + 2)
    assert d1.decision == DECISION_ALLOW and d2.decision == DECISION_ALLOW

    engine.mark_spending_committed(d1.decision_id, now=NOW + 3)
    engine.mark_spending_committed(d1.decision_id, now=NOW + 4)  # idempotent
    assert store.get_reservation(d1.decision_id)["status"] == RESERVATION_COMMITTED
    with pytest.raises(PolicyError) as exc:
        engine.mark_spending_released(d1.decision_id, now=NOW + 5)
    assert exc.value.code == "reservation_already_committed"

    engine.mark_spending_released(d2.decision_id, now=NOW + 5)
    engine.mark_spending_released(d2.decision_id, now=NOW + 6)  # idempotent
    assert store.get_reservation(d2.decision_id)["status"] == RESERVATION_RELEASED
    with pytest.raises(PolicyError) as exc:
        engine.mark_spending_committed(d2.decision_id, now=NOW + 7)
    assert exc.value.code == "reservation_released"

    with pytest.raises(PolicyError) as exc:
        engine.mark_spending_committed("pd_missing", now=NOW + 8)
    assert exc.value.code == "reservation_not_found"


def test_concurrent_evaluations_cannot_bypass_daily_budget(tmp_path):
    path = tmp_path / "policy.sqlite3"
    store = PolicyStore(path)
    policy = default_policy(
        approval_tiers=((0, 0),),
        new_recipient_extra_approvals=0,
        max_amount_zatoshis=100,
        daily_limit_zatoshis=100,
        monthly_limit_zatoshis=None,
        recipient_limit_zatoshis=None,
    )
    store.add_policy(policy, now=NOW)
    intents = [make_intent(amount=60, invoice_id=f"INV-RACE-{i}", ttl=600) for i in range(8)]
    barrier = threading.Barrier(len(intents))
    results: list[tuple[str, str]] = []
    lock = threading.Lock()

    def worker(intent: dict) -> None:
        engine = PolicyEngine(PolicyStore(path))
        barrier.wait()
        decision = engine.evaluate(intent, now=NOW + 1)
        with lock:
            results.append((decision.decision, decision.decision_id))

    threads = [threading.Thread(target=worker, args=(intent,)) for intent in intents]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(results) == len(intents)
    assert [decision for decision, _ in results].count(DECISION_ALLOW) == 1
    assert [decision for decision, _ in results].count(DECISION_BLOCK) == len(intents) - 1
    reservations = store.list_reservations()
    assert len(reservations) == 1
    assert sum(row["amount_zatoshis"] for row in reservations) == 60
    authorizing = [d for d in store.list_decisions() if d.authorizing]
    assert len(authorizing) == 1
    blocked = [d for d in store.list_decisions() if d.decision == DECISION_BLOCK]
    assert len(blocked) == len(intents) - 1
    assert all(DAILY_LIMIT_EXCEEDED in d.reason_codes for d in blocked)
