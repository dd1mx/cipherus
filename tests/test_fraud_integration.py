from __future__ import annotations

import copy
import json

import pytest

from cipherus.address import make_transparent_testnet_address
from cipherus.approvals import create_approval, evaluate_approvals
from cipherus.fraud_features import HistoricalInvoice
from cipherus.fraud_intelligence import (
    ACTION_ALLOW,
    ACTION_APPROVAL,
    ACTION_BLOCK,
    ACTION_REVIEW,
    AI_INDETERMINATE_FAIL_SAFE,
    AI_RESTRICTION_ESCALATED,
    CORROBORATION_BONUS,
    DETERMINISTIC_AND_AI_CORROBORATION,
    DETERMINISTIC_BLOCK_PRESERVED,
    FUSION_METHOD,
    STATUS_INDETERMINATE,
    STATUS_MODEL_UNAVAILABLE,
    FraudIntelligence,
    fuse_assessment,
    persist_assessment,
)
from cipherus.fraud_store import FraudStore
from cipherus.fraud_training import DEFAULT_MODEL_DIR
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.invoice_risk import RiskAssessment, RiskContext
from cipherus.payment_intent import IssuerKeyPair
from cipherus.payments import PaymentOrchestrator, PaymentStore
from cipherus.policies import (
    AMOUNT_ABOVE_MAXIMUM,
    APPROVAL_CAPACITY_EXCEEDED,
    APPROVAL_REQUIRED,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DUPLICATE_INVOICE,
    FRAUD_AI_BLOCK,
    FRAUD_AI_HIGH_RISK,
    FRAUD_AI_INDETERMINATE,
    FRAUD_AI_LOW_RISK,
    FRAUD_AI_MEDIUM_RISK,
    FRAUD_AI_MODEL_UNAVAILABLE,
    FRAUD_AI_REVIEW_REQUIRED,
    INVOICE_HIGH_RISK,
    INVOICE_MEDIUM_RISK,
    INVOICE_VERIFICATION_FAILED,
    POLICY_ALLOWED,
    TRANSPARENT_RECIPIENT_NOT_ALLOWED,
    TRUSTED_RECIPIENT,
    EvaluationContext,
    FraudPolicyContext,
    InvoicePolicyContext,
    PolicyError,
    TreasuryPolicy,
)
from cipherus.policy import PolicyEngine, evaluate_policy
from cipherus.policy_store import PolicyStore
from invoice_fixtures import (
    ISSUER,
    NOW,
    OTHER_RECIPIENT,
    RECIPIENT,
    TREASURY,
    json_document,
    make_intent,
    make_payload,
    signed_json_bytes,
)
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import sign_json_invoice

TAZ = 100_000_000
COMPLIANCE_KEY = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)


def make_ai(
    *,
    status="ASSESSED",
    level="LOW",
    score=0,
    action=None,
    reasons=(),
    error_code=None,
):
    if status != "ASSESSED":
        level = "UNKNOWN"
        score = None
        action = "REQUIRE_REVIEW"
        prediction = "INDETERMINATE" if status == "INDETERMINATE" else "UNAVAILABLE"
    else:
        action = action or {"LOW": "ALLOW", "MEDIUM": "REQUIRE_REVIEW", "HIGH": "REQUIRE_APPROVAL", "CRITICAL": "BLOCK"}[level]
        prediction = "NORMAL" if level == "LOW" else "SUSPICIOUS"
    from cipherus.fraud_intelligence import FraudPrediction

    return FraudPrediction(
        status=status,
        prediction=prediction,
        risk_score=score,
        risk_level=level,
        recommended_action=action,
        reasons=tuple(reasons),
        explanation="test explanation",
        contributions=(),
        features={},
        imputed_features=(),
        missing_features=(),
        feature_coverage=0.0 if status != "ASSESSED" else 1.0,
        confidence="MEDIUM",
        confidence_basis="test",
        model_version="test-model-v1",
        feature_schema_version="fraud-features-v1",
        model_artifact_hash="a" * 64 if status != "MODEL_UNAVAILABLE" else None,
        backend=None if status != "ASSESSED" else "gradient_boosted_trees",
        dataset_version=None,
        dataset_hash=None,
        assessed_at=NOW,
        error_code=error_code,
    )


def make_det(
    *,
    level="LOW",
    score=0,
    action=None,
    verification_status="PASSED",
    duplicate_status="NO_DUPLICATE",
    match_status="NOT_CHECKED",
    reasons=(),
):
    if action is None:
        action = {
            "LOW": "PROCEED_UNDER_TREASURY_POLICY",
            "MEDIUM": "REQUIRE_ADDITIONAL_APPROVAL",
            "HIGH": "REQUIRE_ADDITIONAL_APPROVAL",
            "CRITICAL": "BLOCK",
        }[level]
    return RiskAssessment(
        risk_score=score,
        risk_level=level,
        reason_codes=tuple(reasons),
        explanations=(),
        indicators=(),
        verification_status=verification_status,
        duplicate_status=duplicate_status,
        match_status=match_status,
        recommended_action=action,
    )


def make_fraud_ctx(
    *,
    status="ASSESSED",
    ai_level="LOW",
    ai_score=0,
    combined="LOW",
    action="ALLOW",
    reasons=(),
):
    if status != "ASSESSED":
        ai_level = "UNKNOWN"
        ai_score = None
    return EvaluationContext(
        fraud=FraudPolicyContext(
            status=status,
            ai_risk_level=ai_level,
            ai_risk_score=ai_score,
            combined_risk_level=combined,
            recommended_action=action,
            reason_codes=tuple(reasons),
        )
    )


def eval_fraud(context=None, *, intent=None, policy=None, now=NOW + 1):
    policy = policy or TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    return evaluate_policy(intent or make_intent(), context, policy, now)


# ---------------------------------------------------------------------------
# Risk fusion
# ---------------------------------------------------------------------------


def test_fusion_low_deterministic_and_low_ai_is_low_and_allows():
    combined = fuse_assessment(make_det(), make_ai())
    assert combined.combined_risk_level == "LOW"
    assert combined.combined_risk_score == 0
    assert combined.recommended_action == ACTION_ALLOW
    assert combined.corroboration_bonus == 0
    assert combined.fusion_method == FUSION_METHOD
    assert combined.reason_codes == ()
    assert combined.fraud_policy_context.status == "ASSESSED"
    assert combined.fraud_policy_context.combined_risk_level == "LOW"
    assert combined.fraud_policy_context.recommended_action == "ALLOW"
    assert combined.invoice_policy_context.risk_level == "LOW"
    payload = combined.to_dict()
    assert payload["deterministic_risk"]["risk_level"] == "LOW"
    assert payload["ai_risk"]["risk_level"] == "LOW"
    assert payload["combined_risk"]["method"] == FUSION_METHOD
    assert payload["combined_risk"]["score_is_probability"] is False
    assert payload["policy_contexts"]["fraud"]["combined_risk_level"] == "LOW"
    json.dumps(payload, allow_nan=False)


@pytest.mark.parametrize(
    ("ai_level", "ai_score", "expected_level", "expected_action"),
    [
        ("MEDIUM", 40, "MEDIUM", ACTION_REVIEW),
        ("HIGH", 70, "HIGH", ACTION_APPROVAL),
        ("CRITICAL", 95, "CRITICAL", ACTION_BLOCK),
    ],
)
def test_ai_can_only_escalate_deterministic_low_risk(ai_level, ai_score, expected_level, expected_action):
    combined = fuse_assessment(make_det(level="LOW", score=5), make_ai(level=ai_level, score=ai_score))
    assert combined.combined_risk_level == expected_level
    assert combined.recommended_action == expected_action
    assert AI_RESTRICTION_ESCALATED in combined.reason_codes
    assert combined.combined_risk_score == ai_score
    assert combined.corroboration_bonus == 0


@pytest.mark.parametrize(
    "det_kwargs",
    [
        dict(level="CRITICAL", score=100, duplicate_status="EXACT_DUPLICATE"),
        dict(level="HIGH", score=50, verification_status="FAILED", action="BLOCK"),
        dict(level="HIGH", score=55, match_status="MISMATCH", action="BLOCK"),
        dict(level="HIGH", score=40, action="BLOCK"),
    ],
)
def test_deterministic_critical_findings_are_never_downgraded_by_ai(det_kwargs):
    low_ai = make_ai(level="LOW", score=0, action="ALLOW")
    combined = fuse_assessment(make_det(**det_kwargs), low_ai)
    assert combined.recommended_action == ACTION_BLOCK
    assert DETERMINISTIC_BLOCK_PRESERVED in combined.reason_codes
    assert combined.combined_risk_level == det_kwargs["level"]
    assert combined.fraud_policy_context.recommended_action == "BLOCK"
    assert combined.fraud_policy_context.combined_risk_level == det_kwargs["level"]
    assert combined.ai.recommended_action == "ALLOW"  # AI opinion is preserved separately


def test_corroboration_bonus_is_deterministic_and_capped():
    combined = fuse_assessment(make_det(level="MEDIUM", score=30, action="REQUIRE_REVIEW"), make_ai(level="MEDIUM", score=40))
    assert combined.combined_risk_level == "MEDIUM"
    assert combined.corroboration_bonus == CORROBORATION_BONUS == 5
    assert combined.combined_risk_score == 45
    assert DETERMINISTIC_AND_AI_CORROBORATION in combined.reason_codes
    assert combined.recommended_action == ACTION_REVIEW

    capped = fuse_assessment(make_det(level="CRITICAL", score=100, action="BLOCK"), make_ai(level="CRITICAL", score=100))
    assert capped.combined_risk_score == 100
    assert capped.corroboration_bonus == 5
    assert capped.recommended_action == ACTION_BLOCK

    det_high = make_det(level="HIGH", score=70)
    ai_high = make_ai(level="HIGH", score=75)
    assert fuse_assessment(det_high, ai_high).combined_risk_score == 80
    # No bonus when either side is LOW.
    assert fuse_assessment(make_det(level="LOW", score=0), make_ai(level="HIGH", score=75)).corroboration_bonus == 0


def test_indeterminate_and_unavailable_ai_are_fail_safe():
    det = make_det(level="LOW", score=0)
    for status, error in ((STATUS_INDETERMINATE, "INSUFFICIENT_FEATURE_COVERAGE"), (STATUS_MODEL_UNAVAILABLE, "MODEL_UNAVAILABLE")):
        ai = make_ai(status=status, error_code=error)
        combined = fuse_assessment(det, ai)
        assert combined.combined_risk_level == "MEDIUM"
        assert combined.combined_risk_score == 20
        assert combined.recommended_action == ACTION_REVIEW
        assert AI_INDETERMINATE_FAIL_SAFE in combined.reason_codes
        assert combined.corroboration_bonus == 0
        assert combined.fraud_policy_context.status == status
        assert combined.fraud_policy_context.recommended_action == "REQUIRE_REVIEW"
        assert combined.fraud_policy_context.combined_risk_level == "MEDIUM"
        assert combined.fraud_policy_context.ai_risk_level == "UNKNOWN"
        assert combined.fraud_policy_context.ai_risk_score is None

    # Unavailable AI cannot upgrade a deterministic block or downgrade it.
    blocked = fuse_assessment(make_det(level="CRITICAL", score=100, action="BLOCK"), make_ai(status=STATUS_MODEL_UNAVAILABLE))
    assert blocked.recommended_action == ACTION_BLOCK
    assert blocked.combined_risk_level == "CRITICAL"

    # Input validation.
    with pytest.raises(TypeError):
        fuse_assessment("not deterministic", make_ai())
    with pytest.raises(TypeError):
        fuse_assessment(make_det(), "not ai")


def test_combined_payload_can_drop_ai_details_but_keeps_summary():
    combined = fuse_assessment(make_det(level="HIGH", score=60), make_ai(level="HIGH", score=70))
    compact = combined.to_dict(include_ai_details=False)
    assert set(compact["ai_risk"]) == {
        "status", "prediction", "risk_score", "risk_level", "recommended_action", "reasons",
        "explanation", "model_version", "feature_schema_version", "model_artifact_hash",
        "assessed_at", "score_is_probability", "error_code",
    }
    assert "contributions" not in compact["ai_risk"]
    assert combined.to_dict()["ai_risk"]["contributions"] == []


# ---------------------------------------------------------------------------
# Policy context validation & policy rules
# ---------------------------------------------------------------------------


def test_fraud_policy_context_validation():
    base = dict(status="ASSESSED", ai_risk_level="LOW", ai_risk_score=0, combined_risk_level="LOW", recommended_action="ALLOW")
    assert FraudPolicyContext(**base).reason_codes == ()
    assert FraudPolicyContext(**base, reason_codes=["B", "A", "B"]).reason_codes == ("A", "B")
    for bad in (
        dict(base, status="UNKNOWN_STATUS"),
        dict(base, ai_risk_level="EXTREME"),
        dict(base, ai_risk_score=-1),
        dict(base, ai_risk_score=101),
        dict(base, ai_risk_score=True),
        dict(base, ai_risk_score=1.5),
        dict(base, combined_risk_level="NONE"),
        dict(base, recommended_action="PROCEED"),
        dict(base, reason_codes="AMOUNT"),
        dict(base, reason_codes=(1, 2)),
        dict(base, ai_risk_level="UNKNOWN"),  # ASSESSED must have concrete level
        dict(base, status="INDETERMINATE", ai_risk_level="UNKNOWN", ai_risk_score=None, combined_risk_level="MEDIUM", recommended_action="ALLOW"),
        dict(base, status="MODEL_UNAVAILABLE", ai_risk_level="UNKNOWN", ai_risk_score=None, combined_risk_level="MEDIUM", recommended_action="ALLOW"),
    ):
        with pytest.raises(PolicyError) as exc:
            FraudPolicyContext(**bad)
        assert exc.value.code == "invalid_context"
    with pytest.raises(PolicyError):
        EvaluationContext(fraud="not a context")  # type: ignore[arg-type]
    # Non-assessed context with REQUIRE_REVIEW is valid, with optional score.
    review = FraudPolicyContext(status="INDETERMINATE", ai_risk_level="UNKNOWN", ai_risk_score=None, combined_risk_level="MEDIUM", recommended_action="REQUIRE_REVIEW", reason_codes=("INSUFFICIENT_FEATURE_COVERAGE",))
    assert review.reason_codes == ("INSUFFICIENT_FEATURE_COVERAGE",)


def test_low_fraud_context_follows_treasury_rules():
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    baseline = evaluate_policy(make_intent(), None, policy, NOW + 1)
    decision = eval_fraud(make_fraud_ctx(), policy=policy)
    assert decision.decision == baseline.decision == DECISION_ALLOW
    assert decision.required_approvals == 0
    assert FRAUD_AI_LOW_RISK in decision.reason_codes
    assert not any(code.startswith("FRAUD_AI_") and code != FRAUD_AI_LOW_RISK for code in decision.reason_codes)
    assert decision.decision_id != baseline.decision_id


def test_fraud_medium_high_review_and_critical_rules():
    medium = eval_fraud(make_fraud_ctx(ai_level="MEDIUM", ai_score=40, combined="MEDIUM", action="REQUIRE_REVIEW", reasons=("AMOUNT_DEVIATION",)))
    assert medium.decision == DECISION_REQUIRE_APPROVAL and medium.required_approvals == 1
    assert {FRAUD_AI_MEDIUM_RISK, FRAUD_AI_REVIEW_REQUIRED, APPROVAL_REQUIRED} <= set(medium.reason_codes)

    high = eval_fraud(make_fraud_ctx(ai_level="HIGH", ai_score=70, combined="HIGH", action="REQUIRE_APPROVAL"))
    assert high.decision == DECISION_REQUIRE_APPROVAL and high.required_approvals == 2
    assert {FRAUD_AI_HIGH_RISK, APPROVAL_REQUIRED} <= set(high.reason_codes)
    assert FRAUD_AI_REVIEW_REQUIRED not in high.reason_codes

    critical = eval_fraud(make_fraud_ctx(ai_level="CRITICAL", ai_score=95, combined="CRITICAL", action="BLOCK"))
    assert critical.decision == DECISION_BLOCK and critical.required_approvals == 0
    assert FRAUD_AI_BLOCK in critical.reason_codes

    # A BLOCK recommendation blocks even if combined level claims HIGH.
    explicit_block = eval_fraud(make_fraud_ctx(ai_level="HIGH", ai_score=70, combined="HIGH", action="BLOCK"))
    assert explicit_block.decision == DECISION_BLOCK and FRAUD_AI_BLOCK in explicit_block.reason_codes

    # Review-level AI action alone adds one approval even with LOW combined level.
    review_low = eval_fraud(make_fraud_ctx(ai_level="LOW", ai_score=5, combined="LOW", action="REQUIRE_REVIEW"))
    assert review_low.decision == DECISION_REQUIRE_APPROVAL and review_low.required_approvals == 1
    assert FRAUD_AI_REVIEW_REQUIRED in review_low.reason_codes and FRAUD_AI_LOW_RISK in review_low.reason_codes


def test_indeterminate_and_missing_model_fail_safe_in_policy():
    for status, expected_reason in (
        ("INDETERMINATE", FRAUD_AI_INDETERMINATE),
        ("MODEL_UNAVAILABLE", FRAUD_AI_MODEL_UNAVAILABLE),
        ("INVALID_FEATURES", FRAUD_AI_INDETERMINATE),
        ("INCOMPATIBLE_SCHEMA", FRAUD_AI_INDETERMINATE),
    ):
        context = make_fraud_ctx(status=status, combined="MEDIUM", action="REQUIRE_REVIEW", reasons=("INSUFFICIENT_FEATURE_COVERAGE",))
        decision = eval_fraud(context)
        assert decision.decision == DECISION_REQUIRE_APPROVAL
        assert decision.required_approvals == 1
        assert expected_reason in decision.reason_codes
        assert FRAUD_AI_REVIEW_REQUIRED in decision.reason_codes
        assert FRAUD_AI_LOW_RISK not in decision.reason_codes


def test_low_ai_cannot_override_explicit_treasury_blocks():
    # Transparent recipient: policy block remains even with a clean AI result.
    transparent = make_transparent_testnet_address(bytes(range(20)))
    policy = TreasuryPolicy()
    intent = make_intent(recipient=transparent, invoice_id="INV-FRAUD-TRANSPARENT-1")
    plain = evaluate_policy(intent, None, policy, NOW + 1)
    assert plain.decision == DECISION_BLOCK and TRANSPARENT_RECIPIENT_NOT_ALLOWED in plain.reason_codes
    with_ai = eval_fraud(make_fraud_ctx(), intent=intent, policy=policy)
    assert with_ai.decision == DECISION_BLOCK
    assert TRANSPARENT_RECIPIENT_NOT_ALLOWED in with_ai.reason_codes
    assert FRAUD_AI_LOW_RISK in with_ai.reason_codes

    # Amount above maximum stays blocked.
    big_intent = make_intent(amount=11 * TAZ, invoice_id="INV-FRAUD-BIG-1")
    policy2 = TreasuryPolicy(max_amount_zatoshis=10 * TAZ)
    with_big_ai = eval_fraud(make_fraud_ctx(), intent=big_intent, policy=policy2)
    assert with_big_ai.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in with_big_ai.reason_codes

    # Duplicate invoice ledger fact derived by the store remains blocking.
    dup_ctx = EvaluationContext(duplicate_invoice_intent_id="pi_previous", fraud=make_fraud_ctx().fraud)
    duplicate = evaluate_policy(make_intent(invoice_id="INV-FRAUD-DUP-1"), dup_ctx, policy, NOW + 1)
    assert duplicate.decision == DECISION_BLOCK and DUPLICATE_INVOICE in duplicate.reason_codes
    assert FRAUD_AI_LOW_RISK in duplicate.reason_codes

    # Deterministic invoice failure plus low AI stays blocked.
    invoice_failed = InvoicePolicyContext(risk_level="HIGH", risk_score=50, verification_passed=False, reason_codes=("MISSING_REQUIRED_FIELD",))
    combined_ctx = EvaluationContext(invoice=invoice_failed, fraud=make_fraud_ctx().fraud)
    both = evaluate_policy(make_intent(invoice_id="INV-FRAUD-VERIFY-1"), combined_ctx, policy, NOW + 1)
    assert both.decision == DECISION_BLOCK
    assert INVOICE_VERIFICATION_FAILED in both.reason_codes
    assert FRAUD_AI_LOW_RISK in both.reason_codes


def test_invoice_and_fraud_extra_approvals_combine_with_max_not_sum():
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))

    def invoice_ctx(level, score):
        return InvoicePolicyContext(risk_level=level, risk_score=score, verification_passed=True)

    high_invoice = invoice_ctx("HIGH", 60)
    high_fraud = FraudPolicyContext(status="ASSESSED", ai_risk_level="HIGH", ai_risk_score=70, combined_risk_level="HIGH", recommended_action="REQUIRE_APPROVAL")
    decision = evaluate_policy(make_intent(), EvaluationContext(invoice=high_invoice, fraud=high_fraud), policy, NOW + 1)
    assert decision.decision == DECISION_REQUIRE_APPROVAL
    assert decision.required_approvals == 2  # max(2, 2), not 4
    assert {INVOICE_HIGH_RISK, FRAUD_AI_HIGH_RISK} <= set(decision.reason_codes)

    medium_invoice = invoice_ctx("MEDIUM", 30)
    decision2 = evaluate_policy(make_intent(), EvaluationContext(invoice=medium_invoice, fraud=high_fraud), policy, NOW + 1)
    assert decision2.required_approvals == 2  # max(1, 2)
    assert {INVOICE_MEDIUM_RISK, FRAUD_AI_HIGH_RISK} <= set(decision2.reason_codes)

    medium_fraud = FraudPolicyContext(status="ASSESSED", ai_risk_level="MEDIUM", ai_risk_score=40, combined_risk_level="MEDIUM", recommended_action="REQUIRE_REVIEW")
    decision3 = evaluate_policy(make_intent(), EvaluationContext(invoice=high_invoice, fraud=medium_fraud), policy, NOW + 1)
    assert decision3.required_approvals == 2  # max(2, 1)
    decision4 = evaluate_policy(make_intent(), EvaluationContext(invoice=medium_invoice, fraud=medium_fraud), policy, NOW + 1)
    assert decision4.required_approvals == 1  # max(1, 1)
    low_fraud = FraudPolicyContext(status="ASSESSED", ai_risk_level="LOW", ai_risk_score=0, combined_risk_level="LOW", recommended_action="ALLOW")
    decision5 = evaluate_policy(make_intent(), EvaluationContext(invoice=high_invoice, fraud=low_fraud), policy, NOW + 1)
    assert decision5.required_approvals == 2  # AI low never lowers invoice requirement


def test_invoice_extra_approvals_cannot_exceed_capacity_with_ai():
    # First-time untrusted recipient at 20,000 zats: tier 1 + new recipient 1 = 2.
    policy = TreasuryPolicy()
    intent = make_intent()
    plain = evaluate_policy(intent, None, policy, NOW + 1)
    assert plain.decision == DECISION_REQUIRE_APPROVAL and plain.required_approvals == 2
    high = make_fraud_ctx(ai_level="HIGH", ai_score=70, combined="HIGH", action="REQUIRE_APPROVAL")
    with_ai = eval_fraud(high, intent=intent, policy=policy)
    assert with_ai.decision == DECISION_BLOCK
    assert APPROVAL_CAPACITY_EXCEEDED in with_ai.reason_codes and FRAUD_AI_HIGH_RISK in with_ai.reason_codes
    medium = make_fraud_ctx(ai_level="MEDIUM", ai_score=40, combined="MEDIUM", action="REQUIRE_REVIEW")
    with_medium = eval_fraud(medium, intent=intent, policy=policy)
    assert with_medium.decision == DECISION_REQUIRE_APPROVAL
    assert with_medium.required_approvals == 3
    assert APPROVAL_CAPACITY_EXCEEDED not in with_medium.reason_codes


# ---------------------------------------------------------------------------
# PolicyEngine / approvals / orchestrator
# ---------------------------------------------------------------------------


def test_policy_engine_accepts_invoice_and_fraud_context_only(tmp_path):
    store = PolicyStore(tmp_path / "policy.sqlite3")
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store, clock=lambda: NOW + 1)
    low = make_fraud_ctx().fraud

    for bad_context in (
        EvaluationContext(daily_spent_zatoshis=99, fraud=low),
        EvaluationContext(recipient_prior_payments=3, fraud=low),
        "not-a-context",
    ):
        with pytest.raises(PolicyError) as exc:
            engine.evaluate(make_intent(invoice_id="INV-ENGINE-REJECT-1"), context=bad_context, now=NOW + 1)  # type: ignore[arg-type]
        assert exc.value.code in ("external_context_not_allowed", "invalid_context")

    allowed = engine.evaluate(make_intent(invoice_id="INV-ENGINE-LOW-1"), context=make_fraud_ctx(), now=NOW + 1)
    assert allowed.decision == DECISION_ALLOW and FRAUD_AI_LOW_RISK in allowed.reason_codes
    assert store.get_decision(allowed.decision_id).to_dict() == allowed.to_dict()
    reservation = store.get_reservation(allowed.decision_id)
    assert reservation is not None and reservation["status"] == "reserved"

    high_intent = make_intent(invoice_id="INV-ENGINE-HIGH-1")
    high_context = make_fraud_ctx(ai_level="HIGH", ai_score=70, combined="HIGH", action="REQUIRE_APPROVAL")
    high = engine.evaluate(high_intent, context=high_context, now=NOW + 1)
    assert high.decision == DECISION_REQUIRE_APPROVAL and high.required_approvals == 2
    assert FRAUD_AI_HIGH_RISK in high.reason_codes
    assert store.get_reservation(high.decision_id) is not None
    again = engine.evaluate(high_intent, context=high_context, now=NOW + 1)
    assert again.decision_id == high.decision_id

    blocked = engine.evaluate(
        make_intent(invoice_id="INV-ENGINE-INDET-1"),
        context=make_fraud_ctx(status="INDETERMINATE", combined="MEDIUM", action="REQUIRE_REVIEW"),
        now=NOW + 1,
    )
    assert blocked.decision == DECISION_REQUIRE_APPROVAL and blocked.required_approvals == 1
    assert {FRAUD_AI_INDETERMINATE, FRAUD_AI_REVIEW_REQUIRED} <= set(blocked.reason_codes)
    assert store.get_reservation(blocked.decision_id) is not None

    critical = engine.evaluate(
        make_intent(invoice_id="INV-ENGINE-CRIT-1"),
        context=make_fraud_ctx(ai_level="CRITICAL", ai_score=95, combined="CRITICAL", action="BLOCK"),
        now=NOW + 1,
    )
    assert critical.decision == DECISION_BLOCK and FRAUD_AI_BLOCK in critical.reason_codes
    assert store.get_reservation(critical.decision_id) is None

    unavailable = engine.evaluate(
        make_intent(invoice_id="INV-ENGINE-UNAVAIL-1"),
        context=make_fraud_ctx(status="MODEL_UNAVAILABLE", combined="MEDIUM", action="REQUIRE_REVIEW"),
        now=NOW + 1,
    )
    assert unavailable.decision == DECISION_REQUIRE_APPROVAL and unavailable.required_approvals == 1
    assert FRAUD_AI_MODEL_UNAVAILABLE in unavailable.reason_codes


def test_approvals_v2_bind_to_ai_influenced_decision(tmp_path):
    store = PolicyStore(tmp_path / "policy.sqlite3")
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store, clock=lambda: NOW + 1)
    intent = make_intent(invoice_id="INV-APPROVAL-AI-1")
    decision = engine.evaluate(
        intent,
        context=make_fraud_ctx(ai_level="HIGH", ai_score=72, combined="HIGH", action="REQUIRE_APPROVAL"),
        now=NOW + 1,
    )
    assert decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 2
    approvals = [
        create_approval(intent, TREASURY, "treasury", decided_at=NOW + 1, expires_at=NOW + 901, now=NOW + 1, decision=decision),
        create_approval(intent, COMPLIANCE_KEY, "compliance", decided_at=NOW + 1, expires_at=NOW + 901, now=NOW + 1, decision=decision),
    ]
    result = evaluate_approvals(intent, approvals, decision=decision, now=NOW + 2)
    assert result.valid is True and result.code == "ok"
    assert evaluate_approvals(intent, approvals[:1], decision=decision, now=NOW + 2).valid is False

    # An approval bound to an AI-elevated decision is not valid for a different decision
    # (e.g. after a re-assessment with another context).
    other_intent = make_intent(invoice_id="INV-APPROVAL-AI-2")
    other_decision = engine.evaluate(other_intent, context=make_fraud_ctx(), now=NOW + 1)
    assert other_decision.decision == DECISION_ALLOW
    wrong = evaluate_approvals(intent, approvals, decision=other_decision, now=NOW + 2)
    assert wrong.valid is False


def test_decision_identity_is_deterministic_and_context_sensitive():
    intent = make_intent()
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    low_ctx = make_fraud_ctx()
    first = evaluate_policy(intent, low_ctx, policy, NOW + 1)
    second = evaluate_policy(intent, low_ctx, policy, NOW + 1)
    assert first.decision_id == second.decision_id and first.to_dict() == second.to_dict()
    high = evaluate_policy(intent, make_fraud_ctx(ai_level="HIGH", ai_score=70, combined="HIGH", action="REQUIRE_APPROVAL"), policy, NOW + 1)
    assert high.decision_id != first.decision_id
    assert high.decision == DECISION_REQUIRE_APPROVAL


def test_payment_orchestrator_passes_fraud_context_through(tmp_path):
    store_db = tmp_path / "state.sqlite3"
    policy_store = PolicyStore(store_db)
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    policy_store.add_policy(policy, now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
    payment_store = PaymentStore(store_db)
    orchestrator = PaymentOrchestrator(object(), payment_store, policy_engine=engine, clock=lambda: NOW + 1)

    intent = make_intent(invoice_id="INV-ORCH-AI-1")
    before = copy.deepcopy(intent)
    low = make_fraud_ctx().fraud
    allowed = orchestrator.evaluate_policy(intent, fraud_context=low, now=NOW + 1)
    assert allowed.decision == DECISION_ALLOW and FRAUD_AI_LOW_RISK in allowed.reason_codes
    assert intent == before
    assert orchestrator.evaluate_policy(intent, fraud_context=low, now=NOW + 1).decision_id == allowed.decision_id

    high = FraudPolicyContext(status="ASSESSED", ai_risk_level="HIGH", ai_risk_score=70, combined_risk_level="HIGH", recommended_action="REQUIRE_APPROVAL")
    blocked_or_high = orchestrator.evaluate_policy(make_intent(invoice_id="INV-ORCH-AI-2"), fraud_context=high, now=NOW + 1)
    assert blocked_or_high.decision == DECISION_REQUIRE_APPROVAL and blocked_or_high.required_approvals == 2
    assert FRAUD_AI_HIGH_RISK in blocked_or_high.reason_codes

    plain = orchestrator.evaluate_policy(make_intent(invoice_id="INV-ORCH-PLAIN-1"), now=NOW + 1)
    assert plain.decision == DECISION_ALLOW
    assert not any(code.startswith("FRAUD_AI_") for code in plain.reason_codes)

    unavailable = FraudPolicyContext(status="MODEL_UNAVAILABLE", ai_risk_level="UNKNOWN", ai_risk_score=None, combined_risk_level="MEDIUM", recommended_action="REQUIRE_REVIEW")
    fail_safe = orchestrator.evaluate_policy(make_intent(invoice_id="INV-ORCH-AI-3"), fraud_context=unavailable, now=NOW + 1)
    assert fail_safe.decision == DECISION_REQUIRE_APPROVAL and fail_safe.required_approvals == 1
    assert FRAUD_AI_MODEL_UNAVAILABLE in fail_safe.reason_codes


# ---------------------------------------------------------------------------
# End-to-end with Milestone 004 invoice pipeline and the real saved model
# ---------------------------------------------------------------------------


def baseline_history():
    amounts = [21_000, 23_000, 22_000, 24_500, 21_500, 23_500]
    dates = ["2026-11-20", "2026-11-28", "2026-12-06", "2026-12-14", "2026-12-22", "2026-12-30"]
    return tuple(
        HistoricalInvoice(f"INV-2026-{i:05d}", amount, "ZEC", date, RECIPIENT, line_item_count=1)
        for i, (amount, date) in enumerate(zip(amounts, dates), start=1)
    )


def test_end_to_end_normal_invoice_ai_and_policy(tmp_path):
    service = InvoiceIntelligence(tmp_path / "invoices.sqlite3", clock=lambda: NOW)
    intent = make_intent(invoice_id="INV-2027-00001")
    document = ingest_bytes(signed_json_bytes(invoice_id="INV-2027-00001"), "invoice.json")
    processed = service.process_document(
        document, now=NOW, match_intent=intent, risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",))
    )
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    combined = intelligence.assess_invoice(
        processed.invoice,
        verification=processed.verification,
        duplicates=processed.duplicates,
        match=processed.match,
        history=baseline_history(),
        trusted_issuer=True,
        deterministic_risk=processed.risk,
        now=NOW,
    )
    assert combined.ai.status == "ASSESSED"
    assert combined.ai.model_version == "fraud-gbt-v1"
    assert combined.ai.risk_level == "LOW"
    assert combined.deterministic.risk_level == "LOW"
    assert combined.combined_risk_level == "LOW"
    assert combined.recommended_action == ACTION_ALLOW
    assert combined.invoice_policy_context.risk_level == "LOW"
    assert combined.fraud_policy_context.combined_risk_level == "LOW"

    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    baseline = evaluate_policy(intent, EvaluationContext(invoice=combined.invoice_policy_context), policy, NOW + 1)
    with_ai = evaluate_policy(
        intent,
        EvaluationContext(invoice=combined.invoice_policy_context, fraud=combined.fraud_policy_context),
        policy,
        NOW + 1,
    )
    assert baseline.decision == with_ai.decision == DECISION_ALLOW
    assert with_ai.required_approvals == 0
    assert FRAUD_AI_LOW_RISK in with_ai.reason_codes
    assert POLICY_ALLOWED in baseline.reason_codes and TRUSTED_RECIPIENT in baseline.reason_codes

    # Persist the assessment without raw invoice content.
    fraud_store = FraudStore(tmp_path / "fraud.sqlite3")
    record = persist_assessment(fraud_store, combined, invoice_record_id=processed.record_id, intent_id=intent["intent_id"], created_at=NOW)
    assert record["assessment_id"].startswith("fa_")
    assert record["model_version"] == "fraud-gbt-v1"
    assert record["combined_risk_level"] == "LOW"
    assert record["invoice_record_id"] == processed.record_id and record["intent_id"] == intent["intent_id"]
    assert fraud_store.count() == 1
    raw = (tmp_path / "fraud.sqlite3").read_bytes()
    assert b"Milestone 004 demo" not in raw  # raw invoice description is not copied into the fraud store


def test_end_to_end_no_history_is_indeterminate_and_policy_requires_review(tmp_path):
    service = InvoiceIntelligence(tmp_path / "invoices.sqlite3", clock=lambda: NOW)
    processed = service.process_document(json_document(), now=NOW)
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    combined = intelligence.assess_invoice(
        processed.invoice,
        verification=processed.verification,
        duplicates=processed.duplicates,
        match=processed.match,
        history=(),
        trusted_issuer=None,
        deterministic_risk=processed.risk,
        now=NOW,
    )
    assert combined.deterministic.risk_level == "LOW"
    assert combined.ai.status == "INDETERMINATE"
    assert combined.ai.recommended_action == "REQUIRE_REVIEW"
    assert combined.combined_risk_level == "MEDIUM"
    assert combined.combined_risk_score == 20
    assert combined.recommended_action == ACTION_REVIEW
    assert AI_INDETERMINATE_FAIL_SAFE in combined.reason_codes
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    intent = make_intent(invoice_id="INV-2027-001")
    baseline = evaluate_policy(intent, EvaluationContext(invoice=combined.invoice_policy_context), policy, NOW + 1)
    with_ai = evaluate_policy(
        intent,
        EvaluationContext(invoice=combined.invoice_policy_context, fraud=combined.fraud_policy_context),
        policy,
        NOW + 1,
    )
    assert baseline.decision == DECISION_ALLOW
    assert with_ai.decision == DECISION_REQUIRE_APPROVAL and with_ai.required_approvals == 1
    assert {FRAUD_AI_INDETERMINATE, FRAUD_AI_MEDIUM_RISK, FRAUD_AI_REVIEW_REQUIRED} <= set(with_ai.reason_codes)


def test_end_to_end_recipient_change_escalates_policy(tmp_path):
    payload = make_payload(
        invoice_id="INV-2027-AI-001",
        issuer_name="Acme Ltd",
        amount="0.0006",
        subtotal="0.00054",
        tax="0.00006",
        line_items=[{"description": "Expedited service", "amount": "0.00054"}],
        payment_destination=OTHER_RECIPIENT,
        description="Fraud integration recipient change",
    )
    signed = sign_json_invoice(payload, ISSUER)
    intent = make_intent(
        invoice_id="INV-2027-AI-001", recipient=OTHER_RECIPIENT, amount=60_000, purpose="Fraud integration recipient change"
    )
    service = InvoiceIntelligence(tmp_path / "invoices.sqlite3", clock=lambda: NOW)
    processed = service.process_document(
        ingest_bytes(json.dumps(signed).encode("utf-8"), "invoice.json"),
        now=NOW,
        match_intent=intent,
        risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",)),
    )
    assert processed.verification.valid is True and processed.match.outcome == "MATCH"
    assert processed.risk.risk_level == "LOW"  # deterministic checks alone consider it low risk
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    combined = intelligence.assess_invoice(
        processed.invoice,
        verification=processed.verification,
        duplicates=processed.duplicates,
        match=processed.match,
        history=baseline_history(),
        trusted_issuer=True,
        deterministic_risk=processed.risk,
        now=NOW,
    )
    assert combined.ai.status == "ASSESSED"
    assert combined.ai.risk_level in ("HIGH", "CRITICAL")
    assert "UNEXPECTED_RECIPIENT_CHANGE" in combined.ai.reasons
    assert combined.combined_risk_level in ("HIGH", "CRITICAL")
    assert combined.recommended_action in (ACTION_APPROVAL, ACTION_BLOCK)
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT, OTHER_RECIPIENT))
    baseline = evaluate_policy(intent, EvaluationContext(invoice=combined.invoice_policy_context), policy, NOW + 1)
    with_ai = evaluate_policy(
        intent,
        EvaluationContext(invoice=combined.invoice_policy_context, fraud=combined.fraud_policy_context),
        policy,
        NOW + 1,
    )
    assert baseline.decision == DECISION_ALLOW
    assert with_ai.decision in (DECISION_REQUIRE_APPROVAL, DECISION_BLOCK)
    if with_ai.decision == DECISION_REQUIRE_APPROVAL:
        assert with_ai.required_approvals == 2 and FRAUD_AI_HIGH_RISK in with_ai.reason_codes
    else:
        assert FRAUD_AI_BLOCK in with_ai.reason_codes


def test_end_to_end_unavailable_model_never_allows(tmp_path):
    service = InvoiceIntelligence(tmp_path / "invoices.sqlite3", clock=lambda: NOW)
    processed = service.process_document(json_document(), now=NOW, risk_context=RiskContext(trusted_issuer_names=("Acme Ltd",)))
    intelligence = FraudIntelligence(model_dir=tmp_path / "missing-model", clock=lambda: NOW)
    assert intelligence.model_available is False
    combined = intelligence.assess_invoice(
        processed.invoice,
        verification=processed.verification,
        duplicates=processed.duplicates,
        match=processed.match,
        history=baseline_history(),
        trusted_issuer=True,
        deterministic_risk=processed.risk,
        now=NOW,
    )
    assert combined.deterministic.risk_level == "LOW"
    assert combined.ai.status == "MODEL_UNAVAILABLE"
    assert combined.ai.recommended_action == "REQUIRE_REVIEW"
    assert combined.combined_risk_level == "MEDIUM"
    assert combined.recommended_action == ACTION_REVIEW
    assert combined.fraud_policy_context.status == "MODEL_UNAVAILABLE"
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    intent = make_intent(invoice_id="INV-2027-001")
    decision = evaluate_policy(
        intent,
        EvaluationContext(invoice=combined.invoice_policy_context, fraud=combined.fraud_policy_context),
        policy,
        NOW + 1,
    )
    assert decision.decision == DECISION_REQUIRE_APPROVAL
    assert decision.required_approvals == 1
    assert FRAUD_AI_MODEL_UNAVAILABLE in decision.reason_codes
    assert DECISION_ALLOW != decision.decision


def test_assess_invoice_argument_validation():
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR)
    with pytest.raises(TypeError):
        intelligence.assess_invoice("not invoice", verification=None, duplicates=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        intelligence._now(-1)  # type: ignore[attr-defined]
