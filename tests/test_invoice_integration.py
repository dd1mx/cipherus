from __future__ import annotations

import copy

import pytest

from cipherus.address import make_transparent_testnet_address
from cipherus.approvals import create_approval, evaluate_approvals
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.invoice_risk import RiskContext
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
    INVOICE_AMOUNT_MISMATCH,
    INVOICE_CONFLICTING_INSTRUCTIONS,
    INVOICE_CURRENCY_MISMATCH,
    INVOICE_EXACT_DUPLICATE,
    INVOICE_HIGH_RISK,
    INVOICE_ID_MISMATCH,
    INVOICE_LIKELY_DUPLICATE,
    INVOICE_LOW_RISK,
    INVOICE_MATCH_REQUIRES_REVIEW,
    INVOICE_MEDIUM_RISK,
    INVOICE_MISMATCH,
    INVOICE_NETWORK_MISMATCH,
    INVOICE_POSSIBLE_DUPLICATE,
    INVOICE_PURPOSE_MISMATCH,
    INVOICE_RECIPIENT_MISMATCH,
    INVOICE_RISK_CRITICAL,
    INVOICE_VERIFICATION_FAILED,
    POLICY_ALLOWED,
    TRANSPARENT_RECIPIENT_NOT_ALLOWED,
    TRUSTED_RECIPIENT,
    EvaluationContext,
    InvoicePolicyContext,
    PolicyError,
    TreasuryPolicy,
)
from cipherus.policy import PolicyEngine, evaluate_policy
from cipherus.policy_store import PolicyStore
from invoice_fixtures import (
    NOW,
    RECIPIENT,
    TREASURY,
    json_document,
    make_intent,
    signed_json_bytes,
)

TAZ = 100_000_000


def ctx(
    *,
    level="LOW",
    score=0,
    verification=True,
    reasons=(),
    duplicate="NO_DUPLICATE",
    match="NOT_CHECKED",
):
    return EvaluationContext(
        invoice=InvoicePolicyContext(
            risk_level=level,
            risk_score=score,
            verification_passed=verification,
            reason_codes=tuple(reasons),
            duplicate_outcome=duplicate,
            match_outcome=match,
        )
    )


def eval_with(context, *, intent=None, policy=None, now=NOW + 1):
    policy = policy or TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    return evaluate_policy(intent or make_intent(), context, policy, now)


def test_policy_hash_is_unchanged_for_existing_persisted_policies():
    assert TreasuryPolicy().policy_hash == "07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687"


def test_without_invoice_context_treasury_behaviour_is_unchanged():
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    plain = evaluate_policy(make_intent(), None, policy, NOW + 1)
    assert plain.decision == DECISION_ALLOW
    assert plain.required_approvals == 0
    assert TRUSTED_RECIPIENT in plain.reason_codes and POLICY_ALLOWED in plain.reason_codes
    assert not any(code.startswith("INVOICE_") for code in plain.reason_codes)


def test_low_risk_invoice_follows_existing_treasury_rules():
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    baseline = evaluate_policy(make_intent(), None, policy, NOW + 1)
    decision = eval_with(ctx(level="LOW", score=0), policy=policy)
    assert decision.decision == baseline.decision == DECISION_ALLOW
    assert decision.required_approvals == baseline.required_approvals == 0
    assert INVOICE_LOW_RISK in decision.reason_codes
    assert decision.decision_id != baseline.decision_id  # context is part of the decision hash


def test_medium_and_high_risk_add_approval_requirements():
    medium = eval_with(ctx(level="MEDIUM", score=30))
    assert medium.decision == DECISION_REQUIRE_APPROVAL
    assert medium.required_approvals == 1
    assert {INVOICE_MEDIUM_RISK, APPROVAL_REQUIRED} <= set(medium.reason_codes)

    high = eval_with(ctx(level="HIGH", score=60))
    assert high.decision == DECISION_REQUIRE_APPROVAL
    assert high.required_approvals == 2
    assert {INVOICE_HIGH_RISK, APPROVAL_REQUIRED} <= set(high.reason_codes)


def test_risk_score_cannot_lower_approvals_or_override_blocks():
    # A low score with a critical level still triggers the level rule.
    critical_low_score = eval_with(ctx(level="CRITICAL", score=1))
    assert critical_low_score.decision == DECISION_BLOCK
    assert INVOICE_RISK_CRITICAL in critical_low_score.reason_codes
    # A zero score / LOW level / passed verification cannot override an exact duplicate.
    duplicate = eval_with(ctx(level="LOW", score=0, verification=True, duplicate="EXACT_DUPLICATE"))
    assert duplicate.decision == DECISION_BLOCK
    assert INVOICE_EXACT_DUPLICATE in duplicate.reason_codes
    # A zero score / LOW level cannot override a failed verification.
    failed = eval_with(ctx(level="LOW", score=0, verification=False, reasons=("MISSING_REQUIRED_FIELD",)))
    assert failed.decision == DECISION_BLOCK
    assert INVOICE_VERIFICATION_FAILED in failed.reason_codes
    # Nor an intent mismatch.
    mismatch = eval_with(ctx(level="LOW", score=0, match="MISMATCH", reasons=("AMOUNT_MISMATCH",)))
    assert mismatch.decision == DECISION_BLOCK
    assert INVOICE_MISMATCH in mismatch.reason_codes
    # High risk alone still never blocks a trusted recipient with enough approval capacity.
    high = eval_with(ctx(level="HIGH", score=60))
    assert high.decision == DECISION_REQUIRE_APPROVAL


def test_likely_and_possible_duplicates_require_extra_approvals():
    likely = eval_with(ctx(level="LOW", score=0, duplicate="LIKELY_DUPLICATE"))
    assert likely.decision == DECISION_REQUIRE_APPROVAL
    assert likely.required_approvals == 2
    assert INVOICE_LIKELY_DUPLICATE in likely.reason_codes

    possible = eval_with(ctx(level="LOW", score=0, duplicate="POSSIBLE_DUPLICATE"))
    assert possible.decision == DECISION_REQUIRE_APPROVAL
    assert possible.required_approvals == 1
    assert INVOICE_POSSIBLE_DUPLICATE in possible.reason_codes

    # Extra approvals combine as a maximum, never by stacking every finding.
    stacked = eval_with(
        ctx(level="HIGH", score=60, duplicate="LIKELY_DUPLICATE", match="INCOMPLETE", reasons=("MISSING_AMOUNT",))
    )
    assert stacked.decision == DECISION_REQUIRE_APPROVAL
    assert stacked.required_approvals == 2
    assert {INVOICE_HIGH_RISK, INVOICE_LIKELY_DUPLICATE, INVOICE_MATCH_REQUIRES_REVIEW} <= set(stacked.reason_codes)


@pytest.mark.parametrize("outcome", ["INCOMPLETE", "REQUIRES_REVIEW"])
def test_incomplete_or_review_matching_adds_one_approval(outcome):
    decision = eval_with(ctx(level="LOW", score=0, match=outcome, reasons=("MISSING_AMOUNT",)))
    assert decision.decision == DECISION_REQUIRE_APPROVAL
    assert decision.required_approvals == 1
    assert INVOICE_MATCH_REQUIRES_REVIEW in decision.reason_codes
    assert INVOICE_MISMATCH not in decision.reason_codes


def test_match_mismatch_reason_codes_are_mapped_into_policy_reasons():
    reasons = (
        "RECIPIENT_MISMATCH",
        "AMOUNT_MISMATCH",
        "NETWORK_MISMATCH",
        "CURRENCY_MISMATCH",
        "INVOICE_ID_MISMATCH",
        "PURPOSE_MISMATCH",
    )
    decision = eval_with(ctx(level="HIGH", score=70, match="MISMATCH", reasons=reasons))
    assert decision.decision == DECISION_BLOCK
    assert {
        INVOICE_MISMATCH,
        INVOICE_RECIPIENT_MISMATCH,
        INVOICE_AMOUNT_MISMATCH,
        INVOICE_NETWORK_MISMATCH,
        INVOICE_CURRENCY_MISMATCH,
        INVOICE_ID_MISMATCH,
        INVOICE_PURPOSE_MISMATCH,
    } <= set(decision.reason_codes)

    # Conflicting payment instructions block even if the match outcome were reported as MATCH.
    conflicting = eval_with(
        ctx(level="LOW", score=0, match="MATCH", reasons=("CONFLICTING_PAYMENT_INSTRUCTIONS",))
    )
    assert conflicting.decision == DECISION_BLOCK
    assert {INVOICE_CONFLICTING_INSTRUCTIONS, INVOICE_MISMATCH} <= set(conflicting.reason_codes)


def test_explicit_treasury_block_wins_over_low_risk_invoice():
    # Transparent recipient is blocked by the default policy regardless of invoice context.
    transparent = make_transparent_testnet_address(bytes(range(20)))
    policy = TreasuryPolicy()
    intent = make_intent(recipient=transparent, invoice_id="INV-TRANSPARENT-1")
    plain = evaluate_policy(intent, None, policy, NOW + 1)
    assert plain.decision == DECISION_BLOCK
    with_invoice = eval_with(ctx(level="LOW", score=0), intent=intent, policy=policy)
    assert with_invoice.decision == DECISION_BLOCK
    assert TRANSPARENT_RECIPIENT_NOT_ALLOWED in with_invoice.reason_codes
    assert INVOICE_LOW_RISK in with_invoice.reason_codes
    assert with_invoice.required_approvals == 0

    # Amount above the transaction maximum stays blocked.
    big = make_intent(amount=11 * TAZ, invoice_id="INV-BIG-1")
    policy2 = TreasuryPolicy(max_amount_zatoshis=10 * TAZ)
    plain_big = evaluate_policy(big, None, policy2, NOW + 1)
    assert plain_big.decision == DECISION_BLOCK and AMOUNT_ABOVE_MAXIMUM in plain_big.reason_codes
    with_invoice_big = eval_with(ctx(level="LOW", score=0), intent=big, policy=policy2)
    assert with_invoice_big.decision == DECISION_BLOCK
    assert AMOUNT_ABOVE_MAXIMUM in with_invoice_big.reason_codes


def test_invoice_extra_approvals_cannot_exceed_allowed_roles_capacity():
    # First-time, untrusted recipient at 20,000 zats: tier 1 + new-recipient 1 = 2 required.
    policy = TreasuryPolicy()
    intent = make_intent()
    plain = evaluate_policy(intent, None, policy, NOW + 1)
    assert plain.decision == DECISION_REQUIRE_APPROVAL and plain.required_approvals == 2
    # HIGH risk adds 2 -> 4 > 3 allowed roles -> fail closed with a block.
    high = eval_with(ctx(level="HIGH", score=60), intent=intent, policy=policy)
    assert high.decision == DECISION_BLOCK
    assert APPROVAL_CAPACITY_EXCEEDED in high.reason_codes
    assert INVOICE_HIGH_RISK in high.reason_codes
    # MEDIUM risk adds 1 -> 3, exactly the capacity of allowed_approval_roles.
    medium = eval_with(ctx(level="MEDIUM", score=30), intent=intent, policy=policy)
    assert medium.decision == DECISION_REQUIRE_APPROVAL
    assert medium.required_approvals == 3
    assert APPROVAL_CAPACITY_EXCEEDED not in medium.reason_codes


def test_invoice_policy_context_validation():
    base = dict(risk_level="LOW", risk_score=0, verification_passed=True)
    for bad in (
        dict(base, risk_level="NONE"),
        dict(base, risk_score=-1),
        dict(base, risk_score=101),
        dict(base, risk_score=True),
        dict(base, risk_score=1.5),
        dict(base, verification_passed=1),
        dict(base, reason_codes="AMOUNT_MISMATCH"),
        dict(base, reason_codes=(1, 2)),
        dict(base, duplicate_outcome="MAYBE"),
        dict(base, match_outcome="UNKNOWN"),
    ):
        with pytest.raises(PolicyError) as exc:
            InvoicePolicyContext(**bad)
        assert exc.value.code == "invalid_context"
    good = InvoicePolicyContext(risk_level="LOW", risk_score=0, verification_passed=True, reason_codes=["B", "A", "B"])
    assert good.reason_codes == ("A", "B")  # normalized, sorted, de-duplicated
    with pytest.raises(PolicyError) as exc:
        EvaluationContext(invoice="not a context")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_context"


def test_policy_engine_accepts_invoice_context_only(tmp_path):
    store = PolicyStore(tmp_path / "policy.sqlite3")
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store, clock=lambda: NOW + 1)

    # Non-invoice caller fields are still rejected (store-derived facts only).
    low = ctx(level="LOW", score=0)
    for bad_context in (
        EvaluationContext(daily_spent_zatoshis=99, invoice=low.invoice),
        EvaluationContext(invoice=low.invoice, recipient_prior_payments=3),
        "not-a-context",
    ):
        with pytest.raises(PolicyError) as exc:
            engine.evaluate(make_intent(invoice_id="INV-REJECT-1"), context=bad_context, now=NOW + 1)  # type: ignore[arg-type]
        assert exc.value.code in ("external_context_not_allowed", "invalid_context")

    allowed = engine.evaluate(make_intent(invoice_id="INV-LOW-1"), context=low, now=NOW + 1)
    assert allowed.decision == DECISION_ALLOW
    assert INVOICE_LOW_RISK in allowed.reason_codes
    assert store.get_decision(allowed.decision_id).to_dict() == allowed.to_dict()
    reservation = store.get_reservation(allowed.decision_id)
    assert reservation is not None and reservation["status"] == "reserved"

    duplicate = engine.evaluate(
        make_intent(invoice_id="INV-DUP-1"), context=ctx(level="LOW", score=0, duplicate="EXACT_DUPLICATE"), now=NOW + 1
    )
    assert duplicate.decision == DECISION_BLOCK
    assert INVOICE_EXACT_DUPLICATE in duplicate.reason_codes
    assert store.get_reservation(duplicate.decision_id) is None

    high_intent = make_intent(invoice_id="INV-HIGH-1")
    high = engine.evaluate(high_intent, context=ctx(level="HIGH", score=60), now=NOW + 1)
    assert high.decision == DECISION_REQUIRE_APPROVAL and high.required_approvals == 2
    assert store.get_decision(high.decision_id).to_dict() == high.to_dict()

    # Re-evaluating the same intent with the same context is idempotent.
    again = engine.evaluate(high_intent, context=ctx(level="HIGH", score=60), now=NOW + 1)
    assert again.decision_id == high.decision_id


def test_approvals_v2_bind_to_invoice_aware_decision(tmp_path):
    store = PolicyStore(tmp_path / "policy.sqlite3")
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    store.add_policy(policy, now=NOW)
    engine = PolicyEngine(store, clock=lambda: NOW + 1)
    intent = make_intent()
    decision = engine.evaluate(intent, context=ctx(level="HIGH", score=60), now=NOW + 1)
    assert decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 2

    compliance_key = IssuerKeyPair.from_private_bytes(bytes([12]) * 32)
    approvals = [
        create_approval(intent, TREASURY, "treasury", decided_at=NOW + 1, expires_at=NOW + 901, now=NOW + 1, decision=decision),
        create_approval(intent, compliance_key, "compliance", decided_at=NOW + 1, expires_at=NOW + 901, now=NOW + 1, decision=decision),
    ]
    result = evaluate_approvals(intent, approvals, decision=decision, now=NOW + 2)
    assert result.valid is True and result.code == "ok"
    # One approval is not enough for the invoice-elevated requirement.
    short = evaluate_approvals(intent, approvals[:1], decision=decision, now=NOW + 2)
    assert short.valid is False


def test_policy_decision_id_is_deterministic_for_invoice_context():
    context = ctx(level="MEDIUM", score=25)
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    intent = make_intent()
    first = evaluate_policy(intent, context, policy, NOW + 1)
    second = evaluate_policy(intent, context, policy, NOW + 1)
    assert first.decision_id == second.decision_id
    assert first.to_dict() == second.to_dict()
    # Different invoice context changes the decision snapshot hash.
    other = evaluate_policy(intent, ctx(level="HIGH", score=60), policy, NOW + 1)
    assert other.decision_id != first.decision_id


def test_payment_orchestrator_passes_invoice_context_through(tmp_path):
    store_db = tmp_path / "state.sqlite3"
    policy_store = PolicyStore(store_db)
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    policy_store.add_policy(policy, now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
    payment_store = PaymentStore(store_db)
    orchestrator = PaymentOrchestrator(object(), payment_store, policy_engine=engine, clock=lambda: NOW + 1)

    intent = make_intent(invoice_id="INV-ALLOW-1")
    before = copy.deepcopy(intent)
    low = InvoicePolicyContext(risk_level="LOW", risk_score=0, verification_passed=True)
    allowed = orchestrator.evaluate_policy(intent, invoice_context=low, now=NOW + 1)
    assert allowed.decision == DECISION_ALLOW
    assert intent == before  # evaluation never mutates the Payment Intent
    assert orchestrator.evaluate_policy(intent, invoice_context=low, now=NOW + 1).decision_id == allowed.decision_id

    exact = InvoicePolicyContext(
        risk_level="LOW",
        risk_score=0,
        verification_passed=True,
        duplicate_outcome="EXACT_DUPLICATE",
    )
    blocked = orchestrator.evaluate_policy(make_intent(invoice_id="INV-EXACT-1"), invoice_context=exact, now=NOW + 1)
    assert blocked.decision == DECISION_BLOCK
    assert INVOICE_EXACT_DUPLICATE in blocked.reason_codes

    # Without invoice context the orchestrator keeps the pre-existing treasury behaviour.
    plain = orchestrator.evaluate_policy(make_intent(invoice_id="INV-PLAIN-1"), now=NOW + 1)
    assert plain.decision == DECISION_ALLOW
    assert not any(code.startswith("INVOICE_") for code in plain.reason_codes)

    empty_orchestrator = PaymentOrchestrator(object(), payment_store, clock=lambda: NOW + 1)
    with pytest.raises(Exception) as exc:
        empty_orchestrator.evaluate_policy(make_intent(invoice_id="INV-EMPTY-1"), invoice_context=low, now=NOW + 1)
    assert getattr(exc.value, "code", None) == "policy_engine_required"


def test_end_to_end_invoice_pipeline_to_policy_decision(tmp_path):
    service = InvoiceIntelligence(tmp_path / "invoices.sqlite3", clock=lambda: NOW)
    policy_store = PolicyStore(tmp_path / "policy.sqlite3")
    policy = TreasuryPolicy(trusted_recipients=(RECIPIENT,))
    policy_store.add_policy(policy, now=NOW)
    engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
    risk_context = RiskContext(trusted_issuer_names=("Acme Ltd",))

    intent_allowed = make_intent()
    first = service.process_document(json_document(), now=NOW, match_intent=intent_allowed, risk_context=risk_context)
    assert first.risk.risk_level == "LOW" and first.match.outcome == "MATCH"
    decision_allowed = engine.evaluate(intent_allowed, context=EvaluationContext(invoice=first.policy_context), now=NOW + 1)
    assert decision_allowed.decision == DECISION_ALLOW

    # Re-ingesting the same document is an exact duplicate and blocks even a fresh intent.
    duplicate = service.process_document(
        json_document(), now=NOW + 1, match_intent=make_intent(), risk_context=risk_context
    )
    assert duplicate.duplicates.outcome == "EXACT_DUPLICATE" and duplicate.risk.risk_level == "CRITICAL"
    decision_blocked = engine.evaluate(
        make_intent(), context=EvaluationContext(invoice=duplicate.policy_context), now=NOW + 1
    )
    assert decision_blocked.decision == DECISION_BLOCK
    assert INVOICE_EXACT_DUPLICATE in decision_blocked.reason_codes
    # The treasury policy's own duplicate-invoice ledger also sees the first evaluated invoice.
    assert DUPLICATE_INVOICE in decision_blocked.reason_codes

    # A likely duplicate (new document bytes, near-identical invoice) requires 2 approvals.
    likely_doc = signed_json_bytes(invoice_id="INV-2027-001-1", issue_date="2027-01-02", due_date="2027-01-31")
    likely = service.process_bytes(
        likely_doc, "invoice-likely.json", now=NOW + 2,
        match_intent=make_intent(invoice_id="INV-2027-001-1"), risk_context=risk_context,
    )
    assert likely.duplicates.outcome == "LIKELY_DUPLICATE"
    intent_likely = make_intent(invoice_id="INV-2027-001-1")
    decision_likely = engine.evaluate(
        intent_likely, context=EvaluationContext(invoice=likely.policy_context), now=NOW + 1
    )
    assert decision_likely.decision == DECISION_REQUIRE_APPROVAL
    assert decision_likely.required_approvals == 2
    assert {INVOICE_LIKELY_DUPLICATE, INVOICE_HIGH_RISK} <= set(decision_likely.reason_codes)
