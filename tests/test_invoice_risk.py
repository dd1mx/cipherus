from __future__ import annotations

import json

import pytest

from cipherus.invoice_duplicates import candidate_from_invoice, detect_duplicates
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_matching import match_invoice_to_intent
from cipherus.invoice_parser import parse_invoice, sign_json_invoice
from cipherus.invoice_risk import (
    ACTION_ADDITIONAL_APPROVAL,
    ACTION_BLOCK,
    ACTION_PROCEED,
    ACTION_REVIEW,
    AMOUNT_MISMATCH,
    EXACT_DUPLICATE,
    EXPIRED_INVOICE,
    FINANCIAL_INCONSISTENCY,
    INVALID_SIGNATURE,
    LIKELY_DUPLICATE,
    MISSING_REQUIRED_FIELD,
    NETWORK_MISMATCH,
    POSSIBLE_DUPLICATE,
    PURPOSE_MISMATCH,
    RECIPIENT_MISMATCH,
    UNKNOWN_ISSUER,
    UNEXPECTED_RECIPIENT,
    UNUSUAL_AMOUNT,
    UNSIGNED_DOCUMENT,
    VERIFICATION_FAILED,
    RiskContext,
    assess_invoice,
)
from cipherus.invoice_verification import verify_invoice
from cipherus.policies import InvoicePolicyContext
from invoice_fixtures import (
    ISSUER,
    NOW,
    OTHER_RECIPIENT,
    TINY_PNG,
    json_document,
    make_intent,
    make_payload,
    text_document,
    unsigned_json_document,
)

TRUSTED = RiskContext(trusted_issuer_names=("Acme Ltd",))


def run(doc, *, intent=None, context=TRUSTED, candidates=(), now=NOW, expected_network="zcash-testnet", expected_asset="ZEC"):
    invoice = parse_invoice(doc)
    verification = verify_invoice(
        invoice, now=now, expected_network=expected_network, expected_asset=expected_asset
    )
    duplicates = detect_duplicates(invoice, candidates)
    match = match_invoice_to_intent(invoice, intent, now=now) if intent is not None else None
    risk = assess_invoice(invoice, verification, duplicates, match, context=context, now=now)
    return invoice, verification, duplicates, match, risk


def test_clean_trusted_matched_invoice_is_low_risk():
    _, verification, _, match, risk = run(json_document(), intent=make_intent())
    assert verification.valid is True and match.outcome == "MATCH"
    assert risk.risk_level == "LOW"
    assert risk.risk_score == 0
    assert risk.reason_codes == ()
    assert risk.explanations == ()
    assert risk.recommended_action == ACTION_PROCEED
    assert risk.score_is_probability is False
    assert risk.to_dict()["score_is_probability"] is False


def test_unknown_issuer_is_explicit_and_never_silently_trusted():
    _, _, _, _, risk = run(json_document(), intent=make_intent(), context=RiskContext())
    assert risk.reason_codes == (UNKNOWN_ISSUER,)
    assert risk.risk_score == 10
    assert risk.risk_level == "LOW"
    assert risk.recommended_action == ACTION_PROCEED
    assert "not in the explicit trusted issuer list" in risk.explanations[0]
    # A trusted signing key removes UNKNOWN_ISSUER even without a trusted name.
    by_key = RiskContext(trusted_issuer_keys=(ISSUER.public_key_b64,))
    _, _, _, _, risk_key = run(json_document(), intent=make_intent(), context=by_key)
    assert UNKNOWN_ISSUER not in risk_key.reason_codes
    # Issuer display name alone with mismatched key is not enough for key trust.
    name_only = RiskContext(trusted_issuer_names=("acme, ltd.",))
    _, _, _, _, risk_name = run(json_document(), intent=make_intent(), context=name_only)
    assert UNKNOWN_ISSUER not in risk_name.reason_codes


def test_unsigned_and_non_signature_formats_add_small_evidence_penalty():
    _, _, _, _, unsigned = run(unsigned_json_document(), context=TRUSTED)
    assert unsigned.reason_codes == (UNSIGNED_DOCUMENT,)
    assert unsigned.risk_score == 5 and unsigned.risk_level == "LOW"
    # Text/PDF have no signature container at all; that is an INFO finding, not a risk penalty.
    _, _, _, _, text = run(text_document(), context=TRUSTED)
    assert text.reason_codes == ()
    assert text.risk_score == 0 and text.risk_level == "LOW"


def test_exact_duplicate_is_critical_and_blocks():
    invoice = parse_invoice(json_document())
    candidate = candidate_from_invoice(invoice, "rec_first")
    _, _, _, _, risk = run(json_document(), intent=make_intent(), candidates=[candidate])
    assert risk.reason_codes == (EXACT_DUPLICATE,)
    assert risk.risk_score == 100
    assert risk.risk_level == "CRITICAL"
    assert risk.recommended_action == ACTION_BLOCK
    assert risk.duplicate_status == "EXACT_DUPLICATE"


def test_invalid_signature_is_critical_and_blocks():
    signed = sign_json_invoice(make_payload(), ISSUER)
    signed["issuer_name"] = "Acme Ltd"  # no-op; tamper the amount instead
    signed["amount"] = "0.0003"
    doc = ingest_bytes(json.dumps(signed).encode(), "tampered.json")
    _, verification, _, _, risk = run(doc, context=TRUSTED)
    assert verification.valid is False
    assert INVALID_SIGNATURE in risk.reason_codes
    assert risk.risk_level == "CRITICAL"
    assert risk.risk_score == 100  # 90 for invalid signature + floor / other findings capped at 100
    assert risk.recommended_action == ACTION_BLOCK


def test_missing_required_field_fails_and_blocks():
    _, verification, _, _, risk = run(unsigned_json_document(description=""), context=TRUSTED)
    assert verification.valid is False
    assert MISSING_REQUIRED_FIELD in risk.reason_codes
    assert VERIFICATION_FAILED in risk.reason_codes
    assert risk.risk_score >= 50
    assert risk.risk_level in ("HIGH", "CRITICAL")
    assert risk.recommended_action == ACTION_BLOCK


def test_mismatches_have_specific_reason_codes_and_block():
    _, _, _, match, risk = run(json_document(), intent=make_intent(amount=50_000))
    assert match.outcome == "MISMATCH"
    assert risk.reason_codes == (AMOUNT_MISMATCH,)
    assert risk.risk_score == 55 and risk.risk_level == "HIGH"
    assert risk.recommended_action == ACTION_BLOCK

    _, _, _, match, risk = run(json_document(), intent=make_intent(recipient=OTHER_RECIPIENT))
    assert match.outcome == "MISMATCH"
    assert RECIPIENT_MISMATCH in risk.reason_codes
    assert risk.recommended_action == ACTION_BLOCK

    intent = make_intent()
    intent["network"] = "zcash-mainnet"
    _, _, _, match, risk = run(json_document(), intent=intent)
    assert match.outcome == "MISMATCH"
    assert risk.reason_codes == (NETWORK_MISMATCH,)
    assert risk.risk_score == 50 and risk.risk_level == "HIGH"
    assert risk.recommended_action == ACTION_BLOCK


def test_purpose_difference_is_review_indicator():
    from invoice_fixtures import signed_json_bytes

    doc = ingest_bytes(
        signed_json_bytes(description="Different purpose"), "invoice.json"
    )
    _, _, _, match, risk = run(doc, intent=make_intent())
    assert match.outcome == "REQUIRES_REVIEW"
    assert risk.reason_codes == (PURPOSE_MISMATCH,)
    assert risk.risk_score == 15
    assert risk.risk_level == "LOW"
    # Review-level matching outcomes never proceed silently; the policy layer adds an approval.
    assert risk.recommended_action == ACTION_REVIEW


def test_likely_and_possible_duplicates_have_distinct_levels():
    base = unsigned_json_document(invoice_id="INV-2027-001", description="Website redesign for client")
    likely_prev = parse_invoice(unsigned_json_document(invoice_id="INV-2027-001-1", description="Website redesign for client"))
    _, _, dup, _, risk = run(base, candidates=[candidate_from_invoice(likely_prev, "rec_likely")])
    assert dup.outcome == LIKELY_DUPLICATE
    assert risk.reason_codes == (LIKELY_DUPLICATE, UNSIGNED_DOCUMENT)
    assert risk.risk_score == 60 and risk.risk_level == "HIGH"  # 55 + 5 unsigned
    assert risk.recommended_action == ACTION_REVIEW

    source = unsigned_json_document(invoice_id="INV-2027-100", description="Website redesign for client")
    prev = parse_invoice(unsigned_json_document(invoice_id="INV-2027-650", description="Legal consultation for client"))
    _, _, dup2, _, risk2 = run(source, candidates=[candidate_from_invoice(prev, "rec_possible")])
    assert dup2.outcome == POSSIBLE_DUPLICATE
    assert risk2.reason_codes == (POSSIBLE_DUPLICATE, UNSIGNED_DOCUMENT)
    assert risk2.risk_score == 25 and risk2.risk_level == "MEDIUM"  # 20 + 5 unsigned
    assert risk2.recommended_action == ACTION_ADDITIONAL_APPROVAL


def test_financial_inconsistency_and_expired_invoice():
    _, _, _, _, risk = run(unsigned_json_document(subtotal="0.0002", tax="0.00001"), context=TRUSTED)
    assert FINANCIAL_INCONSISTENCY in risk.reason_codes
    assert risk.risk_level in ("HIGH", "CRITICAL")
    assert risk.recommended_action == ACTION_BLOCK

    late = NOW + 30 * 86_400
    _, _, _, match, expired = run(json_document(), intent=make_intent(now=late), now=late)
    assert match.outcome == "MISMATCH"
    assert EXPIRED_INVOICE in expired.reason_codes
    assert expired.risk_score == 50 and expired.risk_level == "HIGH"  # 40 points raised by failed verification floor
    assert expired.recommended_action == ACTION_BLOCK


def test_contextual_indicators_are_deterministic_and_additive():
    _, _, _, _, unusual = run(
        json_document(), intent=make_intent(), context=RiskContext(trusted_issuer_names=("Acme Ltd",), unusual_amount_threshold_minor=10_000)
    )
    assert unusual.reason_codes == (UNUSUAL_AMOUNT,)
    assert unusual.risk_score == 20 and unusual.risk_level == "MEDIUM"
    assert unusual.recommended_action == ACTION_ADDITIONAL_APPROVAL
    # Amount equal to the threshold is not unusual.
    _, _, _, _, at_threshold = run(
        json_document(), intent=make_intent(), context=RiskContext(trusted_issuer_names=("Acme Ltd",), unusual_amount_threshold_minor=20_000)
    )
    assert UNUSUAL_AMOUNT not in at_threshold.reason_codes

    _, _, _, _, unexpected = run(
        json_document(), intent=make_intent(), context=RiskContext(trusted_issuer_names=("Acme Ltd",), expected_recipient_addresses=(OTHER_RECIPIENT,))
    )
    assert unexpected.reason_codes == (UNEXPECTED_RECIPIENT,)
    assert unexpected.risk_score == 35 and unexpected.risk_level == "MEDIUM"
    assert unexpected.recommended_action == ACTION_ADDITIONAL_APPROVAL


def test_image_invoice_is_critical_and_blocks():
    _, verification, _, match, risk = run(ingest_bytes(TINY_PNG, "scan.png"), intent=make_intent(), context=TRUSTED)
    assert verification.valid is False and match.outcome == "INCOMPLETE"
    assert risk.risk_level == "CRITICAL"
    assert risk.risk_score == 100
    assert risk.recommended_action == ACTION_BLOCK
    assert MISSING_REQUIRED_FIELD in risk.reason_codes
    assert VERIFICATION_FAILED in risk.reason_codes


def test_score_is_capped_and_deterministic():
    invoice = parse_invoice(json_document())
    candidate = candidate_from_invoice(invoice, "rec_first")
    context = RiskContext(
        trusted_issuer_names=("Acme Ltd",),
        expected_recipient_addresses=("utest1nobody",),
        unusual_amount_threshold_minor=1,
    )
    first = run(json_document(), intent=make_intent(recipient=OTHER_RECIPIENT), candidates=[candidate], context=context)
    second = run(json_document(), intent=make_intent(recipient=OTHER_RECIPIENT), candidates=[candidate], context=context)
    risk = first[4]
    assert 0 <= risk.risk_score <= 100
    assert risk.risk_score == 100
    assert risk.risk_level == "CRITICAL"
    assert risk.to_dict() == second[4].to_dict()
    assert EXACT_DUPLICATE in risk.reason_codes and RECIPIENT_MISMATCH in risk.reason_codes


def test_policy_context_conversion():
    invoice, verification, duplicates, match, risk = run(json_document(), intent=make_intent())
    context = risk.to_policy_context()
    assert isinstance(context, InvoicePolicyContext)
    assert context.risk_level == risk.risk_level
    assert context.risk_score == risk.risk_score
    assert context.verification_passed is True
    assert context.reason_codes == risk.reason_codes
    assert context.duplicate_outcome == "NO_DUPLICATE"
    assert context.match_outcome == "MATCH"

    _, verification2, _, match2, risk2 = run(json_document(), intent=make_intent(amount=99), context=TRUSTED)
    context2 = risk2.to_policy_context()
    assert context2.verification_passed == verification2.valid
    assert context2.match_outcome == "MISMATCH"
    assert "AMOUNT_MISMATCH" in context2.reason_codes

    _, _, _, _, no_match = run(json_document(), context=TRUSTED)
    assert no_match.to_policy_context().match_outcome == "NOT_CHECKED"


def test_risk_context_validation():
    with pytest.raises(ValueError):
        RiskContext(trusted_issuer_names="Acme Ltd")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RiskContext(trusted_issuer_names=("",))
    with pytest.raises(ValueError):
        RiskContext(trusted_issuer_keys=(1,))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RiskContext(expected_recipient_addresses=(" ",))
    for bad in (0, -1, 1.5, True, "10"):
        with pytest.raises(ValueError):
            RiskContext(unusual_amount_threshold_minor=bad)  # type: ignore[arg-type]
    assert RiskContext(unusual_amount_threshold_minor=10).unusual_amount_threshold_minor == 10


def test_assess_invoice_argument_validation():
    invoice = parse_invoice(json_document())
    verification = verify_invoice(invoice, now=NOW)
    duplicates = detect_duplicates(invoice, [])
    with pytest.raises(TypeError):
        assess_invoice("x", verification, duplicates)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        assess_invoice(invoice, "x", duplicates)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        assess_invoice(invoice, verification, "x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        assess_invoice(invoice, verification, duplicates, "x")  # type: ignore[arg-type]
