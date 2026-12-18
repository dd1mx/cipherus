from __future__ import annotations

import math

import pytest

from cipherus.fraud_features import (
    FEATURE_INDEX,
    FEATURE_NAMES,
    FEATURE_SCHEMA_HASH,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SPECS,
    FEATURES,
    FeatureValidationError,
    FeatureVector,
    FraudFeatureContext,
    HistoricalInvoice,
    build_feature_vector,
    describe_features,
    extract_features,
    feature_context_from_invoice,
    feature_schema_hash,
    history_from_invoice_records,
)
from fraud_fixtures import (
    KNOWN_RECIPIENT,
    NOW,
    OTHER_RECIPIENT,
    make_context,
    make_vector,
    normal_history,
)

from cipherus.invoice_duplicates import candidate_from_invoice, detect_duplicates
from cipherus.invoice_ingestion import ingest_bytes
from cipherus.invoice_parser import parse_invoice
from cipherus.invoice_verification import verify_invoice
from invoice_fixtures import json_document


def features(context):
    return extract_features(context).as_dict()


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


def test_feature_schema_is_versioned_documented_and_deterministic():
    assert FEATURE_SCHEMA_VERSION == "fraud-features-v1"
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES)) == len(FEATURES) == 35
    assert feature_schema_hash() == FEATURE_SCHEMA_HASH
    assert len(FEATURE_SCHEMA_HASH) == 64
    for spec in FEATURES:
        assert spec.name in FEATURE_SPECS and FEATURE_INDEX[spec.name] == FEATURE_NAMES.index(spec.name)
        assert spec.description and spec.source and spec.min_value <= spec.max_value
        assert spec.kind in ("log", "ratio", "flag", "count", "days", "similarity")
        assert spec.missing_policy == "ALLOWED_AS_NONE"
    described = describe_features()
    assert [item["name"] for item in described] == list(FEATURE_NAMES)
    assert all("description" in item and "source" in item for item in described)


def test_feature_vector_validation_rejects_invalid_values():
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(not_a_feature=1.0)
    assert exc.value.code == "unknown_feature"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(amount_log_minor=float("nan"))
    assert exc.value.code == "non_finite_feature"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(amount_log_minor=float("inf"))
    assert exc.value.code == "non_finite_feature"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(amount_log_minor=999.0)
    assert exc.value.code == "feature_out_of_range"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(amount_log_minor="12")
    assert exc.value.code == "invalid_feature_type"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(amount_log_minor=True)
    assert exc.value.code == "invalid_feature_type"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(recipient_new_for_issuer=0.5)
    assert exc.value.code == "invalid_feature_value"
    with pytest.raises(FeatureValidationError) as exc:
        make_vector(recipient_new_for_issuer=2.0)
    assert exc.value.code == "feature_out_of_range"
    with pytest.raises(FeatureValidationError) as exc:
        build_feature_vector({}, schema_version="fraud-features-v0")
    assert exc.value.code == "schema_version_mismatch"
    with pytest.raises(FeatureValidationError):
        build_feature_vector(["not", "a", "mapping"])  # type: ignore[arg-type]


def test_feature_vector_missing_keys_become_none_and_coverage_is_reported():
    vector = build_feature_vector({"amount_log_minor": 10.0, "recipient_new_for_issuer": 1})
    assert vector.schema_version == FEATURE_SCHEMA_VERSION
    assert vector.schema_hash == FEATURE_SCHEMA_HASH
    assert vector.as_dict()["amount_log_minor"] == 10.0
    assert vector.as_dict()["recipient_new_for_issuer"] == 1.0
    assert vector.as_dict()["amount_excess_over_max_ratio"] is None
    assert len(vector.missing_features()) == 33
    assert vector.coverage() == pytest.approx(2 / 35)
    flags = build_feature_vector({name: (1.0 if spec.kind == "flag" else 0.0) for name, spec in FEATURE_SPECS.items()})
    assert all(flags.as_dict()[name] == 1.0 for name, spec in FEATURE_SPECS.items() if spec.kind == "flag")
    with pytest.raises(FeatureValidationError):
        FeatureVector(schema_version="other", values=vector.values).schema_hash


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------


def test_full_history_extraction_produces_all_features_in_range():
    vector = extract_features(make_context())
    values = vector.as_dict()
    assert vector.coverage() == pytest.approx(1.0)
    assert vector.missing_features() == ()
    for spec in FEATURES:
        value = values[spec.name]
        assert value is not None and spec.min_value <= value <= spec.max_value
    assert values["amount_log_minor"] == pytest.approx(math.log1p(25_000))
    assert values["log_amount_ratio_to_median"] == pytest.approx(math.log(25_001 / 22_251))
    assert values["amount_excess_over_max_ratio"] == pytest.approx(math.log(25_001 / 24_001))
    assert values["amount_below_min_ratio"] == 0.0
    assert values["amount_robust_deviation"] == pytest.approx((25_000 - 22_250) / (1.4826 * 750), rel=1e-6)
    assert values["tax_to_subtotal_ratio"] == pytest.approx(2_273 / 22_727)
    assert values["line_item_count"] == 2.0
    assert values["invoice_age_days"] == 3.0
    assert values["days_until_due"] == 13.0
    assert values["invoice_id_length"] == 14.0
    assert values["invoice_id_digit_ratio"] == pytest.approx(9 / 14)
    assert values["invoice_id_pattern_change"] == 0.0
    assert values["invoice_id_similarity_to_last"] is not None and 0.0 < values["invoice_id_similarity_to_last"] <= 1.0
    assert values["duplicate_similarity_max"] == 0.0
    assert values["duplicate_outcome_level"] == 0.0
    assert values["missing_required_field_count"] == 0.0
    assert values["verification_error_count"] == 0.0
    assert values["parse_issue_count"] == 0.0
    assert values["conflicting_instructions_flag"] == 0.0
    assert values["recipient_known_to_issuer"] == 1.0
    assert values["recipient_new_for_issuer"] == 0.0
    assert values["issuer_known"] == 1.0
    assert values["issuer_trusted"] == 1.0
    assert values["issuer_prior_invoice_count"] == pytest.approx(math.log1p(6))
    assert values["issuer_prior_currency_mismatch"] == 0.0
    assert values["issuer_prior_verification_failure_rate"] == 0.0
    assert values["issuer_prior_duplicate_rate"] == 0.0
    assert values["recipient_change_frequency"] == pytest.approx(1 / 6)
    assert values["days_since_previous_invoice"] == 13.0
    assert values["invoices_last_30_days"] == 4.0
    assert values["invoice_frequency_spike"] == 0.0
    assert values["cross_new_recipient_amount_excess"] == 0.0
    assert values["cross_recipient_change_duplicate_similarity"] == 0.0
    assert values["cross_id_change_amount_excess"] == pytest.approx(
        (1.0 - values["invoice_id_similarity_to_last"]) * values["amount_excess_over_max_ratio"]
    )
    assert values["cross_frequency_spike_amount_deviation"] == 0.0


def test_extraction_is_deterministic_and_clock_only_comes_from_context():
    first = extract_features(make_context())
    second = extract_features(make_context())
    assert first == second
    assert first.as_dict() == second.as_dict()
    shifted = extract_features(make_context(now=NOW + 5 * 86_400))
    assert shifted.as_dict()["invoice_age_days"] == 8.0
    assert shifted.as_dict()["days_until_due"] == 8.0
    # Changing history changes history-derived features only.
    no_history = extract_features(make_context(history=()))
    assert no_history.as_dict()["amount_log_minor"] == first.as_dict()["amount_log_minor"]
    assert no_history.as_dict()["issuer_known"] == 0.0


def test_missing_history_yields_missing_features_not_zeros():
    vector = extract_features(make_context(history=()))
    values = vector.as_dict()
    for name in (
        "log_amount_ratio_to_median", "amount_excess_over_max_ratio", "amount_below_min_ratio",
        "amount_robust_deviation", "invoice_id_similarity_to_last", "invoice_id_pattern_change",
        "recipient_known_to_issuer", "recipient_new_for_issuer", "issuer_prior_currency_mismatch",
        "issuer_prior_verification_failure_rate", "issuer_prior_duplicate_rate", "recipient_change_frequency",
        "days_since_previous_invoice", "invoices_last_30_days", "invoice_frequency_spike",
        "cross_new_recipient_amount_excess", "cross_recipient_change_duplicate_similarity",
        "cross_id_change_amount_excess", "cross_frequency_spike_amount_deviation",
    ):
        assert values[name] is None, name
    assert values["issuer_known"] == 0.0
    assert values["issuer_prior_invoice_count"] == 0.0
    assert vector.coverage() < 0.55
    assert len(vector.missing_features()) == 19


def test_short_history_falls_back_for_distribution_features():
    short = normal_history(amounts=[21_000, 23_000])[:2]
    values = features(make_context(history=short))
    assert values["issuer_prior_invoice_count"] == pytest.approx(math.log1p(2))
    assert values["log_amount_ratio_to_median"] is not None  # requires >= 2
    assert values["amount_robust_deviation"] is None  # requires >= 3
    assert values["invoice_frequency_spike"] == 0.0  # two prior dates are both outside the 30-day window
    one = normal_history()[:1]
    values_one = features(make_context(history=one))
    assert values_one["log_amount_ratio_to_median"] is None
    assert values_one["amount_excess_over_max_ratio"] is not None


def test_amount_below_minimum_new_recipient_currency_and_history_risk():
    shorter = normal_history(amounts=[30_000, 32_000, 31_000, 33_000])[:4]
    values = features(make_context(amount_minor=15_000, subtotal_minor=13_636, tax_minor=1_364, history=shorter))
    assert values["amount_below_min_ratio"] == pytest.approx(math.log(30_001 / 15_001))
    assert values["amount_excess_over_max_ratio"] == 0.0
    assert values["amount_robust_deviation"] < -3

    new_recipient = features(
        make_context(recipient=OTHER_RECIPIENT, amount_minor=60_000, subtotal_minor=54_545, tax_minor=5_455)
    )
    assert new_recipient["recipient_known_to_issuer"] == 0.0
    assert new_recipient["recipient_new_for_issuer"] == 1.0
    assert new_recipient["cross_new_recipient_amount_excess"] == pytest.approx(new_recipient["amount_excess_over_max_ratio"])
    assert new_recipient["cross_new_recipient_amount_excess"] > 0.5

    usd_history = normal_history(currency="USD")
    currency_mismatch = features(make_context(history=usd_history))
    assert currency_mismatch["issuer_prior_currency_mismatch"] == 1.0

    risky_history = (
        HistoricalInvoice("A-1", 20_000, "ZEC", "2026-12-01", KNOWN_RECIPIENT, verification_passed=False, duplicate_flagged=True),
        HistoricalInvoice("A-2", 21_000, "ZEC", "2026-12-05", OTHER_RECIPIENT, verification_passed=True, duplicate_flagged=False),
        HistoricalInvoice("A-3", 22_000, "ZEC", "2026-12-10", OTHER_RECIPIENT, verification_passed=True, duplicate_flagged=True),
        HistoricalInvoice("A-4", 23_000, "ZEC", "2026-12-15", OTHER_RECIPIENT, verification_passed=True, duplicate_flagged=False),
    )
    risky = features(make_context(history=risky_history))
    assert risky["issuer_prior_verification_failure_rate"] == 0.25
    assert risky["issuer_prior_duplicate_rate"] == 0.5
    assert risky["recipient_change_frequency"] == 0.5


def test_frequency_spike_and_identifier_pattern_features():
    history = tuple(
        HistoricalInvoice(f"INV-2026-{i:05d}", 22_000, "ZEC", f"2026-12-{19 + i:02d}", KNOWN_RECIPIENT)
        for i in range(1, 6)
    ) + tuple(
        HistoricalInvoice(f"OLD-2026-{i:05d}", 22_000, "ZEC", date, KNOWN_RECIPIENT)
        for i, date in enumerate(("2026-09-01", "2026-09-15", "2026-10-01", "2026-10-15"), start=1)
    )
    values = features(make_context(history=history, invoice_id="BILL/77-1", issue_date="2027-01-08", due_date="2027-01-25"))
    assert values["invoices_last_30_days"] == 6.0
    assert values["invoice_frequency_spike"] > 2.0
    assert values["invoice_id_pattern_change"] == 1.0
    assert values["invoice_id_similarity_to_last"] < 0.55
    assert values["cross_id_change_amount_excess"] == pytest.approx(
        (1.0 - values["invoice_id_similarity_to_last"]) * values["amount_excess_over_max_ratio"]
    )
    assert values["invoice_id_digit_ratio"] == pytest.approx(3 / 9)


def test_duplicate_features_and_cross_combination():
    values = features(
        make_context(
            recipient=OTHER_RECIPIENT,
            amount_minor=60_000,
            subtotal_minor=54_545,
            tax_minor=5_455,
            duplicate_outcome="LIKELY_DUPLICATE",
            max_duplicate_similarity=1.3,  # clipped into documented [0, 1]
        )
    )
    assert values["duplicate_similarity_max"] == 1.0
    assert values["duplicate_outcome_level"] == 2.0
    assert values["cross_recipient_change_duplicate_similarity"] == 1.0
    exact = features(make_context(duplicate_outcome="EXACT_DUPLICATE", max_duplicate_similarity=1.0))
    assert exact["duplicate_outcome_level"] == 3.0


def test_trusted_issuer_context_is_explicit_only():
    assert features(make_context(trusted_issuer=True))["issuer_trusted"] == 1.0
    assert features(make_context(trusted_issuer=False))["issuer_trusted"] == 0.0
    assert features(make_context(trusted_issuer=None))["issuer_trusted"] is None


def test_document_evidence_and_date_edge_cases():
    values = features(
        make_context(
            verification_error_count=2,
            missing_required_field_count=1,
            parse_issue_count=3,
            conflicting_instructions=True,
        )
    )
    assert values["verification_error_count"] == 2.0
    assert values["missing_required_field_count"] == 1.0
    assert values["parse_issue_count"] == 3.0
    assert values["conflicting_instructions_flag"] == 1.0
    invalid_dates = features(make_context(issue_date="2027-99-99", due_date=None, subtotal_minor=0, tax_minor=None, line_item_count=-4))
    assert invalid_dates["invoice_age_days"] is None
    assert invalid_dates["days_until_due"] is None
    assert invalid_dates["tax_to_subtotal_ratio"] is None
    assert invalid_dates["line_item_count"] == 0.0


def test_context_validation_and_round_trip():
    context = make_context()
    restored = FraudFeatureContext.from_dict(context.to_dict())
    assert restored == context
    assert extract_features(restored) == extract_features(context)
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(amount_minor=True)  # type: ignore[arg-type]
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(amount_minor=-1)
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(duplicate_outcome="MAYBE")
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(trusted_issuer="yes")  # type: ignore[arg-type]
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(now=-5)
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(history="not history")  # type: ignore[arg-type]
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(history=(1,))  # type: ignore[arg-type]
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext.from_dict({"unknown_field": 1})
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext.from_dict({"history": "nope"})
    with pytest.raises(FeatureValidationError):
        HistoricalInvoice.from_dict({"amount_minor": 1.5, "currency": "ZEC", "issue_date": "2027-01-01"})
    with pytest.raises(FeatureValidationError):
        HistoricalInvoice.from_dict({"amount_minor": 0, "currency": "ZEC", "issue_date": "2027-01-01"})
    with pytest.raises(FeatureValidationError):
        HistoricalInvoice.from_dict({"amount_minor": 100})
    with pytest.raises(FeatureValidationError):
        extract_features("not-context")  # type: ignore[arg-type]
    with pytest.raises(FeatureValidationError):
        extract_features(context, schema_version="v0")


def test_large_exact_integer_amount_is_accepted_without_float_money():
    big = 2_100_000_000_000_000  # 21 million ZEC in zatoshis
    values = features(make_context(amount_minor=big, subtotal_minor=big, tax_minor=0))
    assert values["amount_log_minor"] == pytest.approx(math.log1p(big))
    assert math.isfinite(values["amount_log_minor"])
    with pytest.raises(FeatureValidationError):
        FraudFeatureContext(amount_minor=float(big))  # binary float rejected for money input


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------


def test_feature_context_from_invoice_uses_milestone_004_artifacts():
    document = json_document()
    invoice = parse_invoice(document)
    verification = verify_invoice(invoice, now=NOW)
    duplicates = detect_duplicates(invoice, [])
    context = feature_context_from_invoice(
        invoice, verification=verification, duplicates=duplicates, history=normal_history(), trusted_issuer=True, now=NOW
    )
    assert context.invoice_id == "INV-2027-001"
    assert context.issuer_name == "Acme Ltd"
    assert context.amount_minor == 20_000
    assert context.currency == "ZEC"
    assert context.recipient == invoice.payment_destination_value
    assert context.line_item_count == 1
    assert context.verification_passed is True
    assert context.verification_error_count == 0
    assert context.missing_required_field_count == 0
    assert context.duplicate_outcome == "NO_DUPLICATE"
    assert context.max_duplicate_similarity == 0.0
    assert context.trusted_issuer is True
    assert extract_features(context).coverage() > 0.9

    # Unknown trust is never inferred from the document.
    unknown_trust = feature_context_from_invoice(invoice, verification=verification, duplicates=duplicates, now=NOW)
    assert unknown_trust.trusted_issuer is None
    # Missing required fields / conflicts / duplicate similarity propagate.
    empty_invoice = parse_invoice(ingest_bytes(b'{"issuer_name": "X"}', "x.json"))
    missing = feature_context_from_invoice(empty_invoice, verification=verify_invoice(empty_invoice, now=NOW), now=NOW)
    assert missing.missing_required_field_count >= 5
    assert missing.verification_error_count >= 1
    duplicate = parse_invoice(json_document())
    duplicate_result = detect_duplicates(duplicate, [candidate_from_invoice(duplicate, "rec_1")])
    dup_ctx = feature_context_from_invoice(duplicate, verification=verification, duplicates=duplicate_result, now=NOW)
    assert dup_ctx.duplicate_outcome == "EXACT_DUPLICATE"
    assert dup_ctx.max_duplicate_similarity == 1.0


def test_history_from_invoice_records_is_sorted_filtered_and_excludes_self():
    records = [
        {
            "record_id": "inv_1", "normalized": {
                "invoice_id": {"value": "INV-1", "validation_status": "VALID"},
                "issuer_name": {"value": "Acme Ltd", "validation_status": "VALID"},
                "amount_minor": {"value": 20_000, "validation_status": "VALID"},
                "currency": {"value": "ZEC", "validation_status": "VALID"},
                "issue_date": {"value": "2027-01-05", "validation_status": "VALID"},
                "due_date": {"value": "2027-01-20", "validation_status": "VALID"},
                "payment_destination": {"value": KNOWN_RECIPIENT, "validation_status": "VALID"},
                "description": {"value": "Test", "validation_status": "VALID"},
                "line_items": [{"description": "a", "amount_minor": 1}],
            },
            "verification": {"valid": True}, "duplicates": {"outcome": "NO_DUPLICATE"},
        },
        {
            "record_id": "inv_2", "normalized": {
                "invoice_id": {"value": "INV-2", "validation_status": "VALID"},
                "amount_minor": {"value": 30_000, "validation_status": "VALID"},
                "currency": {"value": "ZEC", "validation_status": "VALID"},
                "issue_date": {"value": "2027-01-01", "validation_status": "VALID"},
                "payment_destination": {"value": OTHER_RECIPIENT, "validation_status": "VALID"},
                "line_items": [],
            },
            "verification": {"valid": False}, "duplicates": {"outcome": "LIKELY_DUPLICATE"},
        },
        # Invalid amount -> skipped
        {"record_id": "inv_bad", "normalized": {"amount_minor": {"value": None, "validation_status": "INVALID"}}, "verification": {}, "duplicates": {}},
        # Future relative to before_date / now -> skipped
        {
            "record_id": "inv_future", "normalized": {
                "invoice_id": {"value": "INV-3", "validation_status": "VALID"},
                "amount_minor": {"value": 25_000, "validation_status": "VALID"},
                "currency": {"value": "ZEC", "validation_status": "VALID"},
                "issue_date": {"value": "2027-01-12", "validation_status": "VALID"},
                "payment_destination": {"value": KNOWN_RECIPIENT, "validation_status": "VALID"},
                "line_items": [],
            },
            "verification": {"valid": True}, "duplicates": {"outcome": "NO_DUPLICATE"},
        },
    ]
    history = history_from_invoice_records(records, before_date="2027-01-12", now=NOW)
    assert [item.invoice_id for item in history] == ["INV-2", "INV-1"]
    assert history[0].verification_passed is False and history[0].duplicate_flagged is True
    assert history[1].verification_passed is True and history[0].recipient == OTHER_RECIPIENT
    assert history[1].line_item_count == 1
    excluded = history_from_invoice_records(records, exclude_record_id="inv_2", before_date="2027-01-12", now=NOW)
    assert [item.invoice_id for item in excluded] == ["INV-1"]
    assert history_from_invoice_records(records, limit=1, before_date="2027-01-12", now=NOW)[0].invoice_id == "INV-1"
    assert history_from_invoice_records("not records") == ()  # type: ignore[arg-type]
