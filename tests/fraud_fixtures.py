"""Shared helpers for Milestone 005 (AI Fraud Intelligence) tests."""

from __future__ import annotations

from typing import Any

from cipherus.fraud_dataset import dataset_sha256, generate_dataset
from cipherus.fraud_features import (
    FEATURE_NAMES,
    FraudFeatureContext,
    HistoricalInvoice,
    build_feature_vector,
)
from cipherus.fraud_training import TrainingConfig, TrainingResult, train_and_select

NOW = 1_800_000_000
KNOWN_RECIPIENT = "utest1knownrecipient00000000000000000000000000000000000000"
OTHER_RECIPIENT = "utest1otherrecipient00000000000000000000000000000000000000"
ISSUER = "Acme Ltd"

TINY_GBT_PARAMS: dict[str, Any] = {
    "n_estimators": 8,
    "learning_rate": 0.2,
    "max_depth": 2,
    "min_samples_leaf": 2,
    "l2_leaf": 1.0,
    "n_bins": 8,
    "seed": 7,
}
TINY_LOGREG_PARAMS: dict[str, Any] = {"epochs": 30, "learning_rate": 0.1, "l2": 0.01}


def small_dataset(*, seed: int = 20261215, groups: int = 6, per_group: int = 10) -> dict[str, Any]:
    return generate_dataset(seed=seed, params={"groups": groups, "samples_per_group": per_group})


def tiny_training(
    *,
    seed: int = 20261215,
    groups: int = 6,
    per_group: int = 10,
    backend: str = "gradient_boosted_trees",
    now: int = NOW,
    dataset: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], TrainingResult]:
    ds = dataset if dataset is not None else small_dataset(seed=seed, groups=groups, per_group=per_group)
    metadata = {"dataset_sha256": dataset_sha256(ds)}
    config = TrainingConfig(
        backend=backend,
        gbt_params=dict(TINY_GBT_PARAMS),
        logistic_params=dict(TINY_LOGREG_PARAMS),
    )
    result = train_and_select(ds, dataset_metadata=metadata, config=config, now=now)
    return ds, metadata, result


def make_vector(**overrides: Any):
    values: dict[str, Any] = {name: 0.0 for name in FEATURE_NAMES}
    values.update(overrides)
    return build_feature_vector(values)


def normal_history(
    *,
    recipient: str = KNOWN_RECIPIENT,
    currency: str = "ZEC",
    amounts: list[int] | None = None,
) -> tuple[HistoricalInvoice, ...]:
    amounts = amounts or [21_000, 23_000, 22_000, 24_000, 21_500, 22_500]
    dates = ["2026-11-20", "2026-11-28", "2026-12-06", "2026-12-14", "2026-12-22", "2026-12-30"]
    return tuple(
        HistoricalInvoice(
            invoice_id=f"INV-2026-{index:05d}",
            amount_minor=amount,
            currency=currency,
            issue_date=date,
            recipient=recipient,
            verification_passed=True,
            duplicate_flagged=False,
            line_item_count=2,
            tax_ratio=0.1,
        )
        for index, (amount, date) in enumerate(zip(amounts, dates), start=1)
    )


def make_context(**overrides: Any) -> FraudFeatureContext:
    """A plausible, fully-featured invoice context for one fictional issuer."""
    values: dict[str, Any] = {
        "invoice_id": "INV-2027-00101",
        "issuer_name": ISSUER,
        "amount_minor": 25_000,
        "currency": "ZEC",
        "issue_date": "2027-01-12",
        "due_date": "2027-01-28",
        "description": "Synthetic consulting invoice",
        "recipient": KNOWN_RECIPIENT,
        "subtotal_minor": 22_727,
        "tax_minor": 2_273,
        "line_item_count": 2,
        "verification_passed": True,
        "verification_error_count": 0,
        "missing_required_field_count": 0,
        "parse_issue_count": 0,
        "conflicting_instructions": False,
        "duplicate_outcome": "NO_DUPLICATE",
        "max_duplicate_similarity": 0.0,
        "history": normal_history(),
        "trusted_issuer": True,
        "now": NOW,
    }
    values.update(overrides)
    return FraudFeatureContext(**values)


def suspicious_context(**overrides: Any) -> FraudFeatureContext:
    """A composite suspicious context: new recipient + elevated amount + similar ID."""
    values = {
        "invoice_id": "INV-2027-00101-1",
        "amount_minor": 95_000,
        "subtotal_minor": 86_364,
        "tax_minor": 8_636,
        "recipient": OTHER_RECIPIENT,
        "max_duplicate_similarity": 0.82,
        "duplicate_outcome": "POSSIBLE_DUPLICATE",
        "trusted_issuer": False,
    }
    values.update(overrides)
    return make_context(**values)
