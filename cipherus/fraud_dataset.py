"""Reproducible synthetic dataset for the AI Fraud Intelligence Layer.

Everything here is synthetic and fictional: no real people, invoices, wallets,
addresses or transaction histories are used. A fixed seed and fixed clock
(2027-01-15 UTC) make dataset generation byte-for-byte reproducible.

Classes (documented distinction):

* ``NORMAL`` — ordinary behavior; includes difficult benign-but-unusual cases
  (large but plausible amounts, a legitimately new recipient, a busy period, a
  new issuer without history, round numbers / high tax ratios).
* ``SUSPICIOUS`` — several weak/contextual warning signs that warrant review;
  suspicious behavior is **not** confirmed fraud.
* ``MANIPULATED`` — indicators of altered payment instructions or invoice
  content (destination change, altered totals/tax, ID near-copy).
* ``DUPLICATE`` — high similarity to a prior invoice with suspicious changes.
* ``ANOMALOUS`` — statistical/behavioral outliers (amount, frequency, issuer
  history) without asserting intent.

A suspicious or anomalous invoice is not automatically fraudulent.

Leakage control: samples are generated per synthetic issuer group and whole
groups are assigned to exactly one of train / validation / test. The test split
is untouched during training and threshold selection.
"""

from __future__ import annotations

import hashlib
import json
import random
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Mapping

from .fraud_features import (
    FEATURE_SCHEMA_HASH,
    FEATURE_SCHEMA_VERSION,
    FraudFeatureContext,
    HistoricalInvoice,
    extract_features,
)

DATASET_VERSION = "fraud-dataset-v1"
DEFAULT_SEED = 20261215
BASE_DATE = date(2027, 1, 15)  # deterministic; corresponds to NOW = 1_800_000_000 UTC
BASE_NOW = 1_800_000_000

LABELS: tuple[str, ...] = ("NORMAL", "SUSPICIOUS", "MANIPULATED", "DUPLICATE", "ANOMALOUS")
POSITIVE_LABELS: frozenset[str] = frozenset({"SUSPICIOUS", "MANIPULATED", "DUPLICATE", "ANOMALOUS"})

DEFAULT_GENERATION_PARAMS: dict[str, Any] = {
    "groups": 48,
    "samples_per_group": 34,
    "train_group_fraction": 0.60,
    "validation_group_fraction": 0.17,
    "base_date": BASE_DATE.isoformat(),
    "base_now": BASE_NOW,
    "max_history_entries": 8,
}

_FICTIONAL_ISSUER_PREFIXES = (
    "Acme", "Globex", "Initech", "Umbrella", "Soylent", "Stark", "Wayne", "Wonka",
    "Tyrell", "Cyberdyne", "Oscorp", "Massive", "Pied Piper", "Aperture", "Blue Sun",
    "Vandelay", "Dunder", "Gekko", "Weyland", "Cybercore",
)
_FICTIONAL_ISSUER_SUFFIXES = ("Ltd", "LLC", "GmbH", "Labs", "Trading", "Consulting", "Systems", "Studio")
_ID_PREFIXES = ("INV", "BILL", "ACC", "DOC")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def dataset_sha256(dataset: Mapping[str, Any]) -> str:
    """Deterministic integrity hash of a dataset mapping."""
    return hashlib.sha256(_canonical_json(dataset).encode("utf-8")).hexdigest()


class DatasetValidationError(ValueError):
    """Structured dataset validation failure."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _synthetic_address(seed: int, group_id: str, index: int) -> str:
    digest = hashlib.sha256(f"{seed}:{group_id}:{index}".encode("utf-8")).hexdigest()
    return "utest1syn" + digest[:54]


def _iso(value: date) -> str:
    return value.isoformat()


def _amount_with_tax(amount: int, tax_ratio: float) -> tuple[int, int]:
    subtotal = max(1, int(round(amount / (1.0 + tax_ratio))))
    tax = amount - subtotal
    return subtotal, max(0, tax)


def _history_entry(
    rng: random.Random,
    group_id: str,
    profile: dict[str, Any],
    seq: int,
    issue_date: date,
    *,
    amount: int | None = None,
    recipient_index: int | None = None,
    invoice_id: str | None = None,
    verification_passed: bool = True,
    duplicate_flagged: bool = False,
) -> HistoricalInvoice:
    if amount is None:
        amount = profile["baseline"] * (0.72 + 0.56 * rng.random())
        amount = max(50, int(round(amount)))
    recipient_idx = rng.randrange(len(profile["recipients"])) if recipient_index is None else recipient_index
    ident = invoice_id or f"{profile['prefix']}-2027-{seq:05d}"
    return HistoricalInvoice(
        invoice_id=ident,
        amount_minor=int(amount),
        currency=profile["currency"],
        issue_date=_iso(issue_date),
        recipient=profile["recipients"][recipient_idx],
        verification_passed=verification_passed,
        duplicate_flagged=duplicate_flagged,
        line_item_count=rng.randint(1, 5),
        tax_ratio=round(profile["tax_ratio"], 4),
    )


def _make_profile(rng: random.Random, seed: int, group_id: str, index: int) -> dict[str, Any]:
    currency = "ZEC" if rng.random() < 0.85 else ("USD" if rng.random() < 0.5 else "EUR")
    if currency == "ZEC":
        baseline = rng.choice([15_000, 25_000, 60_000, 120_000, 350_000, 800_000, 2_000_000])
    else:
        baseline = rng.choice([5_000, 12_000, 40_000, 120_000])
    recipient_count = rng.randint(2, 4)
    recipients = tuple(_synthetic_address(seed, group_id, i) for i in range(recipient_count))
    prefix = rng.choice(_ID_PREFIXES)
    name = f"{_FICTIONAL_ISSUER_PREFIXES[index % len(_FICTIONAL_ISSUER_PREFIXES)]} {_FICTIONAL_ISSUER_SUFFIXES[(index * 3 + 1) % len(_FICTIONAL_ISSUER_SUFFIXES)]} {index + 1:02d}"
    return {
        "group_id": group_id,
        "issuer_name": name,
        "currency": currency,
        "baseline": baseline,
        "recipients": recipients,
        "prefix": prefix,
        "tax_ratio": rng.uniform(0.02, 0.22),
        "line_items": rng.randint(1, 5),
        "date_span_days": rng.randint(70, 140),
        "verification_failure_rate": rng.choice([0.0, 0.0, 0.04, 0.08]),
        "duplicate_rate": rng.choice([0.0, 0.0, 0.02, 0.05]),
    }


def _group_pool(rng: random.Random, profile: dict[str, Any]) -> list[HistoricalInvoice]:
    count = 18
    span = profile["date_span_days"]
    pool: list[HistoricalInvoice] = []
    for seq in range(1, count + 1):
        age_days = int(span * (1.0 - (seq - 1) / max(1, count - 1))) + rng.randint(0, 2)
        issue = BASE_DATE - timedelta(days=max(1, age_days))
        failed = rng.random() < profile["verification_failure_rate"]
        dup = rng.random() < profile["duplicate_rate"]
        pool.append(
            _history_entry(
                rng, profile["group_id"], profile, seq, issue,
                verification_passed=not failed, duplicate_flagged=dup,
            )
        )
    pool.sort(key=lambda item: item.issue_date)
    return pool


def _history_before(pool: list[HistoricalInvoice], issue_date: str, rng: random.Random, max_entries: int) -> tuple[HistoricalInvoice, ...]:
    available = [item for item in pool if item.issue_date < issue_date]
    if not available:
        return ()
    take = min(len(available), rng.randint(max(4, min(6, max_entries)), max_entries))
    return tuple(available[-take:])


def _base_context(
    profile: dict[str, Any],
    *,
    invoice_id: str,
    amount: int,
    issue: date,
    due: date,
    recipient: str,
    subtotal: int,
    tax: int,
    line_items: int,
    history: tuple[HistoricalInvoice, ...],
    duplicate_outcome: str = "NO_DUPLICATE",
    max_duplicate_similarity: float = 0.0,
    verification_error_count: int = 0,
    missing_required_field_count: int = 0,
    parse_issue_count: int = 0,
    conflicting_instructions: bool = False,
    trusted_issuer: bool | None = None,
) -> FraudFeatureContext:
    verification_passed = (
        verification_error_count == 0
        and missing_required_field_count == 0
        and not conflicting_instructions
    )
    return FraudFeatureContext(
        invoice_id=invoice_id,
        issuer_name=profile["issuer_name"],
        amount_minor=amount,
        currency=profile["currency"],
        issue_date=_iso(issue),
        due_date=_iso(due),
        description=f"Synthetic invoice {invoice_id}",
        recipient=recipient,
        subtotal_minor=subtotal,
        tax_minor=tax,
        line_item_count=line_items,
        verification_passed=verification_passed,
        verification_error_count=verification_error_count,
        missing_required_field_count=missing_required_field_count,
        parse_issue_count=parse_issue_count,
        conflicting_instructions=conflicting_instructions,
        duplicate_outcome=duplicate_outcome,
        max_duplicate_similarity=max(0.0, min(1.0, max_duplicate_similarity)),
        history=history,
        trusted_issuer=trusted_issuer,
        now=BASE_NOW,
    )


def _scenario_normal(
    rng: random.Random,
    profile: dict[str, Any],
    pool: list[HistoricalInvoice],
    seq: int,
    *,
    forced_variant: int | None = None,
) -> tuple[FraudFeatureContext, bool, list[str]]:
    """NORMAL or a difficult benign-but-unusual variant.

    ``forced_variant`` (0..4) guarantees that a group contains at least one
    difficult benign example so every split stays representative.
    """
    pool_recipients = set(profile["recipients"])
    age_days = rng.randint(2, 55)
    issue = BASE_DATE - timedelta(days=age_days)
    due = issue + timedelta(days=rng.randint(10, 45))
    invoice_id = f"{profile['prefix']}-2027-{seq:05d}"
    recipient = rng.choice(profile["recipients"])
    history = _history_before(pool, _iso(issue), rng, 8)
    amount = max(50, int(round(profile["baseline"] * rng.uniform(0.72, 1.32))))
    tags: list[str] = []
    difficult = False
    trusted: bool | None = rng.choice([True, True, True, False, None])
    line_items = rng.randint(1, 5)
    verification_errors = 0
    missing = 0
    parse_issues = 0
    conflicting = False
    duplicate_outcome = "NO_DUPLICATE"
    max_sim = 0.0
    subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])

    benign_variant = rng.random() if forced_variant is None else (0.05, 0.15, 0.25, 0.33, 0.40)[forced_variant % 5]
    if benign_variant < 0.10:
        # Large but plausible amount, still within a known recipient/ID pattern.
        difficult = True
        tags.append("benign_large_amount")
        known = [h for h in history if h.amount_minor]
        ceiling = max((h.amount_minor for h in known), default=profile["baseline"])
        amount = int(round(ceiling * rng.uniform(1.25, 1.75)))
        subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])
    elif benign_variant < 0.20:
        # Legitimately new recipient for a long-known issuer, ordinary amount.
        difficult = True
        tags.append("benign_new_recipient")
        recipient = _synthetic_address(999_001 + rng.randrange(50), profile["group_id"], rng.randrange(100))
        trusted = True
        history = history[-max(5, len(history)):]
    elif benign_variant < 0.28:
        # Legitimate busy period: extra invoices in the last 20 days, normal attributes.
        difficult = True
        tags.append("benign_busy_period")
        extras: list[HistoricalInvoice] = []
        for k in range(1, rng.randint(3, 5)):
            extra_date = issue - timedelta(days=2 * k)
            extras.append(
                _history_entry(rng, profile["group_id"], profile, seq - k, extra_date, recipient_index=rng.randrange(len(profile["recipients"])))
            )
        history = tuple(sorted(list(history) + extras, key=lambda item: item.issue_date))[-8:]
    elif benign_variant < 0.36:
        # Round-number amount and higher tax ratio, but consistent and known.
        difficult = True
        tags.append("benign_round_amount_high_tax")
        step = 10 ** max(2, len(str(profile["baseline"])) - 2)
        amount = max(step, int(round(profile["baseline"] / step)) * step)
        tax_ratio = rng.uniform(0.22, 0.32)
        subtotal, tax = _amount_with_tax(amount, tax_ratio)
    elif benign_variant < 0.44:
        # New issuer with no history and an ordinary invoice.
        difficult = True
        tags.append("benign_new_issuer_no_history")
        history = ()
        line_items = rng.randint(1, 5)
        verification_errors = 0
    # Small amount of realistic noise that does not imply fraud.
    if rng.random() < 0.10:
        parse_issues = 1

    context = _base_context(
        profile,
        invoice_id=invoice_id,
        amount=amount,
        issue=issue,
        due=due,
        recipient=recipient,
        subtotal=subtotal,
        tax=tax,
        line_items=line_items,
        history=history,
        duplicate_outcome=duplicate_outcome,
        max_duplicate_similarity=max_sim,
        verification_error_count=verification_errors,
        missing_required_field_count=missing,
        parse_issue_count=parse_issues,
        conflicting_instructions=conflicting,
        trusted_issuer=trusted,
    )
    return context, difficult, tags


def _scenario_suspicious(rng: random.Random, profile: dict[str, Any], pool: list[HistoricalInvoice], seq: int) -> tuple[FraudFeatureContext, list[str]]:
    age_days = rng.randint(1, 40)
    issue = BASE_DATE - timedelta(days=age_days)
    due = issue + timedelta(days=rng.randint(5, 40))
    history = _history_before(pool, _iso(issue), rng, 8)
    tags: list[str] = []
    amount = max(50, int(round(profile["baseline"] * rng.uniform(1.0, 1.5))))
    recipient = rng.choice(profile["recipients"])
    invoice_id = f"{profile['prefix']}-2027-{seq:05d}"
    max_sim = 0.0
    duplicate_outcome = "NO_DUPLICATE"
    errors = 0
    missing = 0
    parse_issues = 0
    conflicting = False
    trusted: bool | None = False if rng.random() < 0.7 else None
    line_items = rng.randint(1, 5)
    subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])

    pattern = rng.randrange(4)
    if pattern == 0:
        # Elevated amount + destination new for the issuer.
        tags += ["amount_elevation", "new_recipient"]
        amount = int(round(profile["baseline"] * rng.uniform(1.45, 2.4)))
        recipient = _synthetic_address(777_000 + rng.randrange(200), profile["group_id"], rng.randrange(100))
        subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])
    elif pattern == 1:
        # ID structure change + mild frequency increase.
        tags += ["invoice_id_structure_change", "frequency_increase"]
        invoice_id = f"{profile['prefix']}/{rng.randint(1000, 9999)}-{rng.randint(10, 99)}"
        extras = []
        for k in range(1, rng.randint(3, 5)):
            extras.append(_history_entry(rng, profile["group_id"], profile, seq - k, issue - timedelta(days=rng.randint(1, 4))))
        history = tuple(sorted(list(history) + extras, key=lambda item: item.issue_date))[-8:]
        amount = int(round(profile["baseline"] * rng.uniform(1.15, 1.7)))
        subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])
        trusted = False
    elif pattern == 2:
        # New recipient + moderately elevated amount + close similarity to a prior invoice.
        tags += ["new_recipient", "amount_elevation", "similar_to_prior"]
        recipient = _synthetic_address(555_000 + rng.randrange(200), profile["group_id"], rng.randrange(100))
        amount = int(round(profile["baseline"] * rng.uniform(1.25, 1.8)))
        subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])
        max_sim = rng.uniform(0.62, 0.82)
        duplicate_outcome = "POSSIBLE_DUPLICATE" if max_sim >= 0.68 else "NO_DUPLICATE"
        invoice_id = f"{profile['prefix']}-2027-{seq + rng.randint(1, 3):05d}"
        trusted = None
    else:
        # Mild amount outlier, known recipient, odd tax ratio, untrusted issuer.
        tags += ["amount_outlier", "tax_ratio_outlier"]
        amount = int(round(profile["baseline"] * rng.uniform(1.3, 2.0)))
        tax_ratio = profile["tax_ratio"] + rng.uniform(0.12, 0.3)
        subtotal, tax = _amount_with_tax(amount, tax_ratio)
        trusted = False
        line_items = rng.randint(6, 11)
    if rng.random() < 0.12:
        missing = 1
    if rng.random() < 0.10:
        parse_issues = 1
    context = _base_context(
        profile,
        invoice_id=invoice_id,
        amount=amount,
        issue=issue,
        due=due,
        recipient=recipient,
        subtotal=subtotal,
        tax=tax,
        line_items=line_items,
        history=history,
        duplicate_outcome=duplicate_outcome,
        max_duplicate_similarity=max_sim,
        verification_error_count=errors,
        missing_required_field_count=missing,
        parse_issue_count=parse_issues,
        conflicting_instructions=conflicting,
        trusted_issuer=trusted,
    )
    return context, tags


def _scenario_manipulated(rng: random.Random, profile: dict[str, Any], pool: list[HistoricalInvoice], seq: int) -> tuple[FraudFeatureContext, list[str]]:
    age_days = rng.randint(1, 45)
    issue = BASE_DATE - timedelta(days=age_days)
    due = issue + timedelta(days=rng.randint(3, 40))
    history = _history_before(pool, _iso(issue), rng, 8)
    prior_like = history[-1] if history else None
    tags = ["payment_instruction_change", "content_tampering_indicator"]
    prior_amount = prior_like.amount_minor if prior_like is not None else profile["baseline"]
    amount = max(50, int(round(prior_amount * rng.uniform(0.9, 1.35))))
    recipient = _synthetic_address(333_000 + rng.randrange(300), profile["group_id"], rng.randrange(100))
    invoice_id = f"{profile['prefix']}-2027-{seq:05d}" if rng.random() < 0.4 else (
        (prior_like.invoice_id or f"{profile['prefix']}-2027-{seq:05d}") + rng.choice(["", "-R", "-A", "-1", " "])
    )
    max_sim = rng.uniform(0.74, 0.96)
    duplicate_outcome = rng.choices(["LIKELY_DUPLICATE", "POSSIBLE_DUPLICATE", "NO_DUPLICATE"], weights=[0.45, 0.35, 0.20])[0]
    # Tampered totals: tax/subtotal no longer add up or ratio is far from baseline.
    tamper_mode = rng.randrange(3)
    if tamper_mode == 0:
        subtotal = int(amount * rng.uniform(0.55, 0.7))
        tax = amount - subtotal
        tag = "total_manipulation"
    elif tamper_mode == 1:
        subtotal = amount
        tax = int(amount * rng.uniform(0.2, 0.45))
        tag = "tax_manipulation"
    else:
        subtotal, tax = _amount_with_tax(amount, rng.uniform(0.35, 0.7))
        tag = "tax_ratio_outlier"
    tags.append(tag)
    errors = rng.randint(1, 2) if tamper_mode in (0, 1) else rng.randint(0, 1)
    missing = 1 if rng.random() < 0.2 else 0
    conflicting = rng.random() < 0.3
    if conflicting:
        errors += 1
        tags.append("conflicting_instructions")
    parse_issues = 1 if rng.random() < 0.4 else 0
    line_items = rng.choice([rng.randint(1, 3), rng.randint(7, 14)])
    context = _base_context(
        profile,
        invoice_id=invoice_id,
        amount=amount,
        issue=issue,
        due=due,
        recipient=recipient,
        subtotal=subtotal,
        tax=tax,
        line_items=line_items,
        history=history,
        duplicate_outcome=duplicate_outcome,
        max_duplicate_similarity=max_sim,
        verification_error_count=errors,
        missing_required_field_count=missing,
        parse_issue_count=parse_issues,
        conflicting_instructions=conflicting,
        trusted_issuer=False,
    )
    return context, tags


def _scenario_duplicate(rng: random.Random, profile: dict[str, Any], pool: list[HistoricalInvoice], seq: int) -> tuple[FraudFeatureContext, list[str]]:
    age_days = rng.randint(1, 30)
    issue = BASE_DATE - timedelta(days=age_days)
    due = issue + timedelta(days=rng.randint(5, 35))
    history = _history_before(pool, _iso(issue), rng, 8)
    reference = history[-1] if history else _history_entry(rng, profile["group_id"], profile, seq - 1, issue - timedelta(days=7))
    outcome = rng.choices(["EXACT_DUPLICATE", "LIKELY_DUPLICATE", "POSSIBLE_DUPLICATE"], weights=[0.35, 0.40, 0.25])[0]
    max_sim = 1.0 if outcome == "EXACT_DUPLICATE" else rng.uniform(0.84, 0.97)
    tags = [f"duplicate_{outcome.lower()}"]
    amount = reference.amount_minor
    recipient = reference.recipient
    invoice_id = reference.invoice_id or f"{profile['prefix']}-2027-{seq:05d}"
    if rng.random() < 0.45:
        # A duplicate with changed instructions: same amount/ID, new recipient.
        recipient = _synthetic_address(222_000 + rng.randrange(300), profile["group_id"], rng.randrange(100))
        tags.append("duplicate_recipient_change")
    if rng.random() < 0.35:
        invoice_id = invoice_id + rng.choice(["-1", "-COPY", "/2", "-B"])
        tags.append("duplicate_id_variant")
    if rng.random() < 0.30:
        age_days = rng.randint(31, 80)
        issue = BASE_DATE - timedelta(days=age_days)
        due = issue + timedelta(days=rng.randint(5, 35))
        history = _history_before(pool, _iso(issue), rng, 8)
        tags.append("duplicate_old_date")
    subtotal, tax = _amount_with_tax(amount, profile["tax_ratio"])
    errors = 1 if rng.random() < 0.15 else 0
    context = _base_context(
        profile,
        invoice_id=invoice_id,
        amount=amount,
        issue=issue,
        due=due,
        recipient=recipient or profile["recipients"][0],
        subtotal=subtotal,
        tax=tax,
        line_items=rng.randint(1, 5),
        history=history,
        duplicate_outcome=outcome,
        max_duplicate_similarity=max_sim,
        verification_error_count=errors,
        missing_required_field_count=0,
        parse_issue_count=1 if rng.random() < 0.2 else 0,
        conflicting_instructions=False,
        trusted_issuer=rng.choice([False, None, True]),
    )
    return context, tags


def _scenario_anomalous(rng: random.Random, profile: dict[str, Any], pool: list[HistoricalInvoice], seq: int) -> tuple[FraudFeatureContext, list[str]]:
    age_days = rng.randint(1, 50)
    issue = BASE_DATE - timedelta(days=age_days)
    due = issue + timedelta(days=rng.randint(4, 35))
    history = _history_before(pool, _iso(issue), rng, 8)
    tags: list[str] = []
    amount = max(50, int(round(profile["baseline"] * rng.uniform(0.8, 1.25))))
    recipient = rng.choice(profile["recipients"])
    invoice_id = f"{profile['prefix']}-2027-{seq:05d}"
    errors = 0
    missing = 0
    parse_issues = 0
    conflicting = False
    max_sim = rng.uniform(0.0, 0.35) if rng.random() < 0.3 else 0.0
    duplicate_outcome = "NO_DUPLICATE"
    trusted: bool | None = False if rng.random() < 0.6 else None
    line_items = rng.randint(1, 5)
    tax_ratio = profile["tax_ratio"]

    pattern = rng.randrange(4)
    if pattern == 0:
        # Extreme amount outlier.
        tags += ["extreme_amount_outlier"]
        amount = max(50, int(round(profile["baseline"] * rng.uniform(3.0, 6.5))))
    elif pattern == 1:
        # Sudden frequency spike: many invoices in a short window.
        tags += ["invoice_frequency_spike"]
        extras = []
        for k in range(1, rng.randint(6, 10)):
            extras.append(
                _history_entry(rng, profile["group_id"], profile, seq - k, issue - timedelta(days=rng.randint(0, 2) * k))
            )
        history = tuple(sorted(list(history) + extras, key=lambda item: item.issue_date))[-8:]
        amount = int(round(profile["baseline"] * rng.uniform(1.15, 1.7)))
    elif pattern == 2:
        # New issuer with a large first invoice and no history.
        tags += ["new_issuer_large_amount", "no_history"]
        history = ()
        amount = max(50, int(round(profile["baseline"] * rng.uniform(2.8, 5.5))))
        invoice_id = f"{profile['prefix']}/{rng.randint(100, 999)}-{rng.randint(10, 99)}"
        trusted = None
    else:
        # Poor issuer history: prior failures/duplicates + recipient churn.
        tags += ["abnormal_issuer_history", "recipient_churn"]
        churn: list[HistoricalInvoice] = []
        for k in range(1, rng.randint(5, 8)):
            fake_recipient = _synthetic_address(111_000 + rng.randrange(400), profile["group_id"], rng.randrange(100))
            entry = _history_entry(
                rng, profile["group_id"], profile, seq - k, issue - timedelta(days=rng.randint(2, 10)),
                recipient_index=None, verification_passed=rng.random() > 0.45, duplicate_flagged=rng.random() < 0.4,
            )
            churn.append(
                HistoricalInvoice(
                    invoice_id=entry.invoice_id,
                    amount_minor=entry.amount_minor,
                    currency=entry.currency,
                    issue_date=entry.issue_date,
                    recipient=fake_recipient,
                    verification_passed=entry.verification_passed,
                    duplicate_flagged=entry.duplicate_flagged,
                    line_item_count=entry.line_item_count,
                    tax_ratio=entry.tax_ratio,
                )
            )
        history = tuple(sorted(churn, key=lambda item: item.issue_date))[-8:]
        recipient = _synthetic_address(444_000 + rng.randrange(300), profile["group_id"], rng.randrange(100))
        amount = int(round(profile["baseline"] * rng.uniform(1.5, 2.6)))
        errors = rng.randint(0, 2)
        invoice_id = f"{profile['prefix']}/{rng.randint(1000, 9999)}-{rng.randint(10, 99)}"

    subtotal, tax = _amount_with_tax(amount, tax_ratio)
    context = _base_context(
        profile,
        invoice_id=invoice_id,
        amount=amount,
        issue=issue,
        due=due,
        recipient=recipient,
        subtotal=subtotal,
        tax=tax,
        line_items=line_items,
        history=history,
        duplicate_outcome=duplicate_outcome,
        max_duplicate_similarity=max_sim,
        verification_error_count=errors,
        missing_required_field_count=missing,
        parse_issue_count=parse_issues,
        conflicting_instructions=conflicting,
        trusted_issuer=trusted,
    )
    return context, tags


def generate_dataset(
    *,
    seed: int = DEFAULT_SEED,
    dataset_version: str = DATASET_VERSION,
    params: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a deterministic synthetic dataset mapping (fixed seed)."""
    if type(seed) is not int or seed < 0:
        raise DatasetValidationError("invalid_seed", "seed must be a non-negative integer")
    if not isinstance(dataset_version, str) or not dataset_version:
        raise DatasetValidationError("invalid_dataset_version", "dataset_version must be a non-empty string")
    options = dict(DEFAULT_GENERATION_PARAMS)
    if params:
        unknown = set(params) - set(options)
        if unknown:
            raise DatasetValidationError("invalid_generation_params", f"unknown generation param(s): {', '.join(sorted(unknown))}")
        options.update(params)
    groups = options["groups"]
    per_group = options["samples_per_group"]
    if type(groups) is not int or groups < 3:
        raise DatasetValidationError("invalid_generation_params", "groups must be an integer >= 3")
    if type(per_group) is not int or per_group < 5:
        raise DatasetValidationError("invalid_generation_params", "samples_per_group must be an integer >= 5")
    if groups > 500 or per_group > 500:
        raise DatasetValidationError("invalid_generation_params", "dataset generation parameters exceed limits")
    max_history = options["max_history_entries"]
    if type(max_history) is not int or not (1 <= max_history <= 50):
        raise DatasetValidationError("invalid_generation_params", "max_history_entries must be in 1..50")

    rng = random.Random(seed)
    group_ids = [f"GRP-{index + 1:03d}" for index in range(groups)]
    shuffled = list(group_ids)
    rng.shuffle(shuffled)
    n_train = max(1, int(round(groups * float(options["train_group_fraction"]))))
    n_val = max(1, int(round(groups * float(options["validation_group_fraction"]))))
    if n_train + n_val >= groups:
        n_val = 1
        n_train = groups - 2
    n_test = groups - n_train - n_val
    group_split: dict[str, str] = {}
    for gid in shuffled[:n_train]:
        group_split[gid] = "train"
    for gid in shuffled[n_train:n_train + n_val]:
        group_split[gid] = "validation"
    for gid in shuffled[n_train + n_val:]:
        group_split[gid] = "test"

    samples: list[dict[str, Any]] = []
    counters: dict[str, int] = {}
    for group_index, group_id in enumerate(group_ids):
        profile = _make_profile(rng, seed, group_id, group_index)
        pool = _group_pool(rng, profile)
        # Roughly 40% NORMAL / 15% per positive class, every class present.
        class_weights = {"NORMAL": 0.40, "SUSPICIOUS": 0.15, "MANIPULATED": 0.15, "DUPLICATE": 0.15, "ANOMALOUS": 0.15}
        class_counts = {label: max(1, int(class_weights[label] * per_group)) for label in LABELS}
        while sum(class_counts.values()) > per_group:
            reducible = [label for label in LABELS if class_counts[label] > 1]
            if not reducible:
                break
            target_label = max(reducible, key=lambda label: (class_counts[label], label == "NORMAL"))
            class_counts[target_label] -= 1
        remainder = per_group - sum(class_counts.values())
        for k in range(max(0, remainder)):
            class_counts["NORMAL"] += 1
        labels = [label for label in LABELS for _ in range(class_counts[label])]
        rng.shuffle(labels)
        normal_seen = False
        for local_index, label in enumerate(labels):
            seq = 100 + local_index  # unique per group
            difficult = False
            if label == "NORMAL":
                forced = None if normal_seen else group_index % 5
                normal_seen = True
                context, difficult, tags = _scenario_normal(rng, profile, pool, seq, forced_variant=forced)
            elif label == "SUSPICIOUS":
                context, tags = _scenario_suspicious(rng, profile, pool, seq)
            elif label == "MANIPULATED":
                context, tags = _scenario_manipulated(rng, profile, pool, seq)
            elif label == "DUPLICATE":
                context, tags = _scenario_duplicate(rng, profile, pool, seq)
            else:
                context, tags = _scenario_anomalous(rng, profile, pool, seq)
            sample_id = f"FRAUD-{group_id}-{local_index:03d}"
            samples.append(
                {
                    "sample_id": sample_id,
                    "group_id": group_id,
                    "split": group_split[group_id],
                    "label": label,
                    "difficult_benign": bool(difficult),
                    "anomaly_tags": sorted(tags),
                    "input": context.to_dict(),
                }
            )
            counters[group_id] = counters.get(group_id, 0) + 1

    dataset: dict[str, Any] = {
        "dataset_version": dataset_version,
        "seed": seed,
        "base_now": BASE_NOW,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_hash": FEATURE_SCHEMA_HASH,
        "generator": "cipherus.fraud_dataset.generate_dataset",
        "generation_params": options,
        "entity_groups": group_split,
        "samples": samples,
    }
    validate_dataset(dataset)
    return dataset


def dataset_summary(dataset: Mapping[str, Any]) -> dict[str, Any]:
    """Compute split/label counts and group counts."""
    summary: dict[str, Any] = {
        "samples": len(dataset["samples"]),
        "groups": len(dataset["entity_groups"]),
        "splits": {},
        "classes": {label: 0 for label in LABELS},
        "difficult_benign": {},
        "positive_rate": 0.0,
    }
    positive = 0
    for sample in dataset["samples"]:
        split = sample["split"]
        bucket = summary["splits"].setdefault(split, {"samples": 0, "groups": 0, "classes": {label: 0 for label in LABELS}, "difficult_benign": 0})
        bucket["samples"] += 1
        bucket["classes"][sample["label"]] = bucket["classes"].get(sample["label"], 0) + 1
        if sample["difficult_benign"]:
            bucket["difficult_benign"] += 1
        summary["classes"][sample["label"]] = summary["classes"].get(sample["label"], 0) + 1
        if sample["label"] in POSITIVE_LABELS:
            positive += 1
    for split, bucket in summary["splits"].items():
        bucket["groups"] = sum(1 for value in dataset["entity_groups"].values() if value == split)
        summary["difficult_benign"][split] = bucket["difficult_benign"]
    summary["positive_rate"] = round(positive / max(1, len(dataset["samples"])), 4)
    return summary


def validate_dataset(dataset: Any) -> None:
    """Validate structure, labels, leakage control and feature extraction.

    Raises :class:`DatasetValidationError` on the first violation.
    """
    if not isinstance(dataset, dict):
        raise DatasetValidationError("invalid_dataset", "dataset must be a JSON object")
    for key in ("dataset_version", "seed", "feature_schema_version", "entity_groups", "samples"):
        if key not in dataset:
            raise DatasetValidationError("invalid_dataset", f"dataset is missing {key!r}")
    if dataset["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        raise DatasetValidationError("feature_schema_mismatch", "dataset was built for another feature schema version")
    if dataset.get("feature_schema_hash") != FEATURE_SCHEMA_HASH:
        raise DatasetValidationError("feature_schema_hash_mismatch", "dataset feature schema hash does not match")
    groups = dataset["entity_groups"]
    samples = dataset["samples"]
    if not isinstance(groups, dict) or not isinstance(samples, list) or not samples:
        raise DatasetValidationError("invalid_dataset", "entity_groups must be an object and samples a non-empty list")
    if set(groups.values()) - {"train", "validation", "test"}:
        raise DatasetValidationError("invalid_dataset", "entity_groups contains an unknown split")
    if set(groups.values()) != {"train", "validation", "test"}:
        raise DatasetValidationError("invalid_dataset", "all three splits (train/validation/test) must be present")
    seen_ids: set[str] = set()
    split_labels: dict[str, set[str]] = {"train": set(), "validation": set(), "test": set()}
    group_split_seen: dict[str, set[str]] = {}
    counts: dict[str, int] = {}
    benign_test = 0
    for index, sample in enumerate(samples):
        if not isinstance(sample, dict):
            raise DatasetValidationError("invalid_dataset", f"sample #{index} must be an object")
        for key in ("sample_id", "group_id", "split", "label", "input"):
            if key not in sample:
                raise DatasetValidationError("invalid_dataset", f"sample #{index} is missing {key!r}")
        sid = sample["sample_id"]
        if not isinstance(sid, str) or sid in seen_ids:
            raise DatasetValidationError("duplicate_sample_id", f"sample_id {sid!r} is missing or duplicated")
        seen_ids.add(sid)
        label = sample["label"]
        if label not in LABELS:
            raise DatasetValidationError("invalid_label", f"unknown label {label!r} in {sid}")
        split = sample["split"]
        if split not in ("train", "validation", "test"):
            raise DatasetValidationError("invalid_split", f"unknown split {split!r} in {sid}")
        group_id = sample["group_id"]
        if group_id not in groups:
            raise DatasetValidationError("unknown_group", f"sample {sid} references unknown group {group_id!r}")
        if groups[group_id] != split:
            raise DatasetValidationError("split_leakage", f"sample {sid} split differs from its entity group split")
        group_split_seen.setdefault(group_id, set()).add(split)
        split_labels[split].add(label)
        counts[label] = counts.get(label, 0) + 1
        if split == "test" and sample.get("difficult_benign"):
            benign_test += 1
        try:
            context = FraudFeatureContext.from_dict(sample["input"])
            vector = extract_features(context)
            if vector.schema_hash != FEATURE_SCHEMA_HASH:
                raise DatasetValidationError("feature_schema_hash_mismatch", f"feature hash mismatch for {sid}")
        except DatasetValidationError:
            raise
        except Exception as exc:
            raise DatasetValidationError("invalid_sample_input", f"sample {sid} input is invalid: {exc}") from exc
    for group_id, splits in group_split_seen.items():
        if len(splits) != 1:
            raise DatasetValidationError("split_leakage", f"group {group_id} appears in multiple splits")
    missing_groups = set(groups) - set(group_split_seen)
    if missing_groups:
        raise DatasetValidationError("empty_group", f"groups without samples: {', '.join(sorted(missing_groups))}")
    for split, labels in split_labels.items():
        missing_labels = set(LABELS) - labels
        if missing_labels:
            raise DatasetValidationError("missing_class", f"split {split!r} lacks classes: {', '.join(sorted(missing_labels))}")
    if benign_test == 0:
        raise DatasetValidationError("missing_benign_cases", "test split has no difficult benign examples")


def write_dataset(
    out_dir: str | Path,
    *,
    seed: int = DEFAULT_SEED,
    dataset_version: str = DATASET_VERSION,
    params: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate, validate and write ``dataset.json`` + ``metadata.json``."""
    dataset = generate_dataset(seed=seed, dataset_version=dataset_version, params=params)
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    digest = dataset_sha256(dataset)
    metadata = {
        "dataset_version": dataset_version,
        "dataset_sha256": digest,
        "seed": seed,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_hash": FEATURE_SCHEMA_HASH,
        "generation_params": dataset["generation_params"],
        "summary": dataset_summary(dataset),
        "synthetic_only": True,
    }
    (target / "dataset.json").write_text(_canonical_json(dataset) + "\n", encoding="utf-8")
    (target / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return metadata


def load_dataset(path: str | Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load and verify a dataset directory (or a direct dataset.json path).

    Returns ``(dataset, metadata)``. Missing/corrupt/inconsistent files raise
    :class:`DatasetValidationError`.
    """
    source = Path(path)
    if source.is_dir():
        dataset_path = source / "dataset.json"
        metadata_path = source / "metadata.json"
    else:
        dataset_path = source
        metadata_path = source.parent / "metadata.json"
    if not dataset_path.is_file():
        raise DatasetValidationError("dataset_not_found", f"dataset file not found: {dataset_path}")
    if not metadata_path.is_file():
        raise DatasetValidationError("metadata_not_found", f"dataset metadata not found: {metadata_path}")
    try:
        dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DatasetValidationError("dataset_corrupted", f"cannot read dataset/metadata: {exc}") from exc
    if not isinstance(metadata, dict) or not isinstance(metadata.get("dataset_sha256"), str):
        raise DatasetValidationError("dataset_corrupted", "dataset metadata is malformed")
    actual = dataset_sha256(dataset)
    if actual != metadata["dataset_sha256"]:
        raise DatasetValidationError("dataset_hash_mismatch", "dataset SHA-256 does not match metadata")
    if dataset.get("dataset_version") != metadata.get("dataset_version"):
        raise DatasetValidationError("dataset_version_mismatch", "dataset version does not match metadata")
    validate_dataset(dataset)
    return dataset, metadata
