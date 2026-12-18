"""Treasury policy definitions, canonical hashing and decision models.

A ``TreasuryPolicy`` is an immutable, versioned configuration. Its
``policy_hash`` is the SHA-256 of a domain-separated canonical JSON encoding
of every field, so changing any rule (or the version/previous hash) changes
the hash and invalidates approvals bound to the old policy.

Nothing in this module performs I/O or depends on AI/ML. Evaluation is a pure
function in ``cipherus.policy``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .address import AddressError, classify_testnet_address
from .approvals import DEFAULT_APPROVAL_ROLES
from .payment_intent import MAX_AMOUNT_ZATOSHIS, SUPPORTED_ASSET, SUPPORTED_NETWORK

POLICY_SCHEMA_VERSION = 1
POLICY_HASH_DOMAIN = b"CIPHERUS-TREASURY-POLICY-V1\n"
DECISION_ID_DOMAIN = b"CIPHERUS-POLICY-DECISION-ID-V1\n"
DECISION_HASH_DOMAIN = b"CIPHERUS-POLICY-DECISION-V1\n"

DECISION_ALLOW = "ALLOW"
DECISION_REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
DECISION_BLOCK = "BLOCK"
DECISIONS = (DECISION_ALLOW, DECISION_REQUIRE_APPROVAL, DECISION_BLOCK)

POLICY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")

# 1 TAZ = 100,000,000 zatoshis.
TAZ = 100_000_000

# Reason codes (stable machine-readable identifiers).
POLICY_ALLOWED = "POLICY_ALLOWED"
APPROVAL_REQUIRED = "APPROVAL_REQUIRED"

INTENT_INVALID = "INTENT_INVALID"
INTENT_EXPIRED = "INTENT_EXPIRED"
INTENT_NOT_YET_VALID = "INTENT_NOT_YET_VALID"
INTENT_REUSED = "INTENT_REUSED"
INTENT_ALREADY_DECIDED = "INTENT_ALREADY_DECIDED"
DUPLICATE_INVOICE = "DUPLICATE_INVOICE"
INTENT_ID_MISMATCH = "INTENT_ID_MISMATCH"

NETWORK_NOT_ALLOWED = "NETWORK_NOT_ALLOWED"
UNSUPPORTED_NETWORK = "UNSUPPORTED_NETWORK"
ASSET_NOT_ALLOWED = "ASSET_NOT_ALLOWED"
UNSUPPORTED_ASSET = "UNSUPPORTED_ASSET"
TRANSPARENT_RECIPIENT_NOT_ALLOWED = "TRANSPARENT_RECIPIENT_NOT_ALLOWED"

AMOUNT_BELOW_MINIMUM = "AMOUNT_BELOW_MINIMUM"
AMOUNT_ABOVE_MAXIMUM = "AMOUNT_ABOVE_MAXIMUM"
DAILY_LIMIT_EXCEEDED = "DAILY_LIMIT_EXCEEDED"
MONTHLY_LIMIT_EXCEEDED = "MONTHLY_LIMIT_EXCEEDED"
RECIPIENT_LIMIT_EXCEEDED = "RECIPIENT_LIMIT_EXCEEDED"
APPROVAL_CAPACITY_EXCEEDED = "APPROVAL_CAPACITY_EXCEEDED"

POLICY_EXPIRED = "POLICY_EXPIRED"
POLICY_NOT_YET_ACTIVE = "POLICY_NOT_YET_ACTIVE"
POLICY_VERSION_NOT_ACTIVE = "POLICY_VERSION_NOT_ACTIVE"
POLICY_SUPERSEDED = "POLICY_SUPERSEDED"

NEW_RECIPIENT = "NEW_RECIPIENT"
RETURNING_UNTRUSTED_RECIPIENT = "RETURNING_UNTRUSTED_RECIPIENT"
TRUSTED_RECIPIENT = "TRUSTED_RECIPIENT"

# Invoice Intelligence integration (Milestone 004). These policy-level codes
# are derived from the structured InvoicePolicyContext; invoice scoring itself
# never mutates or overrides TreasuryPolicy rules.
INVOICE_VERIFICATION_FAILED = "INVOICE_VERIFICATION_FAILED"
INVOICE_RISK_CRITICAL = "INVOICE_RISK_CRITICAL"
INVOICE_LOW_RISK = "INVOICE_LOW_RISK"
INVOICE_HIGH_RISK = "INVOICE_HIGH_RISK"
INVOICE_MEDIUM_RISK = "INVOICE_MEDIUM_RISK"
INVOICE_EXACT_DUPLICATE = "INVOICE_EXACT_DUPLICATE"
INVOICE_LIKELY_DUPLICATE = "INVOICE_LIKELY_DUPLICATE"
INVOICE_POSSIBLE_DUPLICATE = "INVOICE_POSSIBLE_DUPLICATE"
INVOICE_MISMATCH = "INVOICE_MISMATCH"
INVOICE_MATCH_REQUIRES_REVIEW = "INVOICE_MATCH_REQUIRES_REVIEW"
INVOICE_RECIPIENT_MISMATCH = "INVOICE_RECIPIENT_MISMATCH"
INVOICE_AMOUNT_MISMATCH = "INVOICE_AMOUNT_MISMATCH"
INVOICE_NETWORK_MISMATCH = "INVOICE_NETWORK_MISMATCH"
INVOICE_CURRENCY_MISMATCH = "INVOICE_CURRENCY_MISMATCH"
INVOICE_ID_MISMATCH = "INVOICE_ID_MISMATCH"
INVOICE_PURPOSE_MISMATCH = "INVOICE_PURPOSE_MISMATCH"
INVOICE_CONFLICTING_INSTRUCTIONS = "INVOICE_CONFLICTING_INSTRUCTIONS"

# Deterministic additional-approval requirements for invoice findings.
INVOICE_MEDIUM_RISK_EXTRA_APPROVALS = 1
INVOICE_HIGH_RISK_EXTRA_APPROVALS = 2
INVOICE_POSSIBLE_DUPLICATE_EXTRA_APPROVALS = 1
INVOICE_LIKELY_DUPLICATE_EXTRA_APPROVALS = 2
INVOICE_MATCH_REVIEW_EXTRA_APPROVALS = 1

INVOICE_BLOCKING_REASON_CODES = frozenset(
    {
        INVOICE_VERIFICATION_FAILED,
        INVOICE_RISK_CRITICAL,
        INVOICE_EXACT_DUPLICATE,
        INVOICE_MISMATCH,
        INVOICE_RECIPIENT_MISMATCH,
        INVOICE_AMOUNT_MISMATCH,
        INVOICE_NETWORK_MISMATCH,
        INVOICE_CURRENCY_MISMATCH,
        INVOICE_ID_MISMATCH,
        INVOICE_CONFLICTING_INSTRUCTIONS,
    }
)

# AI Fraud Intelligence integration (Milestone 005). The AI layer may add
# restrictions but can never authorize a payment or override a treasury block.
FRAUD_AI_BLOCK = "FRAUD_AI_BLOCK"
FRAUD_AI_HIGH_RISK = "FRAUD_AI_HIGH_RISK"
FRAUD_AI_MEDIUM_RISK = "FRAUD_AI_MEDIUM_RISK"
FRAUD_AI_REVIEW_REQUIRED = "FRAUD_AI_REVIEW_REQUIRED"
FRAUD_AI_INDETERMINATE = "FRAUD_AI_INDETERMINATE"
FRAUD_AI_MODEL_UNAVAILABLE = "FRAUD_AI_MODEL_UNAVAILABLE"
FRAUD_AI_LOW_RISK = "FRAUD_AI_LOW_RISK"

FRAUD_AI_HIGH_RISK_EXTRA_APPROVALS = 2
FRAUD_AI_MEDIUM_RISK_EXTRA_APPROVALS = 1
FRAUD_AI_REVIEW_EXTRA_APPROVALS = 1

FRAUD_AI_BLOCKING_REASON_CODES = frozenset({FRAUD_AI_BLOCK})

FRAUD_STATUSES = frozenset({"ASSESSED", "INDETERMINATE", "MODEL_UNAVAILABLE", "INVALID_FEATURES", "INCOMPATIBLE_SCHEMA"})
FRAUD_AI_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"})
FRAUD_ACTIONS = frozenset({"ALLOW", "REQUIRE_REVIEW", "REQUIRE_APPROVAL", "BLOCK"})

BLOCKING_REASON_CODES = frozenset(
    {
        INTENT_INVALID,
        INTENT_EXPIRED,
        INTENT_NOT_YET_VALID,
        INTENT_REUSED,
        INTENT_ALREADY_DECIDED,
        DUPLICATE_INVOICE,
        INTENT_ID_MISMATCH,
        NETWORK_NOT_ALLOWED,
        UNSUPPORTED_NETWORK,
        ASSET_NOT_ALLOWED,
        UNSUPPORTED_ASSET,
        TRANSPARENT_RECIPIENT_NOT_ALLOWED,
        AMOUNT_BELOW_MINIMUM,
        AMOUNT_ABOVE_MAXIMUM,
        DAILY_LIMIT_EXCEEDED,
        MONTHLY_LIMIT_EXCEEDED,
        RECIPIENT_LIMIT_EXCEEDED,
        APPROVAL_CAPACITY_EXCEEDED,
        POLICY_EXPIRED,
        POLICY_NOT_YET_ACTIVE,
        POLICY_VERSION_NOT_ACTIVE,
        POLICY_SUPERSEDED,
    }
) | INVOICE_BLOCKING_REASON_CODES | FRAUD_AI_BLOCKING_REASON_CODES

REASON_MESSAGES: dict[str, str] = {
    POLICY_ALLOWED: "all policy rules passed with no approvals required",
    APPROVAL_REQUIRED: "policy permits the payment only after the required approvals",
    INTENT_INVALID: "intent failed signature, structure or field validation",
    INTENT_EXPIRED: "intent has expired",
    INTENT_NOT_YET_VALID: "intent is not valid yet",
    INTENT_REUSED: "intent_id was already used for a different signed payload",
    INTENT_ALREADY_DECIDED: "intent already has a policy decision",
    DUPLICATE_INVOICE: "invoice_id was already authorized by a previous policy decision",
    INTENT_ID_MISMATCH: "decision or intent identifier is inconsistent",
    NETWORK_NOT_ALLOWED: "intent network is not in the policy's allowed networks",
    UNSUPPORTED_NETWORK: "intent network is not a supported network",
    ASSET_NOT_ALLOWED: "intent asset is not in the policy's allowed assets",
    UNSUPPORTED_ASSET: "intent asset is not a supported asset",
    TRANSPARENT_RECIPIENT_NOT_ALLOWED: "policy requires a shielded recipient",
    AMOUNT_BELOW_MINIMUM: "amount is below the policy minimum",
    AMOUNT_ABOVE_MAXIMUM: "amount exceeds the policy maximum",
    DAILY_LIMIT_EXCEEDED: "amount would exceed the daily spending limit",
    MONTHLY_LIMIT_EXCEEDED: "amount would exceed the monthly spending limit",
    RECIPIENT_LIMIT_EXCEEDED: "amount would exceed the per-recipient spending limit",
    APPROVAL_CAPACITY_EXCEEDED: "required approvals exceed the number of allowed approver roles",
    POLICY_EXPIRED: "policy version has expired",
    POLICY_NOT_YET_ACTIVE: "policy version is not yet effective",
    POLICY_VERSION_NOT_ACTIVE: "requested policy version is not the active version",
    POLICY_SUPERSEDED: "intent was already decided under a different policy version",
    NEW_RECIPIENT: "recipient is not in the trusted list and has no prior active payments",
    RETURNING_UNTRUSTED_RECIPIENT: "recipient has prior payment history but is not explicitly trusted",
    TRUSTED_RECIPIENT: "recipient is explicitly configured as trusted in this policy version",
    INVOICE_VERIFICATION_FAILED: "invoice verification failed; payment cannot be authorized",
    INVOICE_RISK_CRITICAL: "invoice risk assessment is CRITICAL",
    INVOICE_LOW_RISK: "invoice risk assessment is LOW",
    INVOICE_HIGH_RISK: "invoice risk assessment is HIGH; additional approvals required",
    INVOICE_MEDIUM_RISK: "invoice risk assessment is MEDIUM; additional approval required",
    INVOICE_EXACT_DUPLICATE: "invoice is an exact duplicate of a previously processed invoice",
    INVOICE_LIKELY_DUPLICATE: "invoice is likely a duplicate; additional approvals required",
    INVOICE_POSSIBLE_DUPLICATE: "invoice is possibly a duplicate; additional approval required",
    INVOICE_MISMATCH: "invoice details do not match the Payment Intent",
    INVOICE_MATCH_REQUIRES_REVIEW: "invoice-to-intent matching is incomplete or requires review",
    INVOICE_RECIPIENT_MISMATCH: "invoice payment destination differs from the Payment Intent recipient",
    INVOICE_AMOUNT_MISMATCH: "invoice amount differs from the Payment Intent amount",
    INVOICE_NETWORK_MISMATCH: "invoice network differs from the Payment Intent network",
    INVOICE_CURRENCY_MISMATCH: "invoice currency differs from the Payment Intent asset",
    INVOICE_ID_MISMATCH: "invoice ID differs from the Payment Intent invoice_id",
    INVOICE_PURPOSE_MISMATCH: "invoice purpose differs from the Payment Intent purpose",
    INVOICE_CONFLICTING_INSTRUCTIONS: "invoice contains conflicting payment instructions",
    FRAUD_AI_BLOCK: "AI fraud assessment recommends blocking the payment (combined risk is CRITICAL)",
    FRAUD_AI_HIGH_RISK: "AI fraud assessment raised combined risk to HIGH; additional approvals required",
    FRAUD_AI_MEDIUM_RISK: "AI fraud assessment raised combined risk to MEDIUM; additional approval required",
    FRAUD_AI_REVIEW_REQUIRED: "AI fraud assessment requires human review",
    FRAUD_AI_INDETERMINATE: "AI fraud assessment is INDETERMINATE (insufficient features or unavailable model); fail-safe review required",
    FRAUD_AI_MODEL_UNAVAILABLE: "AI fraud model is unavailable or incompatible; fail-safe review required",
    FRAUD_AI_LOW_RISK: "AI fraud assessment is LOW",
}

RECIPIENT_LIMIT_PERIODS = ("daily", "monthly", "all_time")


class PolicyError(ValueError):
    """Structured fail-closed policy error with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _is_int(value: Any) -> bool:
    return type(value) is int


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def _normalize_string_set(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)):
        raise PolicyError("invalid_policy", f"{field_name} must be a sequence of strings, not a single string")
    try:
        items = list(value)
    except TypeError as exc:
        raise PolicyError("invalid_policy", f"{field_name} must be a sequence of strings") from exc
    if any(not isinstance(item, str) or not item for item in items):
        raise PolicyError("invalid_policy", f"{field_name} must contain non-empty strings")
    return tuple(sorted(set(items)))


@dataclass(frozen=True)
class TreasuryPolicy:
    """Immutable versioned treasury policy configuration.

    Defaults form a conservative testnet policy: 1 approval below 10 TAZ, 2
    from 10 to 50 TAZ, 3 above 50 TAZ; trusted recipients need one fewer
    approval; first-time recipients need one extra; prior payment history never
    makes a recipient trusted.
    """

    policy_id: str = "cipherus-treasury"
    version: int = 1
    previous_hash: str | None = None
    effective_from: int | None = None
    expires_at: int | None = None

    allowed_networks: tuple[str, ...] = (SUPPORTED_NETWORK,)
    allowed_assets: tuple[str, ...] = (SUPPORTED_ASSET,)
    allow_transparent_recipients: bool = False

    min_amount_zatoshis: int = 1
    max_amount_zatoshis: int = 10 * TAZ  # 10 TAZ per transaction by default
    daily_limit_zatoshis: int | None = 100 * TAZ
    monthly_limit_zatoshis: int | None = 500 * TAZ
    recipient_limit_zatoshis: int | None = 50 * TAZ
    recipient_limit_period: str = "monthly"  # daily | monthly | all_time

    # (threshold_zatoshis, required_approvals); first threshold must be 0.
    approval_tiers: tuple[tuple[int, int], ...] = (
        (0, 1),
        (10 * TAZ, 2),
        (50 * TAZ, 3),
    )
    allowed_approval_roles: tuple[str, ...] = ("compliance", "risk", "treasury")
    required_approval_roles: tuple[str, ...] = ()

    trusted_recipients: tuple[str, ...] = ()
    trusted_recipient_approval_reduction: int = 1
    new_recipient_extra_approvals: int = 1
    returning_untrusted_extra_approvals: int = 0

    block_duplicate_invoice: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not POLICY_ID_RE.fullmatch(self.policy_id):
            raise PolicyError(
                "invalid_policy", "policy_id must match [a-z0-9][a-z0-9._-]{1,63}"
            )
        if not _is_int(self.version) or self.version < 1:
            raise PolicyError("invalid_policy", "version must be a positive integer")
        if self.previous_hash is not None and (
            not isinstance(self.previous_hash, str) or not HASH_RE.fullmatch(self.previous_hash)
        ):
            raise PolicyError("invalid_policy", "previous_hash must be None or 64 lowercase hex characters")
        if self.version == 1 and self.previous_hash is not None:
            raise PolicyError("invalid_policy", "version 1 must not have a previous_hash")
        if self.version > 1 and self.previous_hash is None:
            raise PolicyError("invalid_policy", "version > 1 requires previous_hash")

        for name in ("effective_from", "expires_at"):
            value = getattr(self, name)
            if value is not None and (not _is_int(value) or value < 0):
                raise PolicyError("invalid_policy", f"{name} must be None or a non-negative Unix timestamp")
        if self.effective_from is not None and self.expires_at is not None and self.expires_at <= self.effective_from:
            raise PolicyError("invalid_policy", "expires_at must be after effective_from")

        object.__setattr__(self, "allowed_networks", _normalize_string_set(self.allowed_networks, "allowed_networks"))
        object.__setattr__(self, "allowed_assets", _normalize_string_set(self.allowed_assets, "allowed_assets"))
        if not self.allowed_networks:
            raise PolicyError("invalid_policy", "allowed_networks must not be empty")
        if not self.allowed_assets:
            raise PolicyError("invalid_policy", "allowed_assets must not be empty")

        if not isinstance(self.allow_transparent_recipients, bool):
            raise PolicyError("invalid_policy", "allow_transparent_recipients must be boolean")
        if not isinstance(self.block_duplicate_invoice, bool):
            raise PolicyError("invalid_policy", "block_duplicate_invoice must be boolean")

        if not _is_int(self.min_amount_zatoshis) or self.min_amount_zatoshis < 1:
            raise PolicyError("invalid_policy", "min_amount_zatoshis must be a positive integer")
        if not _is_int(self.max_amount_zatoshis) or not (1 <= self.max_amount_zatoshis <= MAX_AMOUNT_ZATOSHIS):
            raise PolicyError("invalid_policy", "max_amount_zatoshis is outside the valid ZEC supply range")
        if self.min_amount_zatoshis > self.max_amount_zatoshis:
            raise PolicyError("invalid_policy", "min_amount_zatoshis must not exceed max_amount_zatoshis")
        for name in ("daily_limit_zatoshis", "monthly_limit_zatoshis", "recipient_limit_zatoshis"):
            value = getattr(self, name)
            if value is not None and (not _is_int(value) or value < 1):
                raise PolicyError("invalid_policy", f"{name} must be None or a positive integer")
        if self.recipient_limit_period not in RECIPIENT_LIMIT_PERIODS:
            raise PolicyError(
                "invalid_policy", f"recipient_limit_period must be one of {RECIPIENT_LIMIT_PERIODS}"
            )

        roles = _normalize_string_set(self.allowed_approval_roles, "allowed_approval_roles")
        if not roles:
            raise PolicyError("invalid_policy", "allowed_approval_roles must not be empty")
        unknown_roles = [role for role in roles if role not in DEFAULT_APPROVAL_ROLES]
        if unknown_roles:
            raise PolicyError(
                "invalid_policy",
                f"unsupported approval role(s): {', '.join(unknown_roles)}; supported: {sorted(DEFAULT_APPROVAL_ROLES)}",
            )
        object.__setattr__(self, "allowed_approval_roles", roles)
        required_roles = _normalize_string_set(self.required_approval_roles, "required_approval_roles")
        missing_roles = [role for role in required_roles if role not in roles]
        if missing_roles:
            raise PolicyError(
                "invalid_policy", f"required_approval_roles not in allowed roles: {', '.join(missing_roles)}"
            )
        object.__setattr__(self, "required_approval_roles", required_roles)

        try:
            raw_tiers = list(self.approval_tiers)
        except TypeError as exc:
            raise PolicyError("invalid_policy", "approval_tiers must be a sequence of (threshold, approvals)") from exc
        tiers: list[tuple[int, int]] = []
        for item in raw_tiers:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise PolicyError("invalid_policy", "each approval tier must be a (threshold, approvals) pair")
            threshold, approvals = item
            if not _is_int(threshold) or threshold < 0:
                raise PolicyError("invalid_policy", "approval tier threshold must be a non-negative integer")
            if not _is_int(approvals) or not (0 <= approvals <= len(roles)):
                raise PolicyError(
                    "invalid_policy", f"approval tier count must be in 0..{len(roles)}"
                )
            tiers.append((threshold, approvals))
        tiers.sort(key=lambda pair: pair[0])
        if not tiers or tiers[0][0] != 0:
            raise PolicyError("invalid_policy", "approval_tiers must start at threshold 0")
        if len({threshold for threshold, _ in tiers}) != len(tiers):
            raise PolicyError("invalid_policy", "approval_tiers thresholds must be unique")
        object.__setattr__(self, "approval_tiers", tuple(tiers))

        for name in (
            "trusted_recipient_approval_reduction",
            "new_recipient_extra_approvals",
            "returning_untrusted_extra_approvals",
        ):
            value = getattr(self, name)
            if not _is_int(value) or not (0 <= value <= len(roles)):
                raise PolicyError("invalid_policy", f"{name} must be an integer in 0..{len(roles)}")

        trusted = _normalize_string_set(self.trusted_recipients, "trusted_recipients")
        for address in trusted:
            try:
                classify_testnet_address(address)
            except AddressError as exc:
                raise PolicyError(
                    "invalid_policy", f"trusted recipient {address!r} is not a valid testnet address: {exc.message}"
                ) from exc
        object.__setattr__(self, "trusted_recipients", trusted)

    # -- canonical representation ---------------------------------------

    def payload(self) -> dict[str, Any]:
        """All policy fields that are covered by ``policy_hash``."""
        return {
            "schema_version": POLICY_SCHEMA_VERSION,
            "policy_id": self.policy_id,
            "version": self.version,
            "previous_hash": self.previous_hash,
            "effective_from": self.effective_from,
            "expires_at": self.expires_at,
            "allowed_networks": list(self.allowed_networks),
            "allowed_assets": list(self.allowed_assets),
            "allow_transparent_recipients": self.allow_transparent_recipients,
            "min_amount_zatoshis": self.min_amount_zatoshis,
            "max_amount_zatoshis": self.max_amount_zatoshis,
            "daily_limit_zatoshis": self.daily_limit_zatoshis,
            "monthly_limit_zatoshis": self.monthly_limit_zatoshis,
            "recipient_limit_zatoshis": self.recipient_limit_zatoshis,
            "recipient_limit_period": self.recipient_limit_period,
            "approval_tiers": [[threshold, count] for threshold, count in self.approval_tiers],
            "allowed_approval_roles": list(self.allowed_approval_roles),
            "required_approval_roles": list(self.required_approval_roles),
            "trusted_recipients": list(self.trusted_recipients),
            "trusted_recipient_approval_reduction": self.trusted_recipient_approval_reduction,
            "new_recipient_extra_approvals": self.new_recipient_extra_approvals,
            "returning_untrusted_extra_approvals": self.returning_untrusted_extra_approvals,
            "block_duplicate_invoice": self.block_duplicate_invoice,
        }

    def canonical_bytes(self) -> bytes:
        return _canonical_json(self.payload()).encode("utf-8")

    @property
    def policy_hash(self) -> str:
        return hashlib.sha256(POLICY_HASH_DOMAIN + self.canonical_bytes()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result = self.payload()
        result["policy_hash"] = self.policy_hash
        return result

    @classmethod
    def from_dict(cls, data: Any) -> "TreasuryPolicy":
        if not isinstance(data, dict):
            raise PolicyError("invalid_policy", "policy must be a JSON object")
        expected_keys = set(cls().payload()) | {"policy_hash"}
        missing = expected_keys - set(data)
        unknown = set(data) - expected_keys
        if missing or unknown:
            raise PolicyError(
                "invalid_policy",
                f"policy keys mismatch; missing={sorted(missing)} unknown={sorted(unknown)}",
            )
        stored_hash = data["policy_hash"]
        fields = {key: value for key, value in data.items() if key not in ("schema_version", "policy_hash")}
        if data["schema_version"] != POLICY_SCHEMA_VERSION:
            raise PolicyError("unsupported_policy_schema", f"unsupported schema_version {data['schema_version']!r}")
        for tier_key in ("approval_tiers",):
            if isinstance(fields.get(tier_key), list):
                fields[tier_key] = tuple(tuple(pair) if isinstance(pair, list) else pair for pair in fields[tier_key])
        policy = cls(**fields)
        if not isinstance(stored_hash, str) or stored_hash != policy.policy_hash:
            raise PolicyError("policy_integrity_error", "stored policy hash does not match canonical policy content")
        return policy

    def next_version(self, **changes: Any) -> "TreasuryPolicy":
        """Return version+1 chained to this policy's hash."""
        if "version" in changes or "previous_hash" in changes:
            raise PolicyError("invalid_policy", "next_version manages version and previous_hash itself")
        if "policy_id" in changes and changes["policy_id"] != self.policy_id:
            raise PolicyError("invalid_policy", "a policy chain cannot change policy_id")
        return dataclasses.replace(self, version=self.version + 1, previous_hash=self.policy_hash, **changes)

    def approval_tier(self, amount_zatoshis: int) -> int:
        required = self.approval_tiers[0][1]
        for threshold, approvals in self.approval_tiers:
            if amount_zatoshis >= threshold:
                required = approvals
            else:
                break
        return required

    @property
    def trusted_recipient_lookup(self) -> frozenset[str]:
        return frozenset(self.trusted_recipients)


# ---------------------------------------------------------------------------
# Evaluation context and decision models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InvoicePolicyContext:
    """Structured invoice assessment facts passed into policy evaluation.

    The Invoice Intelligence Layer produces this from its deterministic risk
    and matching results. Only facts are carried here; the policy engine owns
    the mapping to ALLOW / REQUIRE_APPROVAL / BLOCK.
    """

    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    risk_score: int  # 0..100 deterministic score, not a probability
    verification_passed: bool
    reason_codes: tuple[str, ...] = ()
    duplicate_outcome: str = "NO_DUPLICATE"  # NO_DUPLICATE | POSSIBLE_DUPLICATE | LIKELY_DUPLICATE | EXACT_DUPLICATE
    match_outcome: str = "NOT_CHECKED"  # NOT_CHECKED | MATCH | MISMATCH | INCOMPLETE | REQUIRES_REVIEW

    def __post_init__(self) -> None:
        if self.risk_level not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise PolicyError("invalid_context", "invoice risk_level must be LOW/MEDIUM/HIGH/CRITICAL")
        if not _is_int(self.risk_score) or not (0 <= self.risk_score <= 100):
            raise PolicyError("invalid_context", "invoice risk_score must be an integer in 0..100")
        if not isinstance(self.verification_passed, bool):
            raise PolicyError("invalid_context", "invoice verification_passed must be boolean")
        if isinstance(self.reason_codes, (str, bytes)):
            raise PolicyError("invalid_context", "invoice reason_codes must be a sequence of strings")
        try:
            codes = tuple(sorted(set(self.reason_codes)))
        except TypeError as exc:
            raise PolicyError("invalid_context", "invoice reason_codes must be a sequence of strings") from exc
        if any(not isinstance(code, str) or not code for code in codes):
            raise PolicyError("invalid_context", "invoice reason_codes must contain non-empty strings")
        object.__setattr__(self, "reason_codes", codes)
        if self.duplicate_outcome not in ("NO_DUPLICATE", "POSSIBLE_DUPLICATE", "LIKELY_DUPLICATE", "EXACT_DUPLICATE"):
            raise PolicyError("invalid_context", "invalid invoice duplicate_outcome")
        if self.match_outcome not in ("NOT_CHECKED", "MATCH", "MISMATCH", "INCOMPLETE", "REQUIRES_REVIEW"):
            raise PolicyError("invalid_context", "invalid invoice match_outcome")


@dataclass(frozen=True)
class FraudPolicyContext:
    """Structured AI Fraud Intelligence facts passed into policy evaluation.

    Produced by the deterministic risk fusion in Milestone 005. The policy
    engine owns the mapping from these facts to restrictions; an AI result can
    only add blocks/approvals/review and can never authorize a payment.
    ``status != "ASSESSED"`` (INDETERMINATE / MODEL_UNAVAILABLE /
    INVALID_FEATURES / INCOMPATIBLE_SCHEMA) is a fail-safe state and may never
    recommend ``ALLOW``.
    """

    status: str  # ASSESSED | INDETERMINATE | MODEL_UNAVAILABLE | INVALID_FEATURES | INCOMPATIBLE_SCHEMA
    ai_risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN
    ai_risk_score: int | None  # 0..100 anomaly score, not a probability
    combined_risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    recommended_action: str  # ALLOW | REQUIRE_REVIEW | REQUIRE_APPROVAL | BLOCK
    reason_codes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in FRAUD_STATUSES:
            raise PolicyError("invalid_context", "invalid fraud assessment status")
        if self.ai_risk_level not in FRAUD_AI_LEVELS:
            raise PolicyError("invalid_context", "fraud ai_risk_level must be LOW/MEDIUM/HIGH/CRITICAL/UNKNOWN")
        if self.ai_risk_score is not None and (not _is_int(self.ai_risk_score) or not (0 <= self.ai_risk_score <= 100)):
            raise PolicyError("invalid_context", "fraud ai_risk_score must be None or an integer in 0..100")
        if self.combined_risk_level not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise PolicyError("invalid_context", "fraud combined_risk_level must be LOW/MEDIUM/HIGH/CRITICAL")
        if self.recommended_action not in FRAUD_ACTIONS:
            raise PolicyError("invalid_context", "fraud recommended_action must be ALLOW/REQUIRE_REVIEW/REQUIRE_APPROVAL/BLOCK")
        if isinstance(self.reason_codes, (str, bytes)):
            raise PolicyError("invalid_context", "fraud reason_codes must be a sequence of strings")
        try:
            codes = tuple(sorted(set(self.reason_codes)))
        except TypeError as exc:
            raise PolicyError("invalid_context", "fraud reason_codes must be a sequence of strings") from exc
        if any(not isinstance(code, str) or not code for code in codes):
            raise PolicyError("invalid_context", "fraud reason_codes must contain non-empty strings")
        object.__setattr__(self, "reason_codes", codes)
        if self.status == "ASSESSED" and self.ai_risk_level == "UNKNOWN":
            raise PolicyError("invalid_context", "an ASSESSED fraud context must have a concrete ai_risk_level")
        if self.status != "ASSESSED" and self.recommended_action == "ALLOW":
            raise PolicyError("invalid_context", "an unavailable/indeterminate fraud assessment cannot recommend ALLOW")


@dataclass(frozen=True)
class EvaluationContext:
    """Inputs not present in the signed intent.

    The stateful ``PolicyEngine`` derives the spending/history fields from its
    SQLite ledger inside a serialized transaction. The pure evaluator accepts
    them directly, which keeps rule evaluation deterministic and unit-testable.
    The optional ``invoice`` context carries an InvoiceAssessment summary from
    the Invoice Intelligence Layer and ``fraud`` carries an AI Fraud
    Intelligence summary; PolicyEngine accepts only these fields from callers
    and still derives all budget/spending facts from its store.
    """

    daily_spent_zatoshis: int = 0
    monthly_spent_zatoshis: int = 0
    recipient_spent_daily_zatoshis: int = 0
    recipient_spent_monthly_zatoshis: int = 0
    recipient_spent_all_time_zatoshis: int = 0
    recipient_prior_payments: int = 0
    duplicate_invoice_intent_id: str | None = None
    existing_decision_id: str | None = None
    existing_decision_intent_hash: str | None = None
    existing_decision_policy_hash: str | None = None
    invoice: InvoicePolicyContext | None = None
    fraud: FraudPolicyContext | None = None

    def __post_init__(self) -> None:
        for name in (
            "daily_spent_zatoshis",
            "monthly_spent_zatoshis",
            "recipient_spent_daily_zatoshis",
            "recipient_spent_monthly_zatoshis",
            "recipient_spent_all_time_zatoshis",
            "recipient_prior_payments",
        ):
            value = getattr(self, name)
            if not _is_int(value) or value < 0:
                raise PolicyError("invalid_context", f"{name} must be a non-negative integer")
        for name in (
            "duplicate_invoice_intent_id",
            "existing_decision_id",
            "existing_decision_intent_hash",
            "existing_decision_policy_hash",
        ):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise PolicyError("invalid_context", f"{name} must be a string or None")
        if self.invoice is not None and not isinstance(self.invoice, InvoicePolicyContext):
            raise PolicyError("invalid_context", "invoice must be an InvoicePolicyContext or None")
        if self.fraud is not None and not isinstance(self.fraud, FraudPolicyContext):
            raise PolicyError("invalid_context", "fraud must be a FraudPolicyContext or None")


@dataclass(frozen=True)
class SpendingInfo:
    """Deterministic snapshot of the spending/budget facts used in a decision."""

    amount_zatoshis: int
    daily_spent_zatoshis: int
    monthly_spent_zatoshis: int
    recipient_spent_zatoshis: int
    recipient_limit_period: str
    recipient_prior_payments: int
    daily_limit_zatoshis: int | None
    monthly_limit_zatoshis: int | None
    recipient_limit_zatoshis: int | None
    projected_daily_zatoshis: int
    projected_monthly_zatoshis: int
    projected_recipient_zatoshis: int
    daily_remaining_zatoshis: int | None
    monthly_remaining_zatoshis: int | None
    recipient_remaining_zatoshis: int | None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "SpendingInfo":
        if not isinstance(data, dict):
            raise PolicyError("decision_integrity_error", "spending snapshot must be an object")
        try:
            return cls(**data)
        except TypeError as exc:
            raise PolicyError("decision_integrity_error", f"invalid spending snapshot: {exc}") from exc


def _decision_id_for(payload_without_ids: dict[str, Any]) -> str:
    canonical = _canonical_json(payload_without_ids).encode("utf-8")
    return "pd_" + hashlib.sha256(DECISION_ID_DOMAIN + canonical).hexdigest()[:32]


@dataclass(frozen=True)
class PolicyDecision:
    decision_id: str
    intent_id: str | None
    intent_hash: str | None
    intent_invoice_id: str | None
    decision: str
    reason_codes: tuple[str, ...]
    explanation: str
    required_approvals: int
    required_roles: tuple[str, ...]
    allowed_roles: tuple[str, ...]
    policy_id: str
    policy_version: int
    policy_hash: str
    evaluated_at: int
    spending: SpendingInfo

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "intent_id": self.intent_id,
            "intent_hash": self.intent_hash,
            "intent_invoice_id": self.intent_invoice_id,
            "decision": self.decision,
            "reason_codes": list(self.reason_codes),
            "explanation": self.explanation,
            "required_approvals": self.required_approvals,
            "required_roles": list(self.required_roles),
            "allowed_roles": list(self.allowed_roles),
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "evaluated_at": self.evaluated_at,
            "spending": self.spending.to_dict(),
        }

    @property
    def decision_hash(self) -> str:
        return hashlib.sha256(
            DECISION_HASH_DOMAIN + _canonical_json(self.unsigned_dict()).encode("utf-8")
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result = self.unsigned_dict()
        result["decision_hash"] = self.decision_hash
        return result

    @classmethod
    def from_dict(cls, data: Any) -> "PolicyDecision":
        if not isinstance(data, dict):
            raise PolicyError("decision_integrity_error", "decision must be a JSON object")
        expected = set(cls.__dataclass_fields__) - {"spending"} | {"spending", "decision_hash"}
        missing = expected - set(data)
        unknown = set(data) - expected
        if missing or unknown:
            raise PolicyError(
                "decision_integrity_error",
                f"decision keys mismatch; missing={sorted(missing)} unknown={sorted(unknown)}",
            )
        try:
            decision = cls(
                decision_id=data["decision_id"],
                intent_id=data["intent_id"],
                intent_hash=data["intent_hash"],
                intent_invoice_id=data["intent_invoice_id"],
                decision=data["decision"],
                reason_codes=tuple(data["reason_codes"]),
                explanation=data["explanation"],
                required_approvals=data["required_approvals"],
                required_roles=tuple(data["required_roles"]),
                allowed_roles=tuple(data["allowed_roles"]),
                policy_id=data["policy_id"],
                policy_version=data["policy_version"],
                policy_hash=data["policy_hash"],
                evaluated_at=data["evaluated_at"],
                spending=SpendingInfo.from_dict(data["spending"]),
            )
        except (TypeError, ValueError) as exc:
            raise PolicyError("decision_integrity_error", f"invalid decision snapshot: {exc}") from exc
        if data.get("decision_hash") != decision.decision_hash:
            raise PolicyError("decision_integrity_error", "stored decision hash does not match decision content")
        return decision

    @property
    def is_block(self) -> bool:
        return self.decision == DECISION_BLOCK

    @property
    def is_allow(self) -> bool:
        return self.decision == DECISION_ALLOW

    @property
    def requires_approval(self) -> bool:
        return self.decision == DECISION_REQUIRE_APPROVAL

    @property
    def authorizing(self) -> bool:
        return self.decision in (DECISION_ALLOW, DECISION_REQUIRE_APPROVAL)


def build_policy_decision(
    *,
    intent_id: str | None,
    intent_hash: str | None,
    intent_invoice_id: str | None,
    decision: str,
    reason_codes: tuple[str, ...] | list[str],
    explanation: str,
    required_approvals: int,
    required_roles: tuple[str, ...] | list[str],
    allowed_roles: tuple[str, ...] | list[str],
    policy: TreasuryPolicy,
    evaluated_at: int,
    spending: SpendingInfo,
) -> PolicyDecision:
    """Construct a decision with a deterministic ID and hash."""
    if decision not in DECISIONS:
        raise PolicyError("invalid_decision", f"unknown decision {decision!r}")
    normalized = {
        "intent_id": intent_id,
        "intent_hash": intent_hash,
        "intent_invoice_id": intent_invoice_id,
        "decision": decision,
        "reason_codes": tuple(sorted(set(reason_codes))),
        "explanation": explanation,
        "required_approvals": required_approvals,
        "required_roles": tuple(sorted(required_roles)),
        "allowed_roles": tuple(sorted(allowed_roles)),
        "policy_id": policy.policy_id,
        "policy_version": policy.version,
        "policy_hash": policy.policy_hash,
        "evaluated_at": evaluated_at,
    }
    decision_id = _decision_id_for({**normalized, "spending": spending.to_dict()})
    return PolicyDecision(decision_id=decision_id, spending=spending, **normalized)


def explain_decision(decision: str, reason_codes: tuple[str, ...]) -> str:
    parts = [f"{code}: {REASON_MESSAGES.get(code, code)}" for code in reason_codes]
    return f"{decision} — " + "; ".join(parts)
