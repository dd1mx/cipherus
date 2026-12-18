"""Deterministic Treasury Policy Engine.

``evaluate_policy(intent, context, policy, now)`` is a pure function: it does
no I/O, calls no AI, and returns the same ``PolicyDecision`` for identical
inputs. ``PolicyEngine`` adds persistence and atomic budget accounting on top
of a ``PolicyStore``; it never broadcasts transactions itself.
"""

from __future__ import annotations

import dataclasses
import time
from typing import TYPE_CHECKING, Any, Callable

from .address import AddressError, classify_testnet_address
from .approvals import ApprovalPolicy, intent_hash
from .payment_intent import SUPPORTED_ASSET, SUPPORTED_NETWORK, verify_payment_intent
from .policies import (
    AMOUNT_ABOVE_MAXIMUM,
    AMOUNT_BELOW_MINIMUM,
    APPROVAL_CAPACITY_EXCEEDED,
    APPROVAL_REQUIRED,
    ASSET_NOT_ALLOWED,
    BLOCKING_REASON_CODES,
    DAILY_LIMIT_EXCEEDED,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DUPLICATE_INVOICE,
    FRAUD_AI_BLOCK,
    FRAUD_AI_HIGH_RISK,
    FRAUD_AI_HIGH_RISK_EXTRA_APPROVALS,
    FRAUD_AI_INDETERMINATE,
    FRAUD_AI_LOW_RISK,
    FRAUD_AI_MEDIUM_RISK,
    FRAUD_AI_MEDIUM_RISK_EXTRA_APPROVALS,
    FRAUD_AI_MODEL_UNAVAILABLE,
    FRAUD_AI_REVIEW_EXTRA_APPROVALS,
    FRAUD_AI_REVIEW_REQUIRED,
    INVOICE_AMOUNT_MISMATCH,
    INVOICE_CONFLICTING_INSTRUCTIONS,
    INVOICE_CURRENCY_MISMATCH,
    INVOICE_EXACT_DUPLICATE,
    INVOICE_HIGH_RISK_EXTRA_APPROVALS,
    INVOICE_HIGH_RISK,
    INVOICE_ID_MISMATCH,
    INVOICE_LIKELY_DUPLICATE_EXTRA_APPROVALS,
    INVOICE_LIKELY_DUPLICATE,
    INVOICE_LOW_RISK,
    INVOICE_MATCH_REQUIRES_REVIEW,
    INVOICE_MATCH_REVIEW_EXTRA_APPROVALS,
    INVOICE_MEDIUM_RISK_EXTRA_APPROVALS,
    INVOICE_MEDIUM_RISK,
    INVOICE_MISMATCH,
    INVOICE_NETWORK_MISMATCH,
    INVOICE_POSSIBLE_DUPLICATE_EXTRA_APPROVALS,
    INVOICE_POSSIBLE_DUPLICATE,
    INVOICE_PURPOSE_MISMATCH,
    INVOICE_RECIPIENT_MISMATCH,
    INVOICE_RISK_CRITICAL,
    INVOICE_VERIFICATION_FAILED,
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
    SpendingInfo,
    TreasuryPolicy,
    _is_int,
    build_policy_decision,
    explain_decision,
)

if TYPE_CHECKING:  # pragma: no cover
    from .policy_store import PolicyStore


def _require_context(context: EvaluationContext | None) -> EvaluationContext:
    if context is None:
        return EvaluationContext()
    if not isinstance(context, EvaluationContext):
        raise PolicyError("invalid_context", "context must be an EvaluationContext")
    return context


def evaluate_policy(
    intent: dict[str, Any],
    context: EvaluationContext | None = None,
    policy: TreasuryPolicy | None = None,
    now: int | None = None,
    *,
    policy_version_is_active: bool = True,
) -> PolicyDecision:
    """Evaluate ``intent`` against ``policy`` using only the supplied inputs.

    The function is deterministic: identical ``(intent, context, policy, now)``
    inputs produce an equal ``PolicyDecision`` including the same decision ID.
    """
    if not isinstance(policy, TreasuryPolicy):
        raise PolicyError("invalid_policy", "policy must be a TreasuryPolicy")
    ctx = _require_context(context)
    current = int(time.time()) if now is None else now
    if not _is_int(current) or current < 0:
        raise PolicyError("invalid_evaluation_time", "now must be a non-negative integer Unix timestamp")

    reasons: set[str] = set()
    intent_dict = intent if isinstance(intent, dict) else {}
    raw_intent_id = intent_dict.get("intent_id")
    intent_id = raw_intent_id if isinstance(raw_intent_id, str) else None
    raw_invoice_id = intent_dict.get("invoice_id")
    invoice_id = raw_invoice_id if isinstance(raw_invoice_id, str) else None
    computed_hash: str | None = None
    try:
        computed_hash = intent_hash(intent)  # type: ignore[arg-type]
    except Exception:
        computed_hash = None

    # 1. Intent structure, signature, network, asset and expiry.
    verification = verify_payment_intent(intent, now=current)  # type: ignore[arg-type]
    if not verification.valid:
        if verification.code == "expired":
            reasons.add(INTENT_EXPIRED)
        elif verification.code == "not_yet_valid":
            reasons.add(INTENT_NOT_YET_VALID)
        else:
            reasons.add(INTENT_INVALID)

    raw_network = intent_dict.get("network")
    raw_asset = intent_dict.get("asset")
    if raw_network not in policy.allowed_networks:
        reasons.add(NETWORK_NOT_ALLOWED)
    if raw_network != SUPPORTED_NETWORK:
        reasons.add(UNSUPPORTED_NETWORK)
    if raw_asset not in policy.allowed_assets:
        reasons.add(ASSET_NOT_ALLOWED)
    if raw_asset != SUPPORTED_ASSET:
        reasons.add(UNSUPPORTED_ASSET)

    expires_at = intent_dict.get("expires_at")
    if _is_int(expires_at) and current >= expires_at:
        reasons.add(INTENT_EXPIRED)

    # 2. Policy validity and version status.
    if not policy_version_is_active:
        reasons.add(POLICY_VERSION_NOT_ACTIVE)
    if policy.effective_from is not None and current < policy.effective_from:
        reasons.add(POLICY_NOT_YET_ACTIVE)
    if policy.expires_at is not None and current >= policy.expires_at:
        reasons.add(POLICY_EXPIRED)

    # 3. Reused/duplicate identifiers.
    if ctx.existing_decision_id is not None:
        if ctx.existing_decision_intent_hash != computed_hash:
            reasons.add(INTENT_REUSED)
        elif ctx.existing_decision_policy_hash != policy.policy_hash:
            reasons.add(POLICY_SUPERSEDED)
        else:
            reasons.add(INTENT_ALREADY_DECIDED)
    if policy.block_duplicate_invoice and ctx.duplicate_invoice_intent_id is not None:
        reasons.add(DUPLICATE_INVOICE)

    # 4. Recipient security: only an explicit trusted list reduces approvals.
    recipient = intent_dict.get("recipient_address")
    recipient_str = recipient if isinstance(recipient, str) else None
    trusted = recipient_str is not None and recipient_str in policy.trusted_recipient_lookup
    first_time = ctx.recipient_prior_payments == 0
    if recipient_str is not None:
        if trusted:
            reasons.add(TRUSTED_RECIPIENT)
        elif first_time:
            reasons.add(NEW_RECIPIENT)
        else:
            reasons.add(RETURNING_UNTRUSTED_RECIPIENT)

    address_info = verification.address
    if address_info is None and recipient_str is not None and verification.code not in ("invalid_signature",):
        try:
            address_info = classify_testnet_address(recipient_str)
        except AddressError:
            address_info = None
    if address_info is not None and not policy.allow_transparent_recipients and not address_info.is_shielded:
        reasons.add(TRANSPARENT_RECIPIENT_NOT_ALLOWED)

    # 5. Amount, spending limits and approval requirements.
    raw_amount = intent_dict.get("amount")
    amount_valid = _is_int(raw_amount) and raw_amount > 0
    amount = raw_amount if amount_valid else 0
    if _is_int(raw_amount):
        if raw_amount < policy.min_amount_zatoshis:
            reasons.add(AMOUNT_BELOW_MINIMUM)
        if raw_amount > policy.max_amount_zatoshis:
            reasons.add(AMOUNT_ABOVE_MAXIMUM)

    if policy.recipient_limit_period == "daily":
        recipient_spent = ctx.recipient_spent_daily_zatoshis
    elif policy.recipient_limit_period == "monthly":
        recipient_spent = ctx.recipient_spent_monthly_zatoshis
    else:
        recipient_spent = ctx.recipient_spent_all_time_zatoshis

    projected_daily = ctx.daily_spent_zatoshis + amount
    projected_monthly = ctx.monthly_spent_zatoshis + amount
    projected_recipient = recipient_spent + amount
    if amount_valid:
        if policy.daily_limit_zatoshis is not None and projected_daily > policy.daily_limit_zatoshis:
            reasons.add(DAILY_LIMIT_EXCEEDED)
        if policy.monthly_limit_zatoshis is not None and projected_monthly > policy.monthly_limit_zatoshis:
            reasons.add(MONTHLY_LIMIT_EXCEEDED)
        if policy.recipient_limit_zatoshis is not None and projected_recipient > policy.recipient_limit_zatoshis:
            reasons.add(RECIPIENT_LIMIT_EXCEEDED)

    tier_required = policy.approval_tier(amount) if amount_valid else 0
    if trusted:
        computed_required = max(0, tier_required - policy.trusted_recipient_approval_reduction)
    elif first_time:
        computed_required = tier_required + policy.new_recipient_extra_approvals
    else:
        computed_required = tier_required + policy.returning_untrusted_extra_approvals
    computed_required = max(computed_required, len(policy.required_approval_roles))

    # 5b. Invoice Intelligence context. An invoice assessment can only add
    # blocks or additional approval requirements; it can never override an
    # explicit TreasuryPolicy BLOCK or lower the treasury-required approvals.
    restrictions_extra = 0
    if ctx.invoice is not None:
        inv = ctx.invoice
        invoice_extra = 0
        if not inv.verification_passed:
            reasons.add(INVOICE_VERIFICATION_FAILED)
        if inv.risk_level == "CRITICAL":
            reasons.add(INVOICE_RISK_CRITICAL)
        elif inv.risk_level == "HIGH":
            reasons.add(INVOICE_HIGH_RISK)
            invoice_extra = max(invoice_extra, INVOICE_HIGH_RISK_EXTRA_APPROVALS)
        elif inv.risk_level == "MEDIUM":
            reasons.add(INVOICE_MEDIUM_RISK)
            invoice_extra = max(invoice_extra, INVOICE_MEDIUM_RISK_EXTRA_APPROVALS)
        else:
            reasons.add(INVOICE_LOW_RISK)

        if inv.duplicate_outcome == "EXACT_DUPLICATE":
            reasons.add(INVOICE_EXACT_DUPLICATE)
        elif inv.duplicate_outcome == "LIKELY_DUPLICATE":
            reasons.add(INVOICE_LIKELY_DUPLICATE)
            invoice_extra = max(invoice_extra, INVOICE_LIKELY_DUPLICATE_EXTRA_APPROVALS)
        elif inv.duplicate_outcome == "POSSIBLE_DUPLICATE":
            reasons.add(INVOICE_POSSIBLE_DUPLICATE)
            invoice_extra = max(invoice_extra, INVOICE_POSSIBLE_DUPLICATE_EXTRA_APPROVALS)

        match_code_map = {
            "RECIPIENT_MISMATCH": INVOICE_RECIPIENT_MISMATCH,
            "AMOUNT_MISMATCH": INVOICE_AMOUNT_MISMATCH,
            "NETWORK_MISMATCH": INVOICE_NETWORK_MISMATCH,
            "CURRENCY_MISMATCH": INVOICE_CURRENCY_MISMATCH,
            "INVOICE_ID_MISMATCH": INVOICE_ID_MISMATCH,
            "PURPOSE_MISMATCH": INVOICE_PURPOSE_MISMATCH,
            "CONFLICTING_PAYMENT_INSTRUCTIONS": INVOICE_CONFLICTING_INSTRUCTIONS,
        }
        if "CONFLICTING_PAYMENT_INSTRUCTIONS" in inv.reason_codes:
            reasons.add(INVOICE_CONFLICTING_INSTRUCTIONS)
            reasons.add(INVOICE_MISMATCH)
        if inv.match_outcome == "MISMATCH":
            reasons.add(INVOICE_MISMATCH)
            for code in inv.reason_codes:
                mapped = match_code_map.get(code)
                if mapped is not None:
                    reasons.add(mapped)
        elif inv.match_outcome in ("INCOMPLETE", "REQUIRES_REVIEW"):
            reasons.add(INVOICE_MATCH_REQUIRES_REVIEW)
            invoice_extra = max(invoice_extra, INVOICE_MATCH_REVIEW_EXTRA_APPROVALS)

        restrictions_extra = max(restrictions_extra, invoice_extra)

    # 5c. AI Fraud Intelligence context (Milestone 005). The AI layer can only
    # add restrictions: it never authorizes a payment, never lowers treasury
    # requirements and never overrides an explicit BLOCK. Invoice and fraud
    # extra-approval requirements are combined with max() (no double counting).
    if ctx.fraud is not None:
        fr = ctx.fraud
        fraud_extra = 0
        if fr.status != "ASSESSED":
            reasons.add(FRAUD_AI_INDETERMINATE)
            if fr.status == "MODEL_UNAVAILABLE":
                reasons.add(FRAUD_AI_MODEL_UNAVAILABLE)
            fraud_extra = max(fraud_extra, FRAUD_AI_REVIEW_EXTRA_APPROVALS)
        if fr.recommended_action == "BLOCK" or fr.combined_risk_level == "CRITICAL":
            reasons.add(FRAUD_AI_BLOCK)
            fraud_extra = 0
        elif fr.combined_risk_level == "HIGH":
            reasons.add(FRAUD_AI_HIGH_RISK)
            fraud_extra = max(fraud_extra, FRAUD_AI_HIGH_RISK_EXTRA_APPROVALS)
        elif fr.combined_risk_level == "MEDIUM":
            reasons.add(FRAUD_AI_MEDIUM_RISK)
            fraud_extra = max(fraud_extra, FRAUD_AI_MEDIUM_RISK_EXTRA_APPROVALS)
        else:
            reasons.add(FRAUD_AI_LOW_RISK)
        if fr.recommended_action == "REQUIRE_REVIEW":
            reasons.add(FRAUD_AI_REVIEW_REQUIRED)
            fraud_extra = max(fraud_extra, FRAUD_AI_REVIEW_EXTRA_APPROVALS)
        elif fr.recommended_action == "REQUIRE_APPROVAL":
            fraud_extra = max(fraud_extra, FRAUD_AI_HIGH_RISK_EXTRA_APPROVALS)
        restrictions_extra = max(restrictions_extra, fraud_extra)

    computed_required += restrictions_extra

    if amount_valid and computed_required > len(policy.allowed_approval_roles):
        reasons.add(APPROVAL_CAPACITY_EXCEEDED)

    spending = SpendingInfo(
        amount_zatoshis=amount,
        daily_spent_zatoshis=ctx.daily_spent_zatoshis,
        monthly_spent_zatoshis=ctx.monthly_spent_zatoshis,
        recipient_spent_zatoshis=recipient_spent,
        recipient_limit_period=policy.recipient_limit_period,
        recipient_prior_payments=ctx.recipient_prior_payments,
        daily_limit_zatoshis=policy.daily_limit_zatoshis,
        monthly_limit_zatoshis=policy.monthly_limit_zatoshis,
        recipient_limit_zatoshis=policy.recipient_limit_zatoshis,
        projected_daily_zatoshis=projected_daily,
        projected_monthly_zatoshis=projected_monthly,
        projected_recipient_zatoshis=projected_recipient,
        daily_remaining_zatoshis=(
            policy.daily_limit_zatoshis - projected_daily if policy.daily_limit_zatoshis is not None else None
        ),
        monthly_remaining_zatoshis=(
            policy.monthly_limit_zatoshis - projected_monthly if policy.monthly_limit_zatoshis is not None else None
        ),
        recipient_remaining_zatoshis=(
            policy.recipient_limit_zatoshis - projected_recipient
            if policy.recipient_limit_zatoshis is not None
            else None
        ),
    )

    # 6. Decide. Any blocking reason wins; otherwise required approvals choose
    # between REQUIRE_APPROVAL and ALLOW.
    block_reasons = reasons & BLOCKING_REASON_CODES
    if block_reasons:
        decision_type = DECISION_BLOCK
        final_reasons = sorted(reasons)
        required_approvals = 0
        required_roles: tuple[str, ...] = ()
        allowed_roles: tuple[str, ...] = ()
    elif computed_required > 0:
        decision_type = DECISION_REQUIRE_APPROVAL
        reasons.add(APPROVAL_REQUIRED)
        final_reasons = sorted(reasons)
        required_approvals = computed_required
        required_roles = policy.required_approval_roles
        allowed_roles = policy.allowed_approval_roles
    else:
        decision_type = DECISION_ALLOW
        reasons.add(POLICY_ALLOWED)
        final_reasons = sorted(reasons)
        required_approvals = 0
        required_roles = ()
        allowed_roles = ()

    explanation = explain_decision(decision_type, tuple(final_reasons))
    return build_policy_decision(
        intent_id=intent_id,
        intent_hash=computed_hash,
        intent_invoice_id=invoice_id,
        decision=decision_type,
        reason_codes=final_reasons,
        explanation=explanation,
        required_approvals=required_approvals,
        required_roles=required_roles,
        allowed_roles=allowed_roles,
        policy=policy,
        evaluated_at=current,
        spending=spending,
    )


class PolicyEngine:
    """Stateful policy evaluation with atomic persistence and budget reservations.

    Budget and recipient history always come from the store; callers cannot
    supply or spoof them. Passing a non-default ``context`` is rejected so a
    caller cannot bypass the ledger accidentally.
    """

    def __init__(
        self,
        store: "PolicyStore",
        *,
        policy_id: str = "cipherus-treasury",
        clock: Callable[[], float] = time.time,
    ):
        self.store = store
        self.policy_id = policy_id
        self._clock = clock

    def _now(self, now: int | None) -> int:
        return int(self._clock()) if now is None else now

    def current_policy(self) -> TreasuryPolicy:
        return self.store.get_active_policy(self.policy_id)

    def evaluate(
        self,
        intent: dict[str, Any],
        context: EvaluationContext | None = None,
        policy_version: int | None = None,
        *,
        now: int | None = None,
    ) -> PolicyDecision:
        """Evaluate, persist and (if authorizing) reserve budget atomically.

        Missing or corrupted policy data raises ``PolicyError`` (fail closed)
        and never returns an allowing decision.

        ``context`` may carry only ``InvoicePolicyContext`` and/or
        ``FraudPolicyContext``; all spending, recipient-history and
        duplicate-invoice facts are still derived from the store inside the
        serialized transaction.
        """
        invoice_context = None
        fraud_context = None
        if context is not None:
            if not isinstance(context, EvaluationContext):
                raise PolicyError("invalid_context", "context must be an EvaluationContext")
            if dataclasses.replace(context, invoice=None, fraud=None) != EvaluationContext():
                raise PolicyError(
                    "external_context_not_allowed",
                    "PolicyEngine derives spending/recipient context from its store; only invoice and fraud context may be supplied",
                )
            invoice_context = context.invoice
            fraud_context = context.fraud
        if policy_version is not None and (not _is_int(policy_version) or policy_version < 1):
            raise PolicyError("invalid_policy", "policy_version must be a positive integer or None")
        current = self._now(now)
        if not _is_int(current) or current < 0:
            raise PolicyError("invalid_evaluation_time", "now must be a non-negative integer Unix timestamp")

        with self.store.atomic() as conn:
            active = self.store.get_active_policy_conn(conn, self.policy_id)
            selected = (
                active
                if policy_version is None
                else self.store.get_policy_conn(conn, self.policy_id, policy_version)
            )
            is_active = selected.version == active.version and selected.policy_hash == active.policy_hash

            intent_dict = intent if isinstance(intent, dict) else {}
            raw_intent_id = intent_dict.get("intent_id")
            existing = (
                self.store.first_decision_for_intent_conn(conn, raw_intent_id)
                if isinstance(raw_intent_id, str)
                else None
            )
            try:
                digest: str | None = intent_hash(intent)  # type: ignore[arg-type]
            except Exception:
                digest = None

            if existing is not None:
                same_hash = digest is not None and existing.intent_hash == digest
                same_policy = (
                    existing.policy_id == selected.policy_id
                    and existing.policy_version == selected.version
                    and existing.policy_hash == selected.policy_hash
                )
                if same_hash and same_policy:
                    if existing.is_block:
                        # A blocked decision stays blocked for this intent.
                        return existing
                    expires_at = intent_dict.get("expires_at")
                    policy_time_valid = (
                        (selected.effective_from is None or current >= selected.effective_from)
                        and (selected.expires_at is None or current < selected.expires_at)
                    )
                    intent_time_valid = not (_is_int(expires_at) and current >= expires_at)
                    if policy_time_valid and intent_time_valid:
                        # Idempotent return of the existing decision. Budget
                        # was reserved (or not) when that decision was made.
                        return existing
                    # The policy window or the intent validity has closed since
                    # the authorizing decision. Never keep returning ALLOW.
                    ctx = self._build_context(
                        conn, intent_dict, current, include_duplicate_invoice=False,
                        invoice_context=invoice_context, fraud_context=fraud_context,
                    )
                    decision = evaluate_policy(intent, ctx, selected, current, policy_version_is_active=is_active)
                    self.store.insert_decision_conn(conn, decision, created_at=current)
                    return decision
                # Same intent_id with a different payload, or a different
                # active policy: never silently re-authorize.
                ctx = self._build_context(
                    conn, intent_dict, current, include_duplicate_invoice=False,
                    invoice_context=invoice_context, fraud_context=fraud_context,
                )
                ctx = dataclasses.replace(
                    ctx,
                    existing_decision_id=existing.decision_id,
                    existing_decision_intent_hash=existing.intent_hash,
                    existing_decision_policy_hash=existing.policy_hash,
                )
                decision = evaluate_policy(intent, ctx, selected, current, policy_version_is_active=is_active)
                self.store.insert_decision_conn(conn, decision, created_at=current)
                return decision

            ctx = self._build_context(
                conn, intent_dict, current, include_duplicate_invoice=True,
                invoice_context=invoice_context, fraud_context=fraud_context,
            )
            decision = evaluate_policy(intent, ctx, selected, current, policy_version_is_active=is_active)
            self.store.insert_decision_conn(conn, decision, created_at=current)
            if decision.authorizing:
                expires_at = intent_dict.get("expires_at")
                reservation_expiry = expires_at if _is_int(expires_at) else current
                recipient_address = intent_dict.get("recipient_address")
                self.store.reserve_budget_conn(
                    conn,
                    decision,
                    recipient_address=recipient_address if isinstance(recipient_address, str) else "",
                    expires_at=reservation_expiry,
                    now=current,
                )
            return decision

    def _build_context(
        self,
        conn: Any,
        intent: dict[str, Any],
        now: int,
        *,
        include_duplicate_invoice: bool,
        invoice_context: Any = None,
        fraud_context: Any = None,
    ) -> EvaluationContext:
        recipient = intent.get("recipient_address") if isinstance(intent, dict) else None
        invoice_id = intent.get("invoice_id") if isinstance(intent, dict) else None
        ctx = self.store.spending_context_conn(
            conn,
            recipient if isinstance(recipient, str) else None,
            invoice_id if (include_duplicate_invoice and isinstance(invoice_id, str)) else None,
            now,
        )
        if invoice_context is not None:
            ctx = dataclasses.replace(ctx, invoice=invoice_context)
        if fraud_context is not None:
            ctx = dataclasses.replace(ctx, fraud=fraud_context)
        return ctx

    # -- decision lookup / authorization checks --------------------------

    def get_decision(self, decision_id: str) -> PolicyDecision:
        return self.store.get_decision(decision_id)

    def assert_decision_usable_for_payment(
        self,
        intent: dict[str, Any],
        decision_id: str,
        *,
        now: int | None = None,
    ) -> PolicyDecision:
        """Raise ``PolicyError`` unless the decision is current and authorizing."""
        current = self._now(now)
        decision = self.store.get_decision(decision_id)
        if not isinstance(intent, dict):
            raise PolicyError("intent_mismatch", "intent must be an object")
        try:
            digest = intent_hash(intent)
        except Exception as exc:
            raise PolicyError("intent_mismatch", f"cannot hash intent: {exc}") from exc
        if decision.intent_id != intent.get("intent_id") or decision.intent_hash != digest:
            raise PolicyError("decision_intent_mismatch", "decision is bound to a different intent")
        if not decision.authorizing:
            raise PolicyError("policy_blocked", "policy decision is BLOCK and cannot authorize payment")
        if decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals < 1:
            raise PolicyError("decision_integrity_error", "REQUIRE_APPROVAL decision has no required approvals")
        active = self.store.get_active_policy(self.policy_id)
        if (
            decision.policy_id != active.policy_id
            or decision.policy_version != active.version
            or decision.policy_hash != active.policy_hash
        ):
            raise PolicyError(
                "policy_superseded",
                "policy decision was made under a different policy version; a new intent is required",
            )
        if active.effective_from is not None and current < active.effective_from:
            raise PolicyError("policy_not_yet_active", "active policy is not yet effective")
        if active.expires_at is not None and current >= active.expires_at:
            raise PolicyError("policy_expired", "active policy version has expired")
        return decision

    def approval_policy_for(self, decision: PolicyDecision) -> ApprovalPolicy:
        if not isinstance(decision, PolicyDecision):
            raise PolicyError("invalid_decision", "decision must be a PolicyDecision")
        if decision.decision == DECISION_BLOCK:
            raise PolicyError("policy_blocked", "BLOCK decision cannot be approved")
        if decision.decision == DECISION_ALLOW:
            raise PolicyError("approvals_not_required", "ALLOW decision requires no approvals")
        return ApprovalPolicy(
            allowed_roles=frozenset(decision.allowed_roles),
            min_approvals=decision.required_approvals,
            required_roles=tuple(decision.required_roles),
        )

    # -- budget lifecycle -------------------------------------------------

    def mark_spending_committed(self, decision_id: str, *, now: int | None = None) -> None:
        self.store.mark_spending_committed(decision_id, now=self._now(now))

    def mark_spending_released(self, decision_id: str, *, now: int | None = None) -> None:
        self.store.mark_spending_released(decision_id, now=self._now(now))
