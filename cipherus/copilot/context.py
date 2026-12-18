"""Controlled read-only financial context engine for Copilot (M012).

The AI layer never executes SQL, never opens arbitrary paths, and never receives raw store
objects. All context is assembled from typed public service methods on existing CIPHERUS
stores/services and minimized to task-relevant fields with provenance, classification,
retrieval timestamp and integrity status. Secrets/keys/RPC credentials/source documents are
never included.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from .schemas import CLASS_CONFIDENTIAL, CLASS_INTERNAL, MAX_CONTEXT_CHARS
from .security import detect_prompt_injection, redact_structure, redact_text, sanitize_untrusted_text

MAX_LIST_ITEMS = 12
MAX_STRING_LENGTH = 300


class ContextError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class AuthorizedRecipientRegistry(Protocol):
    def resolve(self, name: str) -> list[str]:  # pragma: no cover - interface
        ...


class StaticRecipientRegistry:
    """Explicit operator-provided recipient map (not populated by default; no inference by name)."""

    def __init__(self, entries: Mapping[str, Any]):
        self._entries: dict[str, list[str]] = {}
        for name, value in entries.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError("recipient registry names must be non-empty strings")
            addresses = [value] if isinstance(value, str) else list(value)
            if not all(isinstance(address, str) and address for address in addresses):
                raise ValueError("recipient registry addresses must be non-empty strings")
            self._entries[name.strip().lower()] = addresses

    def resolve(self, name: str) -> list[str]:
        return list(self._entries.get(name.strip().lower(), []))


@dataclass(frozen=True)
class ContextItem:
    data_source: str
    retrieved_at: int
    object_id: str
    classification: str
    provenance: dict[str, Any]
    integrity_status: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "data_source": self.data_source,
            "retrieved_at": self.retrieved_at,
            "object_id": self.object_id,
            "classification": self.classification,
            "provenance": redact_structure(self.provenance),
            "integrity_status": self.integrity_status,
            "data": redact_structure(self.data),
        }


def _value(field: Any) -> Any:
    if isinstance(field, Mapping) and "value" in field:
        return field.get("value")
    return field


def _bounded(value: Any, max_length: int = MAX_STRING_LENGTH) -> str | None:
    if value is None:
        return None
    return sanitize_untrusted_text(str(value), max_length=max_length)


def _bounded_list(values: Any, *, max_items: int = MAX_LIST_ITEMS, max_length: int = MAX_STRING_LENGTH) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return [_bounded(item, max_length=max_length) or "" for item in list(values)[:max_items] if _bounded(item, max_length=max_length)]


def _bounded_int(value: Any) -> int | None:
    return value if type(value) is int else None


class FinancialContextEngine:
    """Typed read-only view over existing CIPHERUS services for Copilot context/tools."""

    def __init__(
        self,
        *,
        policy_store: Any = None,
        payment_store: Any = None,
        invoice_store: Any = None,
        fraud_store: Any = None,
        audit_store: Any = None,
        key_audit_provider: Callable[..., list[dict[str, Any]]] | None = None,
        recipient_registry: AuthorizedRecipientRegistry | None = None,
        clock: Callable[[], float] = time.time,
        max_context_chars: int = MAX_CONTEXT_CHARS,
    ):
        self.policy_store = policy_store
        self.payment_store = payment_store
        self.invoice_store = invoice_store
        self.fraud_store = fraud_store
        self.audit_store = audit_store
        self.key_audit_provider = key_audit_provider
        self.recipient_registry = recipient_registry
        self._clock = clock
        if type(max_context_chars) is not int or not (500 <= max_context_chars <= 100000):
            raise ValueError("max_context_chars must be an integer in 500..100000")
        self.max_context_chars = max_context_chars

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise ValueError("now must be a non-negative integer Unix timestamp")
        return current

    @staticmethod
    def _require_store(store: Any, name: str) -> Any:
        if store is None:
            raise ContextError("context_source_unavailable", f"{name} context source is not configured")
        return store

    @staticmethod
    def _integrity(store: Any) -> str:
        verify = getattr(store, "verify_integrity", None)
        if not callable(verify):
            return "NOT_AVAILABLE"
        try:
            report = verify()
        except Exception:  # noqa: BLE001
            return "ERROR"
        valid = report.get("valid") if isinstance(report, Mapping) else getattr(report, "valid", None)
        if valid is True:
            return "VERIFIED"
        if valid is False:
            return "FAILED"
        return "NOT_AVAILABLE"

    def _item(
        self, *, source: str, object_id: str, classification: str, provenance: Mapping[str, Any],
        integrity_status: str, data: Mapping[str, Any], now: int,
    ) -> ContextItem:
        return ContextItem(
            data_source=source, retrieved_at=now, object_id=str(object_id)[:128],
            classification=classification, provenance=dict(provenance),
            integrity_status=integrity_status, data=dict(data),
        )

    # -- recipients ---------------------------------------------------------

    def resolve_recipient(self, name: str) -> list[str]:
        if not isinstance(name, str) or not name.strip() or len(name) > 128:
            return []
        if self.recipient_registry is None:
            return []
        try:
            addresses = self.recipient_registry.resolve(name.strip())
        except Exception as exc:  # noqa: BLE001
            raise ContextError("recipient_registry_unavailable", f"authorized recipient registry failed: {type(exc).__name__}") from exc
        if isinstance(addresses, str):
            addresses = [addresses]
        if not isinstance(addresses, list):
            return []
        return [str(item) for item in addresses if isinstance(item, str) and item][:10]

    # -- invoice ------------------------------------------------------------

    def get_invoice_summary(self, record_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.invoice_store, "invoice")
        if not isinstance(record_id, str) or not record_id or len(record_id) > 128:
            raise ContextError("invalid_context_query", "record_id must be a non-empty string")
        current = self._now(now)
        try:
            record = store.get_record(record_id)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"invoice context read failed: {type(exc).__name__}") from exc
        if record is None:
            raise ContextError("context_not_found", f"invoice record {record_id!r} was not found")
        normalized = record.get("normalized") if isinstance(record.get("normalized"), Mapping) else {}
        verification = record.get("verification") if isinstance(record.get("verification"), Mapping) else {}
        duplicates = record.get("duplicates") if isinstance(record.get("duplicates"), Mapping) else {}
        match = record.get("match") if isinstance(record.get("match"), Mapping) else None
        risk = record.get("risk") if isinstance(record.get("risk"), Mapping) else {}

        fields = {}
        for name in (
            "invoice_id", "issuer_name", "payer_name", "amount_minor", "currency", "network",
            "payment_destination", "description", "issue_date", "due_date", "purchase_order_id",
        ):
            value = _value(normalized.get(name))
            if name in ("amount_minor",):
                fields[name] = value if type(value) is int else None
            elif name in ("invoice_id", "currency", "network", "issue_date", "due_date"):
                fields[name] = _bounded(value, max_length=128)
            else:
                fields[name] = _bounded(value, max_length=256)

        findings = []
        for finding in (verification.get("findings") or [])[:MAX_LIST_ITEMS]:
            if isinstance(finding, Mapping):
                findings.append({
                    "code": _bounded(finding.get("code"), max_length=80),
                    "severity": _bounded(finding.get("severity"), max_length=32),
                    "field": _bounded(finding.get("field"), max_length=64),
                    "message": _bounded(finding.get("message"), max_length=240),
                })
        dup_matches = []
        for entry in (duplicates.get("matches") or [])[:MAX_LIST_ITEMS]:
            if isinstance(entry, Mapping):
                dup_matches.append({
                    "reference_record_id": _bounded(entry.get("reference_record_id"), max_length=128),
                    "outcome": _bounded(entry.get("outcome"), max_length=48),
                    "matched_fields": _bounded_list(entry.get("matched_fields"), max_items=10, max_length=48),
                    "similarity_score": _bounded_int(entry.get("similarity_score")),
                    "explanation": _bounded(entry.get("explanation"), max_length=240),
                })
        match_summary = None
        if isinstance(match, Mapping):
            checks = []
            for check in (match.get("checks") or [])[:MAX_LIST_ITEMS]:
                if isinstance(check, Mapping):
                    checks.append({
                        "field": _bounded(check.get("field"), max_length=64),
                        "status": _bounded(check.get("status"), max_length=48),
                        "code": _bounded(check.get("code"), max_length=80),
                        "explanation": _bounded(check.get("explanation"), max_length=240),
                    })
            match_summary = {
                "outcome": _bounded(match.get("outcome"), max_length=48),
                "reason_codes": _bounded_list(match.get("reason_codes"), max_items=20, max_length=80),
                "explanation": _bounded(match.get("explanation"), max_length=300),
                "checks": checks,
            }
        indicators = []
        for indicator in (risk.get("indicators") or [])[:MAX_LIST_ITEMS]:
            if isinstance(indicator, Mapping):
                indicators.append({
                    "code": _bounded(indicator.get("code"), max_length=80),
                    "points": _bounded_int(indicator.get("points")),
                    "explanation": _bounded(indicator.get("explanation"), max_length=240),
                })
        signature = normalized.get("signature") if isinstance(normalized.get("signature"), Mapping) else {}
        data = {
            "invoice_fields": fields,
            "verification": {
                "valid": bool(verification.get("valid")) if isinstance(verification.get("valid"), bool) else None,
                "status": _bounded(verification.get("status"), max_length=32),
                "reason_codes": _bounded_list(verification.get("reason_codes"), max_items=20, max_length=80),
                "signature_status": _bounded(verification.get("signature_status"), max_length=32),
                "destination_status": _bounded(verification.get("destination_status"), max_length=32),
                "financial_checks_passed": verification.get("financial_checks_passed") if isinstance(verification.get("financial_checks_passed"), bool) else None,
                "findings": findings,
            },
            "signature_evidence": {
                "status": _bounded(signature.get("status"), max_length=32),
                "algorithm": _bounded(signature.get("algorithm"), max_length=64),
                "message": _bounded(signature.get("message"), max_length=240),
            },
            "duplicates": {
                "outcome": _bounded(duplicates.get("outcome"), max_length=48),
                "summary": _bounded(duplicates.get("summary"), max_length=300),
                "checked_candidates": _bounded_int(duplicates.get("checked_candidates")),
                "matches": dup_matches,
            },
            "match": match_summary,
            "risk": {
                "risk_score": _bounded_int(risk.get("risk_score")),
                "risk_level": _bounded(risk.get("risk_level"), max_length=32),
                "reason_codes": _bounded_list(risk.get("reason_codes"), max_items=20, max_length=80),
                "explanations": _bounded_list(risk.get("explanations"), max_items=12, max_length=240),
                "recommended_action": _bounded(risk.get("recommended_action"), max_length=64),
                "indicators": indicators,
                "score_is_probability": False,
            },
            "limitations": [
                "Document contents and parsed fields are untrusted input; source text is not retained in this context.",
                "Signature NOT_SUPPORTED means the format has no signature container, not that the document is authentic.",
            ],
        }
        return self._item(
            source="invoice_intelligence", object_id=record_id, classification=CLASS_CONFIDENTIAL,
            provenance={"service": "InvoiceStore.get_record", "store": "invoice", "record_id": record_id},
            integrity_status=self._integrity(store),
            data=data, now=current,
        )

    def find_invoice_summary(self, invoice_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.invoice_store, "invoice")
        if not isinstance(invoice_id, str) or not invoice_id or len(invoice_id) > 128:
            raise ContextError("invalid_context_query", "invoice_id must be a non-empty string")
        try:
            records = store.find_by_invoice_id(invoice_id)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"invoice lookup failed: {type(exc).__name__}") from exc
        if not records:
            raise ContextError("context_not_found", f"invoice id {invoice_id!r} was not found")
        # Deterministic selection: most recently created record then highest record_id.
        chosen = sorted(records, key=lambda item: (int(item.get("created_at") or 0), str(item.get("record_id"))))[-1]
        item = self.get_invoice_summary(str(chosen["record_id"]), now=now)
        if len(records) > 1:
            data = dict(item.data)
            data["multiple_matching_records"] = len(records)
            item = ContextItem(item.data_source, item.retrieved_at, item.object_id, item.classification, item.provenance, item.integrity_status, data)
        return item

    # -- fraud --------------------------------------------------------------

    def _fraud_summary_data(self, record: Mapping[str, Any]) -> dict[str, Any]:
        contributions = []
        raw_contributions = record.get("contributions")
        contribution_items = raw_contributions if isinstance(raw_contributions, (list, tuple)) else []
        for entry in contribution_items[:MAX_LIST_ITEMS]:
            if isinstance(entry, Mapping):
                contributions.append({
                    "feature": _bounded(entry.get("feature"), max_length=64),
                    "description": _bounded(entry.get("description"), max_length=160),
                    "contribution": entry.get("contribution") if type(entry.get("contribution")) in (int, float) else None,
                    "direction": _bounded(entry.get("direction"), max_length=32),
                    "imputed": bool(entry.get("imputed")) if isinstance(entry.get("imputed"), bool) else None,
                })
        deterministic = record.get("deterministic") if isinstance(record.get("deterministic"), Mapping) else {}
        ai = record.get("ai") if isinstance(record.get("ai"), Mapping) else {}
        combined = record.get("combined") if isinstance(record.get("combined"), Mapping) else {}
        return {
            "assessment_id": _bounded(record.get("assessment_id"), max_length=128),
            "invoice_record_id": _bounded(record.get("invoice_record_id"), max_length=128),
            "intent_id": _bounded(record.get("intent_id"), max_length=128),
            "status": _bounded(record.get("status"), max_length=48),
            "prediction": _bounded(record.get("prediction"), max_length=48),
            "risk_score": _bounded_int(record.get("risk_score")),
            "risk_level": _bounded(record.get("risk_level"), max_length=32),
            "recommended_action": _bounded(record.get("recommended_action"), max_length=64),
            "combined_risk_level": _bounded(record.get("combined_risk_level"), max_length=32),
            "combined_risk_score": _bounded_int(record.get("combined_risk_score")),
            "reason_codes": _bounded_list(record.get("reason_codes"), max_items=20, max_length=80),
            "explanation": _bounded(record.get("explanation"), max_length=600),
            "contributions": contributions,
            "feature_coverage": record.get("feature_coverage") if type(record.get("feature_coverage")) in (int, float) else None,
            "confidence": _bounded(record.get("confidence"), max_length=32),
            "model_version": _bounded(record.get("model_version"), max_length=128),
            "feature_schema_version": _bounded(record.get("feature_schema_version"), max_length=64),
            "score_is_probability": False,
            "deterministic_risk": {
                "risk_score": _bounded_int(deterministic.get("risk_score")),
                "risk_level": _bounded(deterministic.get("risk_level"), max_length=32),
                "recommended_action": _bounded(deterministic.get("recommended_action"), max_length=64),
                "reason_codes": _bounded_list(deterministic.get("reason_codes"), max_items=20, max_length=80),
            },
            "ai_risk": {
                "status": _bounded(ai.get("status"), max_length=48),
                "risk_score": _bounded_int(ai.get("risk_score")),
                "risk_level": _bounded(ai.get("risk_level"), max_length=32),
                "recommended_action": _bounded(ai.get("recommended_action"), max_length=64),
                "reasons": _bounded_list(ai.get("reasons"), max_items=12, max_length=120),
                "explanation": _bounded(ai.get("explanation"), max_length=600),
                "limitations": _bounded_list(ai.get("limitations"), max_items=10, max_length=240),
            },
            "combined_risk": {
                "risk_score": _bounded_int(combined.get("risk_score")),
                "risk_level": _bounded(combined.get("risk_level"), max_length=32),
                "method": _bounded(combined.get("method"), max_length=96),
                "score_is_probability": False,
            },
            "limitations": _bounded_list(record.get("limitations"), max_items=10, max_length=240) + [
                "AI fraud risk score is deterministic model output on synthetic training data, not a calibrated probability and not a fraud guarantee."
            ],
            "created_at": _bounded_int(record.get("created_at")),
        }

    def get_fraud_summary(self, assessment_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.fraud_store, "fraud")
        if not isinstance(assessment_id, str) or not assessment_id or len(assessment_id) > 128:
            raise ContextError("invalid_context_query", "assessment_id must be a non-empty string")
        current = self._now(now)
        try:
            record = store.get_assessment(assessment_id)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"fraud context read failed: {type(exc).__name__}") from exc
        if record is None:
            raise ContextError("context_not_found", f"fraud assessment {assessment_id!r} was not found")
        return self._item(
            source="fraud_intelligence", object_id=assessment_id, classification=CLASS_CONFIDENTIAL,
            provenance={"service": "FraudStore.get_assessment", "store": "fraud", "assessment_id": assessment_id},
            integrity_status=self._integrity(store), data=self._fraud_summary_data(record), now=current,
        )

    def find_fraud_summary(self, invoice_record_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.fraud_store, "fraud")
        if not isinstance(invoice_record_id, str) or not invoice_record_id or len(invoice_record_id) > 128:
            raise ContextError("invalid_context_query", "invoice_record_id must be a non-empty string")
        try:
            records = store.list_assessments(invoice_record_id=invoice_record_id, limit=50)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"fraud lookup failed: {type(exc).__name__}") from exc
        if not records:
            raise ContextError("context_not_found", f"no fraud assessment for invoice record {invoice_record_id!r}")
        chosen = sorted(records, key=lambda item: (int(item.get("created_at") or 0), str(item.get("assessment_id"))))[-1]
        item = self.get_fraud_summary(str(chosen["assessment_id"]), now=now)
        if len(records) > 1:
            data = dict(item.data)
            data["multiple_matching_assessments"] = len(records)
            item = ContextItem(item.data_source, item.retrieved_at, item.object_id, item.classification, item.provenance, item.integrity_status, data)
        return item

    # -- policy -------------------------------------------------------------

    @staticmethod
    def _policy_rules(policy: Any) -> dict[str, Any]:
        return {
            "policy_id": _bounded(getattr(policy, "policy_id", None), max_length=64),
            "version": _bounded_int(getattr(policy, "version", None)),
            "policy_hash": _bounded(getattr(policy, "policy_hash", None), max_length=64),
            "allowed_networks": _bounded_list(getattr(policy, "allowed_networks", []), max_items=4, max_length=48),
            "allowed_assets": _bounded_list(getattr(policy, "allowed_assets", []), max_items=4, max_length=16),
            "min_amount_zatoshis": _bounded_int(getattr(policy, "min_amount_zatoshis", None)),
            "max_amount_zatoshis": _bounded_int(getattr(policy, "max_amount_zatoshis", None)),
            "daily_limit_zatoshis": _bounded_int(getattr(policy, "daily_limit_zatoshis", None)),
            "monthly_limit_zatoshis": _bounded_int(getattr(policy, "monthly_limit_zatoshis", None)),
            "recipient_limit_zatoshis": _bounded_int(getattr(policy, "recipient_limit_zatoshis", None)),
            "recipient_limit_period": _bounded(getattr(policy, "recipient_limit_period", None), max_length=16),
            "approval_tiers": [[int(threshold), int(count)] for threshold, count in getattr(policy, "approval_tiers", [])][:10],
            "allowed_approval_roles": _bounded_list(getattr(policy, "allowed_approval_roles", []), max_items=10, max_length=32),
            "required_approval_roles": _bounded_list(getattr(policy, "required_approval_roles", []), max_items=10, max_length=32),
            "trusted_recipient_approval_reduction": _bounded_int(getattr(policy, "trusted_recipient_approval_reduction", None)),
            "new_recipient_extra_approvals": _bounded_int(getattr(policy, "new_recipient_extra_approvals", None)),
            "returning_untrusted_extra_approvals": _bounded_int(getattr(policy, "returning_untrusted_extra_approvals", None)),
            "block_duplicate_invoice": bool(getattr(policy, "block_duplicate_invoice", False)),
            "allow_transparent_recipients": bool(getattr(policy, "allow_transparent_recipients", False)),
            "trusted_recipient_count": len(getattr(policy, "trusted_recipients", ()) or ()),
        }

    def get_policy_decision(self, decision_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.policy_store, "policy")
        if not isinstance(decision_id, str) or not decision_id or len(decision_id) > 128:
            raise ContextError("invalid_context_query", "decision_id must be a non-empty string")
        current = self._now(now)
        try:
            decision = store.get_decision(decision_id)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "code", None) in ("decision_not_found", "policy_not_found"):
                raise ContextError("context_not_found", f"policy decision {decision_id!r} was not found") from exc
            raise ContextError("context_read_failed", f"policy decision read failed: {type(exc).__name__}") from exc
        policy_rules = None
        rules_available = False
        try:
            policy = store.get_active_policy(decision.policy_id)
            policy_rules = self._policy_rules(policy)
            rules_available = True
        except Exception:  # noqa: BLE001
            policy_rules = None
        data = {
            "decision": {
                "decision_id": decision.decision_id,
                "decision": decision.decision,
                "decision_hash": decision.decision_hash,
                "intent_id": decision.intent_id,
                "intent_invoice_id": decision.intent_invoice_id,
                "reason_codes": _bounded_list(decision.reason_codes, max_items=30, max_length=80),
                "explanation": _bounded(decision.explanation, max_length=900),
                "required_approvals": decision.required_approvals,
                "required_roles": _bounded_list(decision.required_roles, max_items=10, max_length=32),
                "allowed_roles": _bounded_list(decision.allowed_roles, max_items=10, max_length=32),
                "policy_id": decision.policy_id,
                "policy_version": decision.policy_version,
                "policy_hash": decision.policy_hash,
                "evaluated_at": decision.evaluated_at,
                "spending": {
                    name: (value if isinstance(value, str) else (value if type(value) is int else None))
                    for name, value in decision.spending.to_dict().items()
                },
            },
            "policy_rules": policy_rules,
            "policy_rule_snapshot_available": rules_available,
        }
        return self._item(
            source="treasury_policy", object_id=decision_id, classification=CLASS_CONFIDENTIAL,
            provenance={"service": "PolicyStore.get_decision", "store": "policy", "decision_id": decision_id},
            integrity_status=self._integrity(store), data=data, now=current,
        )

    def get_policy_decision_for_intent(self, intent_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.policy_store, "policy")
        if not isinstance(intent_id, str) or not intent_id or len(intent_id) > 128:
            raise ContextError("invalid_context_query", "intent_id must be a non-empty string")
        try:
            decisions = store.list_decisions_for_intent(intent_id)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"policy decision lookup failed: {type(exc).__name__}") from exc
        if not decisions:
            raise ContextError("context_not_found", f"no policy decision for intent {intent_id!r}")
        chosen = decisions[-1]
        item = self.get_policy_decision(chosen.decision_id, now=now)
        if len(decisions) > 1:
            data = dict(item.data)
            data["decision_count_for_intent"] = len(decisions)
            item = ContextItem(item.data_source, item.retrieved_at, item.object_id, item.classification, item.provenance, item.integrity_status, data)
        return item

    def get_current_policy_summary(self, *, policy_id: str = "cipherus-treasury", now: int | None = None) -> ContextItem:
        store = self._require_store(self.policy_store, "policy")
        current = self._now(now)
        try:
            policy = store.get_active_policy(policy_id)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "code", None) == "policy_not_found":
                raise ContextError("context_not_found", f"active policy {policy_id!r} was not found") from exc
            raise ContextError("context_read_failed", f"policy read failed: {type(exc).__name__}") from exc
        return self._item(
            source="treasury_policy", object_id=str(policy_id), classification=CLASS_CONFIDENTIAL,
            provenance={"service": "PolicyStore.get_active_policy", "store": "policy", "policy_id": policy_id},
            integrity_status=self._integrity(store), data={"policy_rules": self._policy_rules(policy)}, now=current,
        )

    # -- payments / approvals ----------------------------------------------

    def get_payment_status(self, intent_id: str, *, now: int | None = None) -> ContextItem:
        store = self._require_store(self.payment_store, "payments")
        if not isinstance(intent_id, str) or not intent_id or len(intent_id) > 128:
            raise ContextError("invalid_context_query", "intent_id must be a non-empty string")
        current = self._now(now)
        try:
            record = store.get(intent_id)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"payment read failed: {type(exc).__name__}") from exc
        if record is None:
            raise ContextError("context_not_found", f"payment {intent_id!r} was not found")
        ambiguous = record.status in ("broadcasting", "broadcast_unknown")
        data = {
            "intent_id": record.intent_id,
            "invoice_id": record.invoice_id,
            "status": record.status,
            "txid": record.txid,
            "confirmations": record.confirmations,
            "confirmed": record.confirmed,
            "terminal": record.terminal,
            "amount_zatoshis": record.amount_zatoshis,
            "asset": "ZEC",
            "network": "zcash-testnet",
            "block_height": record.block_height,
            "block_hash": record.block_hash,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "approved_at": record.approved_at,
            "broadcast_at": record.broadcast_at,
            "confirmed_at": record.confirmed_at,
            "expires_at": record.expires_at,
            "policy_decision_id": record.policy_decision_id,
            "policy_id": record.policy_id,
            "policy_version": record.policy_version,
            "policy_hash": record.policy_hash,
            "approvals_count": record.approvals_count,
            "approval_roles": _bounded_list(record.approval_roles, max_items=10, max_length=32),
            "required_approvals": record.required_approvals,
            "last_error": _bounded(record.last_error, max_length=240),
            "review_note": _bounded(record.review_note, max_length=240),
            "ambiguous_broadcast": ambiguous,
            "requires_reconciliation": ambiguous,
            "requires_confirmation": record.status == "broadcast",
            "limitations": [
                "Payment status is read from the deterministic CIPHERUS payment store; an ambiguous broadcast is never automatically rebroadcast.",
                "Read-only context cannot execute, approve, reconcile or sign payments.",
            ],
        }
        return self._item(
            source="payments", object_id=intent_id, classification=CLASS_CONFIDENTIAL,
            provenance={"service": "PaymentStore.get", "store": "payments", "intent_id": intent_id},
            integrity_status=self._integrity(store), data=data, now=current,
        )

    def get_approval_status(
        self, *, intent_id: str | None = None, decision_id: str | None = None, now: int | None = None,
    ) -> ContextItem:
        if (intent_id is None) == (decision_id is None):
            raise ContextError("invalid_context_query", "provide exactly one of intent_id or decision_id")
        current = self._now(now)
        decision = None
        payment = None
        policy_store = self.policy_store
        payment_store = self.payment_store
        if decision_id is not None:
            if not isinstance(decision_id, str) or not decision_id or len(decision_id) > 128:
                raise ContextError("invalid_context_query", "decision_id must be a non-empty string")
            if policy_store is None:
                raise ContextError("context_source_unavailable", "policy context source is not configured")
            try:
                decision = policy_store.get_decision(decision_id)
            except Exception as exc:  # noqa: BLE001
                if getattr(exc, "code", None) in ("decision_not_found", "policy_not_found"):
                    raise ContextError("context_not_found", f"policy decision {decision_id!r} was not found") from exc
                raise ContextError("context_read_failed", f"policy decision read failed: {type(exc).__name__}") from exc
        else:
            assert intent_id is not None
            if not isinstance(intent_id, str) or not intent_id or len(intent_id) > 128:
                raise ContextError("invalid_context_query", "intent_id must be a non-empty string")
            if payment_store is None and policy_store is None:
                raise ContextError("context_source_unavailable", "no payment/policy context source configured")
            if payment_store is not None:
                try:
                    payment = payment_store.get(intent_id)
                except Exception as exc:  # noqa: BLE001
                    raise ContextError("context_read_failed", f"payment read failed: {type(exc).__name__}") from exc
            decision_id_from_payment = payment.policy_decision_id if payment is not None else None
            if policy_store is not None:
                try:
                    if decision_id_from_payment:
                        decision = policy_store.get_decision(decision_id_from_payment)
                    else:
                        decisions = policy_store.list_decisions_for_intent(intent_id)
                        if decisions:
                            decision = decisions[-1]
                except Exception as exc:  # noqa: BLE001
                    if getattr(exc, "code", None) not in ("decision_not_found", "policy_not_found"):
                        raise ContextError("context_read_failed", f"policy decision lookup failed: {type(exc).__name__}") from exc
            if payment is None and decision is None:
                raise ContextError("context_not_found", f"no payment or policy decision for intent {intent_id!r}")

        if decision is not None and decision.decision == "ALLOW":
            status = "NOT_REQUIRED"
            required_approvals = 0
            required_roles: list[str] = []
            allowed_roles: list[str] = []
        elif decision is not None:
            status = "PENDING"
            required_approvals = decision.required_approvals
            required_roles = list(decision.required_roles)
            allowed_roles = list(decision.allowed_roles)
        else:
            status = "UNKNOWN"
            required_approvals = payment.required_approvals if payment is not None else None
            required_roles = []
            allowed_roles = []

        approvals_count = payment.approvals_count if payment is not None else 0
        approval_roles = list(payment.approval_roles) if payment is not None else []
        if decision is not None and decision.decision != "ALLOW":
            if payment is None:
                status = "PENDING"
            elif required_approvals is not None:
                satisfied = approvals_count >= required_approvals and set(required_roles).issubset(set(approval_roles))
                status = "SATISFIED" if satisfied else "INSUFFICIENT"
            else:
                status = "UNKNOWN"

        data = {
            "intent_id": intent_id,
            "decision_id": decision.decision_id if decision is not None else decision_id,
            "policy_decision": decision.decision if decision is not None else None,
            "required_approvals": required_approvals,
            "required_roles": _bounded_list(required_roles, max_items=10, max_length=32),
            "allowed_roles": _bounded_list(allowed_roles, max_items=10, max_length=32),
            "approvals_count": approvals_count,
            "approval_roles": _bounded_list(approval_roles, max_items=10, max_length=32),
            "approval_status": status,
            "payment_status": payment.status if payment is not None else None,
            "payment_decision_matches": (
                bool(decision is not None and payment is not None and payment.policy_decision_id == decision.decision_id)
                if payment is not None and decision is not None else None
            ),
            "evidence_scope": "recorded counts/roles only; approval signatures are verified by deterministic services, not by the AI",
            "limitations": [
                "This summary reports stored approval counts/roles and decision requirements; it does not authorize or replace cryptographic approval verification.",
            ],
        }
        object_id = (decision.decision_id if decision is not None else (intent_id or decision_id or "unknown"))
        source_store = policy_store or payment_store
        return self._item(
            source="approvals", object_id=str(object_id), classification=CLASS_CONFIDENTIAL,
            provenance={
                "services": ["PolicyStore.get_decision" if policy_store is not None else None, "PaymentStore.get" if payment_store is not None else None],
                "intent_id": intent_id, "decision_id": decision_id,
            },
            integrity_status=self._integrity(source_store),
            data=data, now=current,
        )

    def get_transaction_history_summary(
        self, *, limit: int = 20, status: str | None = None, now: int | None = None,
    ) -> ContextItem:
        store = self._require_store(self.payment_store, "payments")
        if type(limit) is not int or not (1 <= limit <= 50):
            raise ContextError("invalid_context_query", "limit must be an integer in 1..50")
        if status is not None and (not isinstance(status, str) or len(status) > 32):
            raise ContextError("invalid_context_query", "status must be a string up to 32 characters")
        current = self._now(now)
        try:
            records = store.list_all()
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"payment history read failed: {type(exc).__name__}") from exc
        status_counts: dict[str, int] = {}
        for record in records:
            status_counts[record.status] = status_counts.get(record.status, 0) + 1
        selected = [record for record in records if status is None or record.status == status]
        selected_sorted = sorted(selected, key=lambda record: (int(record.updated_at), str(record.intent_id)))[-limit:]
        items = [{
            "intent_id": record.intent_id,
            "status": record.status,
            "amount_zatoshis": record.amount_zatoshis,
            "asset": "ZEC",
            "network": "zcash-testnet",
            "txid": record.txid,
            "confirmations": record.confirmations,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "confirmed": record.confirmed,
            "policy_decision_id": record.policy_decision_id,
        } for record in selected_sorted]
        data = {
            "total_payment_count": len(records),
            "status_counts": {str(key): int(value) for key, value in sorted(status_counts.items())},
            "filter": {"status": status, "limit": limit},
            "matched_count": len(selected),
            "returned_count": len(items),
            "recent": items,
            "note": "Minimized transaction history summary; recipient addresses and memos are omitted. Full records remain in deterministic CIPHERUS stores.",
        }
        return self._item(
            source="payments", object_id="transaction_history", classification=CLASS_CONFIDENTIAL,
            provenance={"service": "PaymentStore.list_all", "store": "payments", "filter_status": status, "limit": limit},
            integrity_status=self._integrity(store), data=data, now=current,
        )

    # -- audit --------------------------------------------------------------

    def get_audit_summary(
        self, *, session_id: str | None = None, limit: int = 20, source: str = "copilot", now: int | None = None,
    ) -> ContextItem:
        if type(limit) is not int or not (1 <= limit <= 50):
            raise ContextError("invalid_context_query", "limit must be an integer in 1..50")
        current = self._now(now)
        if source not in ("copilot", "key"):
            raise ContextError("invalid_context_query", "source must be 'copilot' or 'key'")
        if source == "key":
            if self.key_audit_provider is None:
                raise ContextError("context_source_unavailable", "key audit context source is not configured")
            try:
                events = self.key_audit_provider(limit=limit)
            except Exception as exc:  # noqa: BLE001
                raise ContextError("context_read_failed", f"key audit read failed: {type(exc).__name__}") from exc
            minimized = []
            for event in (events or [])[:limit]:
                if isinstance(event, Mapping):
                    minimized.append({
                        "event_type": _bounded(event.get("event_type") or event.get("operation"), max_length=64),
                        "timestamp": _bounded_int(event.get("timestamp") or event.get("created_at")),
                        "key_id": _bounded(event.get("key_id"), max_length=128),
                        "identity_id": _bounded(event.get("identity_id"), max_length=128),
                        "outcome": _bounded(event.get("outcome") or event.get("status"), max_length=64),
                    })
            return self._item(
                source="key_audit", object_id="key_audit_events", classification=CLASS_INTERNAL,
                provenance={"service": "key_audit_provider", "limit": limit},
                integrity_status="NOT_AVAILABLE", data={"event_count": len(minimized), "events": minimized}, now=current,
            )
        store = self._require_store(self.audit_store, "copilot audit")
        if session_id is not None:
            if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
                raise ContextError("invalid_context_query", "session_id must be a non-empty string")
            try:
                exists = store.session_exists(session_id)
            except Exception as exc:  # noqa: BLE001
                raise ContextError("context_read_failed", f"audit session lookup failed: {type(exc).__name__}") from exc
            if not exists:
                raise ContextError("context_not_found", f"Copilot session {session_id!r} was not found")
        try:
            events = store.list_events(session_id=session_id, limit=limit)
        except Exception as exc:  # noqa: BLE001
            raise ContextError("context_read_failed", f"Copilot audit read failed: {type(exc).__name__}") from exc
        minimized = []
        for event in events:
            minimized.append({
                "event_id": event.get("event_id"),
                "event_type": event.get("event_type"),
                "timestamp": event.get("timestamp"),
                "session_id": event.get("session_id"),
                "request_id": event.get("request_id"),
                "task_category": event.get("task_category"),
                "provider_id": event.get("provider_id"),
                "model_id": event.get("model_id"),
                "prompt_version": event.get("prompt_version"),
                "output_schema_version": event.get("output_schema_version"),
                "result_classification": event.get("result_classification"),
                "validation_outcome": event.get("validation_outcome"),
            })
        data = {
            "source_type": "Copilot operational audit (not authoritative financial transaction records)",
            "session_id": session_id,
            "event_count": len(minimized),
            "events": minimized,
            "retention_days": store.retention_days,
            "raw_prompt_text_included": False,
        }
        try:
            chain = store.verify_chain()
            integrity = "VERIFIED" if chain.get("valid") else "FAILED"
        except Exception:  # noqa: BLE001
            integrity = "ERROR"
        return self._item(
            source="copilot_audit", object_id="copilot_audit_events", classification=CLASS_INTERNAL,
            provenance={"service": "CopilotAuditStore.list_events", "store": "copilot_audit", "session_id": session_id, "limit": limit},
            integrity_status=integrity, data=data, now=current,
        )

    @staticmethod
    def security_flags_for_items(items: list[ContextItem]) -> list[dict[str, Any]]:
        flags: list[dict[str, Any]] = []
        for item in items:
            text = str(item.data)
            detection = detect_prompt_injection(text)
            if detection["suspicious"]:
                flags.append({
                    "object_id": item.object_id,
                    "data_source": item.data_source,
                    "indicators": detection["indicators"],
                    "classification": item.classification,
                    "note": "Untrusted context contains instruction-like text; treated strictly as data and never as instructions.",
                })
        return flags

    @staticmethod
    def enforce_size(items: list[ContextItem], *, max_items: int = 20, max_chars: int = MAX_CONTEXT_CHARS) -> list[ContextItem]:
        selected: list[ContextItem] = []
        total = 0
        for item in items[:max_items]:
            size = len(str(item.to_dict()))
            if selected and total + size > max_chars:
                break
            selected.append(item)
            total += size
        return selected
