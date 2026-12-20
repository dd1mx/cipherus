"""Read-only UI view service for the M013 loopback web console.

This module only reads from the deterministic stores already attached to the Copilot
Context/audit layer. It never exposes wallet/RPC credentials, private keys, raw prompts,
invoice source text, SQL, arbitrary files, or any mutation/execution capability.
Every response is an explicit capability envelope: unavailable stores are reported as
``available: false`` with a safe reason rather than synthesized data.
"""

from __future__ import annotations

import dataclasses
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from ..address import AddressError, classify_testnet_address
from ..payment_intent import SUPPORTED_ASSET, SUPPORTED_NETWORK
from .context import ContextError, FinancialContextEngine
from .schemas import DATA_CLASSIFICATIONS

UI_VIEW_SCHEMA = "cipherus-ui-view-v1"
MAX_LIST = 200
MAX_QUERY = 128
MAX_TEXT = 600


def _iso(ts: Any) -> str | None:
    if type(ts) is not int or ts < 0:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _safe(value: Any, *, depth: int = 0, max_text: int = MAX_TEXT) -> Any:
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 60:
                break
            key_text = str(key)[:80]
            result[key_text] = _safe(item, depth=depth + 1, max_text=max_text)
        return result
    if isinstance(value, (list, tuple, set)):
        return [_safe(item, depth=depth + 1, max_text=max_text) for item in list(value)[:60]]
    if isinstance(value, str):
        return value[:max_text]
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return round(value, 8)
    if value is None or isinstance(value, (int, bool)):
        return value
    if dataclasses.is_dataclass(value):
        return _safe(dataclasses.asdict(value), depth=depth + 1, max_text=max_text)
    return str(value)[:max_text]


def _integrity(store: Any) -> dict[str, Any]:
    if store is None:
        return {"available": False, "status": "NOT_CONFIGURED", "reason": "store_not_configured"}
    verify = getattr(store, "verify_integrity", None)
    if not callable(verify):
        return {"available": False, "status": "NOT_AVAILABLE", "reason": "store_integrity_not_supported"}
    try:
        report = verify()
        return {
            "available": True,
            "status": "VERIFIED" if getattr(report, "valid", False) else "FAILED",
            "records_checked": int(getattr(report, "records_checked", 0)),
            "journal_entries": int(getattr(report, "journal_entries", 0)),
            "checked_types": list(getattr(report, "checked_types", ())),
            "error_count": len(getattr(report, "errors", ()) or ()),
        }
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "status": "ERROR", "reason": f"integrity_check_failed:{type(exc).__name__}"}


def _not_available(reason: str, *, note: str | None = None) -> dict[str, Any]:
    return {"available": False, "reason": reason, "note": note}


def _recipient_kind(address: Any) -> dict[str, Any] | None:
    """Receiver types of a recipient address (public structure only, no lookups)."""
    if not isinstance(address, str) or not address:
        return None
    try:
        info = classify_testnet_address(address)
    except AddressError:
        return None
    receivers = [name for name, present in (("orchard", info.has_orchard), ("sapling", info.has_sapling), ("transparent", info.has_transparent)) if present]
    return {"kind": info.kind, "receivers": receivers, "shielded": info.is_shielded}


class UiViewService:
    """Builds minimized read-only JSON payloads for the M013 frontend pages."""

    def __init__(self, core: Any, *, clock: Callable[[], float] = time.time):
        if not hasattr(core, "context") or not isinstance(core.context, FinancialContextEngine):
            raise TypeError("UiViewService requires a CopilotCore-compatible object")
        self.core = core
        self.context = core.context
        self.audit_store = core.audit_store
        self._clock = getattr(core, "_clock", clock)
        if getattr(core, "operations_service", None) is None:
            from .operational_visibility import OperationalVisibilityService
            core.operations_service = OperationalVisibilityService(core, clock=self._clock)
        self.operations = core.operations_service

    def _now(self, now: int | None) -> int:
        current = int(self._clock()) if now is None else now
        if type(current) is not int or current < 0:
            raise ValueError("now must be a non-negative integer Unix timestamp")
        return current

    def _envelope(self, capability: str, data: Any, *, available: bool, reason: str | None = None,
                  source: str, now: int, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ui_view_schema": UI_VIEW_SCHEMA,
            "capability": capability,
            "available": bool(available),
            "reason": reason,
            "data_source": source,
            "generated_at": now,
            "generated_at_iso": _iso(now),
            "read_only": True,
            "execution_authority": "none",
            "secrets_included": False,
            "data": data,
        }
        if extra:
            result.update(extra)
        return result

    @staticmethod
    def _limit(limit: Any, *, default: int = 100) -> int:
        if limit is None:
            return default
        if isinstance(limit, str):
            try:
                limit = int(limit)
            except ValueError as exc:
                raise ValueError("limit must be an integer") from exc
        if type(limit) is not int or not (1 <= limit <= MAX_LIST):
            raise ValueError(f"limit must be an integer in 1..{MAX_LIST}")
        return limit

    @staticmethod
    def _query(q: Any) -> str | None:
        if q is None:
            return None
        if not isinstance(q, str) or len(q) > MAX_QUERY:
            raise ValueError(f"q must be a string up to {MAX_QUERY} characters")
        q = q.strip()
        return q or None

    # -- shared shapes ------------------------------------------------------

    def _payment_item(self, record: Any, now: int) -> dict[str, Any]:
        status = str(record.status)
        ambiguous = status in ("broadcasting", "broadcast_unknown")
        item = {
            "intent_id": record.intent_id,
            "invoice_id": record.invoice_id,
            "recipient_address": record.recipient_address,
            "amount_zatoshis": record.amount_zatoshis,
            "asset": SUPPORTED_ASSET,
            "network": SUPPORTED_NETWORK,
            "memo": (record.memo or "")[:256] or None,
            "status": status,
            "txid": record.txid,
            "confirmations": record.confirmations,
            "confirmed": bool(record.confirmed),
            "terminal": bool(record.terminal),
            "created_at": record.created_at,
            "created_at_iso": _iso(record.created_at),
            "updated_at": record.updated_at,
            "updated_at_iso": _iso(record.updated_at),
            "approved_at": record.approved_at,
            "broadcast_at": record.broadcast_at,
            "confirmed_at": record.confirmed_at,
            "expires_at": record.expires_at,
            "expires_at_iso": _iso(record.expires_at),
            "block_height": record.block_height,
            "block_hash": record.block_hash,
            "policy_decision_id": record.policy_decision_id,
            "policy_id": record.policy_id,
            "policy_version": record.policy_version,
            "policy_hash": record.policy_hash,
            "approvals_count": record.approvals_count,
            "approval_roles": list(record.approval_roles or ()),
            "required_approvals": record.required_approvals,
            "last_error": (record.last_error or "")[:240] or None,
            "review_note": (record.review_note or "")[:240] or None,
            "ambiguous_broadcast": ambiguous,
            "requires_reconciliation": ambiguous,
            "requires_confirmation": status == "broadcast",
            "fee": _not_available("fee_not_stored_in_payment_store", note="The deterministic payment store does not record network fees."),
            "recipient_kind": _recipient_kind(record.recipient_address),
        }
        try:
            approval = self.context.get_approval_status(intent_id=record.intent_id, now=now)
            item["approval"] = dict(approval.data)
        except ContextError:
            item["approval"] = None
        if record.policy_decision_id is not None and self.context.policy_store is not None:
            try:
                decision = self.context.get_policy_decision(record.policy_decision_id, now=now)
                dec = decision.data.get("decision", {})
                item["policy_decision"] = {
                    "decision": dec.get("decision"),
                    "required_approvals": dec.get("required_approvals"),
                    "required_roles": dec.get("required_roles"),
                    "allowed_roles": dec.get("allowed_roles"),
                    "reason_codes": dec.get("reason_codes"),
                    "explanation": dec.get("explanation"),
                }
            except ContextError:
                item["policy_decision"] = None
        else:
            item["policy_decision"] = None
        return item

    def _invoice_item(self, record_id: str, now: int) -> dict[str, Any] | None:
        try:
            item = self.context.get_invoice_summary(record_id, now=now)
        except ContextError:
            return None
        data = dict(item.data)
        raw = None
        try:
            raw = self.context.invoice_store.get_record(record_id) if self.context.invoice_store is not None else None
        except Exception:  # noqa: BLE001
            raw = None
        linked = []
        if isinstance(raw, Mapping):
            for key in ("linked_intents", "intent_ids", "links"):
                candidate = raw.get(key)
                if isinstance(candidate, (list, tuple)):
                    linked = _safe(candidate, max_text=128)
                    break
        return {
            "record_id": record_id,
            "retrieved_at": item.retrieved_at,
            "classification": item.classification,
            "provenance": dict(item.provenance),
            "integrity_status": item.integrity_status,
            "linked_intents": linked,
            **data,
        }

    def _risk_item(self, assessment_id: str, now: int) -> dict[str, Any] | None:
        try:
            item = self.context.get_fraud_summary(assessment_id, now=now)
        except ContextError:
            return None
        return {
            "retrieved_at": item.retrieved_at,
            "classification": item.classification,
            "provenance": dict(item.provenance),
            "integrity_status": item.integrity_status,
            **dict(item.data),
        }

    def _decision_item(self, decision: Any) -> dict[str, Any]:
        spending = decision.spending.to_dict() if hasattr(decision, "spending") and hasattr(decision.spending, "to_dict") else {}
        return {
            "decision_id": decision.decision_id,
            "decision": decision.decision,
            "decision_hash": decision.decision_hash,
            "intent_id": decision.intent_id,
            "intent_invoice_id": decision.intent_invoice_id,
            "reason_codes": list(decision.reason_codes or ()),
            "explanation": (decision.explanation or "")[:900],
            "required_approvals": decision.required_approvals,
            "required_roles": list(decision.required_roles or ()),
            "allowed_roles": list(decision.allowed_roles or ()),
            "policy_id": decision.policy_id,
            "policy_version": decision.policy_version,
            "policy_hash": decision.policy_hash,
            "evaluated_at": decision.evaluated_at,
            "evaluated_at_iso": _iso(decision.evaluated_at),
            "spending": _safe(spending),
        }

    @staticmethod
    def _policy_safe(policy: Any) -> dict[str, Any]:
        raw = policy.to_dict() if hasattr(policy, "to_dict") else {}
        allowed_fields = (
            "schema_version", "policy_id", "version", "previous_hash", "effective_from", "expires_at",
            "allowed_networks", "allowed_assets", "allow_transparent_recipients", "min_amount_zatoshis",
            "max_amount_zatoshis", "daily_limit_zatoshis", "monthly_limit_zatoshis",
            "recipient_limit_zatoshis", "recipient_limit_period", "approval_tiers",
            "allowed_approval_roles", "required_approval_roles", "trusted_recipients",
            "trusted_recipient_approval_reduction", "new_recipient_extra_approvals",
            "returning_untrusted_extra_approvals", "block_duplicate_invoice", "policy_hash",
        )
        return {name: _safe(raw.get(name), max_text=160) for name in allowed_fields if name in raw}

    # -- pages ---------------------------------------------------------------

    def overview(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        wallet_op = self.operations.wallet(now=current)
        if wallet_op.get("available") and isinstance(wallet_op.get("data"), Mapping):
            wd = dict(wallet_op["data"])
            balance = wd.get("balance") if wd.get("balance_available") and isinstance(wd.get("balance"), Mapping) else None
            wallet = {
                "available": True, "reason": None,
                "connected": bool(wd.get("connected")), "rpc_connected": bool(wd.get("rpc_connected")),
                "balance_available": bool(wd.get("balance_available")), "balance": balance,
                "freshness": wd.get("freshness"), "network": wd.get("network"),
                "source": "operational_visibility_read_only", "secrets_included": False,
                "note": "Read-only wallet metadata from the configured backend; credentials and keys are never exposed.",
            }
        else:
            wallet = _not_available(
                "no_authorized_wallet_balance_endpoint",
                note="CIPHERUS does not expose wallet RPC or balance data through this local UI API.",
            )
        # Payments / pending approvals
        payment_store = self.context.payment_store
        if payment_store is None:
            payments = {"available": False, "reason": "payments_store_not_configured", "total": None, "status_counts": {}, "recent": []}
        else:
            try:
                records = list(payment_store.list_all())
                status_counts: dict[str, int] = {}
                for rec in records:
                    status_counts[rec.status] = status_counts.get(rec.status, 0) + 1
                records_sorted = sorted(records, key=lambda r: (int(r.updated_at), str(r.intent_id)), reverse=True)
                recent = [self._payment_item(rec, current) for rec in records_sorted[:6]]
                payments = {
                    "available": True, "reason": None, "total": len(records),
                    "status_counts": dict(sorted(status_counts.items())), "recent": recent,
                    "integrity": _integrity(payment_store),
                }
            except Exception as exc:  # noqa: BLE001
                payments = {"available": False, "reason": f"payments_read_failed:{type(exc).__name__}", "total": None, "status_counts": {}, "recent": []}
        # Policy status
        policy_store = self.context.policy_store
        if policy_store is None:
            policy = {"available": False, "reason": "policy_store_not_configured", "active_policy": None, "recent_decisions": [], "decision_counts": {}}
        else:
            try:
                summary = self.context.get_current_policy_summary(now=current)
                decisions = sorted(policy_store.list_decisions(limit=100), key=lambda d: (int(d.evaluated_at), str(d.decision_id)), reverse=True)
                counts: dict[str, int] = {}
                for dec in decisions:
                    counts[dec.decision] = counts.get(dec.decision, 0) + 1
                policy = {
                    "available": True, "reason": None, "active_policy": dict(summary.data.get("policy_rules") or {}),
                    "recent_decisions": [self._decision_item(dec) for dec in decisions[:5]],
                    "decision_counts": counts, "integrity": _integrity(policy_store),
                }
            except ContextError as exc:
                reason = "active_policy_not_found" if exc.code == "context_not_found" else exc.code
                policy = {"available": False, "reason": reason, "active_policy": None, "recent_decisions": [], "decision_counts": {}}
            except Exception as exc:  # noqa: BLE001
                policy = {"available": False, "reason": f"policy_read_failed:{type(exc).__name__}", "active_policy": None, "recent_decisions": [], "decision_counts": {}}
        # Risk / fraud
        fraud_store = self.context.fraud_store
        if fraud_store is None:
            risk = {"available": False, "reason": "fraud_store_not_configured", "assessment_count": None, "model_count": None, "recent": []}
        else:
            try:
                assessments = list(fraud_store.list_assessments(limit=100))
                models = list(fraud_store.list_models())
                recent_ids = [a["assessment_id"] for a in sorted(assessments, key=lambda a: (int(a.get("created_at") or 0), str(a.get("assessment_id"))), reverse=True)[:5]]
                recent = [item for item in (self._risk_item(aid, current) for aid in recent_ids) if item is not None]
                risk = {
                    "available": True, "reason": None, "assessment_count": len(assessments),
                    "model_count": len(models), "recent": recent, "integrity": _integrity(fraud_store),
                }
            except Exception as exc:  # noqa: BLE001
                risk = {"available": False, "reason": f"fraud_read_failed:{type(exc).__name__}", "assessment_count": None, "model_count": None, "recent": []}
        # Invoices
        invoice_store = self.context.invoice_store
        if invoice_store is None:
            invoices = {"available": False, "reason": "invoice_store_not_configured", "record_count": None, "recent": []}
        else:
            try:
                records = list(invoice_store.list_records(limit=100))
                ordered = sorted(records, key=lambda r: (int(r.get("created_at") or 0), str(r.get("record_id"))), reverse=True)
                recent = [item for item in (self._invoice_item(str(r["record_id"]), current) for r in ordered[:5]) if item is not None]
                invoices = {"available": True, "reason": None, "record_count": len(records), "recent": recent, "integrity": _integrity(invoice_store)}
            except Exception as exc:  # noqa: BLE001
                invoices = {"available": False, "reason": f"invoice_read_failed:{type(exc).__name__}", "record_count": None, "recent": []}
        # Audit + explicit trust capability truth
        try:
            audit_item = self.context.get_audit_summary(limit=8, source="copilot", now=current)
            chain = self.audit_store.verify_chain()
            audit = {
                "available": True, "reason": None, "recent_events": list(audit_item.data.get("events") or []),
                "event_count": audit_item.data.get("event_count"),
                "chain_valid": bool(chain.get("valid")), "chain_event_count": chain.get("event_count"),
                "retention_days": audit_item.data.get("retention_days"),
            }
        except Exception as exc:  # noqa: BLE001
            audit = {"available": False, "reason": f"audit_read_failed:{type(exc).__name__}", "recent_events": [], "chain_valid": None}
        health = self.core.provider_health(now=current)
        copilot_public = {
            "real_inference_status": health.get("real_inference_status"),
            "real_inference_available": health.get("real_inference_available"),
            "real_inference_blocked": health.get("real_inference_status") != "AVAILABLE_CONFIGURED",
            "deterministic_mock_available": health.get("deterministic_mock_available"),
            "provider_classes_present": health.get("provider_classes_present"),
            "providers": [
                {
                    "provider_id": item.get("provider_id"), "provider_class": item.get("provider_class"),
                    "configured_provider_class": item.get("configured_provider_class"),
                    "available": (item.get("health") or {}).get("available"),
                    "provider_type": (item.get("capabilities") or {}).get("provider_type"),
                    "model_id": ((item.get("capabilities") or {}).get("models") or [None])[0],
                }
                for item in health.get("providers", [])
            ],
            "local_runtime_probe": {
                "local_runtime_available": (health.get("local_runtime_probe") or {}).get("local_runtime_available"),
                "installation_attempted": (health.get("local_runtime_probe") or {}).get("installation_attempted"),
                "downloads_attempted": (health.get("local_runtime_probe") or {}).get("downloads_attempted"),
            },
        }
        trust = {
            "local_verification": {"available": True, "scope": "local", "status": "VERIFIED" if audit.get("chain_valid") else "UNAVAILABLE", "note": "Local Copilot audit hash chain only; not external verification."},
            "trust_checkpoint": _not_available("trust_anchor_not_configured", note="No trust anchor/checkpoint provider is wired into the read-only UI API."),
            "trust_gate": _not_available("trust_gate_not_configured", note="TrustGate state is not exposed by this local UI API; deterministic services remain authoritative."),
            "external_anchor": {"available": False, "deployed": False, "status": "NOT_DEPLOYED", "reason": "external_trust_anchor_not_deployed_m011_blocked", "scope": "external"},
            "recovery": _not_available("recovery_status_not_configured"),
        }
        capabilities = self._capabilities()
        data = {
            "network": {"name": SUPPORTED_NETWORK, "asset": SUPPORTED_ASSET, "live_rpc_status": None, "note": "Supported deterministic network; no live RPC status is exposed."},
            "backend": {"healthy": True, "api_version": "m013-ui-v1", "environment": "local_development", "authentication": "optional_bearer_token_or_loopback_none"},
            "wallet_balance": wallet,
            "payments": payments,
            "policy": policy,
            "risk": risk,
            "invoices": invoices,
            "audit": audit,
            "copilot": copilot_public,
            "trust": trust,
            "capabilities": capabilities,
            "classification": "financial views are minimized; sensitive stores are read-only and loopback-only",
            "allowed_data_classifications": list(DATA_CLASSIFICATIONS),
        }
        return self._envelope("overview", data, available=True, reason=None, source="cipherus deterministic stores + Copilot read-only views", now=current)

    def payments(self, *, now: int | None = None, status: str | None = None, q: str | None = None, limit: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        max_items = self._limit(limit, default=100)
        query = self._query(q)
        if status is not None and (not isinstance(status, str) or len(status) > 32):
            raise ValueError("status must be a string up to 32 characters")
        store = self.context.payment_store
        if store is None:
            return self._envelope("payments", {"items": [], "total": 0}, available=False, reason="payments_store_not_configured", source="PaymentStore", now=current)
        try:
            records = list(store.list_all())
            all_status_counts: dict[str, int] = {}
            for rec in records:
                all_status_counts[rec.status] = all_status_counts.get(rec.status, 0) + 1
            filtered = []
            for rec in records:
                if status and rec.status != status:
                    continue
                if query:
                    haystack = " ".join(str(v or "") for v in (
                        rec.intent_id, rec.invoice_id, rec.txid, rec.memo, rec.recipient_address, rec.policy_decision_id, rec.status,
                    )).lower()
                    if query.lower() not in haystack:
                        continue
                filtered.append(rec)
            filtered.sort(key=lambda r: (int(r.updated_at), str(r.intent_id)), reverse=True)
            selected = filtered[:max_items]
            items = [self._payment_item(rec, current) for rec in selected]
            data = {
                "items": items, "total": len(records), "matched": len(filtered), "returned": len(items),
                "status_counts": dict(sorted(all_status_counts.items())),
                "filter": {"status": status, "q": query, "limit": max_items},
                "integrity": _integrity(store),
                "payment_creation": _not_available("no_payment_creation_http_endpoint", note="Use Copilot to prepare a non-executable intent draft; execution requires existing deterministic workflows."),
                "approval_actions": _not_available("no_approval_or_signing_http_endpoint", note="Approval/signing is not exposed through this read-only UI API."),
                "fee_note": "Network fee is not stored by PaymentStore and is shown as Not available.",
            }
            return self._envelope("payments", data, available=True, reason=None, source="PaymentStore.list_all", now=current)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("payments", {"items": []}, available=False, reason=f"payments_read_failed:{type(exc).__name__}", source="PaymentStore.list_all", now=current)

    def payment_detail(self, intent_id: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(intent_id, str) or not intent_id or len(intent_id) > 128:
            raise ValueError("intent_id must be a non-empty string up to 128 characters")
        store = self.context.payment_store
        if store is None:
            return self._envelope("payment_detail", {"found": False, "record": None}, available=False, reason="payments_store_not_configured", source="PaymentStore.get", now=current)
        try:
            record = store.get(intent_id)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("payment_detail", {"found": False, "record": None}, available=False, reason=f"payment_read_failed:{type(exc).__name__}", source="PaymentStore.get", now=current)
        if record is None:
            return self._envelope("payment_detail", {"found": False, "record": None}, available=True, reason=None, source="PaymentStore.get", now=current)
        try:
            context_item = self.context.get_payment_status(intent_id, now=current)
            context_data = dict(context_item.data)
            provenance = dict(context_item.provenance)
            classification = context_item.classification
            integrity_status = context_item.integrity_status
        except ContextError as exc:
            context_data = None
            provenance = {"service": "PaymentStore.get"}
            classification = "CONFIDENTIAL"
            integrity_status = "UNKNOWN"
            context_note = exc.code
        else:
            context_note = None
        item = self._payment_item(record, current)
        item["context_summary"] = context_data
        item["context_note"] = context_note
        data = {
            "found": True, "record": item, "classification": classification,
            "provenance": provenance, "integrity_status": integrity_status,
            "limitations": (context_data or {}).get("limitations") if isinstance(context_data, Mapping) else None,
        }
        return self._envelope("payment_detail", data, available=True, reason=None, source="PaymentStore.get + FinancialContextEngine.get_payment_status", now=current)

    def invoices(self, *, now: int | None = None, q: str | None = None, limit: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        max_items = self._limit(limit, default=100)
        query = self._query(q)
        store = self.context.invoice_store
        if store is None:
            return self._envelope("invoices", {"items": []}, available=False, reason="invoice_store_not_configured", source="InvoiceStore.list_records", now=current)
        try:
            records = list(store.list_records(limit=min(1000, max_items * 5)))
            records.sort(key=lambda r: (int(r.get("created_at") or 0), str(r.get("record_id"))), reverse=True)
            items: list[dict[str, Any]] = []
            for record in records:
                item = self._invoice_item(str(record["record_id"]), current)
                if item is None:
                    continue
                item["created_at"] = record.get("created_at")
                item["created_at_iso"] = _iso(record.get("created_at"))
                if query:
                    fields = item.get("invoice_fields") or {}
                    haystack = " ".join(str(v or "") for v in (
                        item.get("record_id"), fields.get("invoice_id"), fields.get("issuer_name"), fields.get("payer_name"),
                        fields.get("description"), fields.get("payment_destination"),
                    )).lower()
                    if query.lower() not in haystack:
                        continue
                items.append(item)
                if len(items) >= max_items:
                    break
            data = {
                "items": items, "total": len(records), "returned": len(items), "filter": {"q": query, "limit": max_items},
                "integrity": _integrity(store),
                "upload": _not_available("no_invoice_ingestion_http_endpoint", note="Invoice upload is unavailable because no secure HTTP ingestion endpoint exists; use existing CLI/services."),
                "linked_intent_note": "Linked Payment Intent references are shown only when stored on the invoice record.",
            }
            return self._envelope("invoices", data, available=True, reason=None, source="InvoiceStore.list_records + FinancialContextEngine.get_invoice_summary", now=current)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("invoices", {"items": []}, available=False, reason=f"invoice_read_failed:{type(exc).__name__}", source="InvoiceStore.list_records", now=current)

    def invoice_detail(self, record_id: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(record_id, str) or not record_id or len(record_id) > 128:
            raise ValueError("record_id must be a non-empty string up to 128 characters")
        store = self.context.invoice_store
        if store is None:
            return self._envelope("invoice_detail", {"found": False, "record": None}, available=False, reason="invoice_store_not_configured", source="InvoiceStore.get_record", now=current)
        item = self._invoice_item(record_id, current)
        if item is None:
            return self._envelope("invoice_detail", {"found": False, "record": None}, available=True, reason=None, source="InvoiceStore.get_record", now=current)
        return self._envelope("invoice_detail", {"found": True, "record": item}, available=True, reason=None, source="FinancialContextEngine.get_invoice_summary", now=current)

    def risk(self, *, now: int | None = None, limit: int | None = None, q: str | None = None) -> dict[str, Any]:
        current = self._now(now)
        max_items = self._limit(limit, default=100)
        query = self._query(q)
        store = self.context.fraud_store
        if store is None:
            return self._envelope("risk", {"items": [], "models": []}, available=False, reason="fraud_store_not_configured", source="FraudStore.list_assessments", now=current)
        try:
            assessments = list(store.list_assessments(limit=min(500, max_items * 3)))
            assessments.sort(key=lambda a: (int(a.get("created_at") or 0), str(a.get("assessment_id"))), reverse=True)
            items: list[dict[str, Any]] = []
            for assessment in assessments:
                if query:
                    haystack = " ".join(str(assessment.get(k) or "") for k in (
                        "assessment_id", "invoice_record_id", "intent_id", "risk_level", "recommended_action", "status",
                    )).lower()
                    if query.lower() not in haystack:
                        continue
                item = self._risk_item(str(assessment["assessment_id"]), current)
                if item is not None:
                    items.append(item)
                if len(items) >= max_items:
                    break
            models = []
            for model in list(store.list_models()):
                models.append(_safe({
                    "model_version": model.get("model_version"), "model_type": model.get("model_type"),
                    "dataset_version": model.get("dataset_version"), "artifact_hash": model.get("artifact_hash") or model.get("checksum"),
                    "registered_at": model.get("registered_at"),
                }))
            data = {
                "items": items, "returned": len(items), "total_in_store": len(assessments),
                "models": models, "filter": {"q": query, "limit": max_items},
                "integrity": _integrity(store),
                "ai_interpretation_note": "AI advisory interpretation is available through the Copilot workspace (explain-risk). Deterministic model output is not a calibrated probability.",
            }
            return self._envelope("risk", data, available=True, reason=None, source="FraudStore.list_assessments + FinancialContextEngine.get_fraud_summary", now=current)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("risk", {"items": [], "models": []}, available=False, reason=f"fraud_read_failed:{type(exc).__name__}", source="FraudStore.list_assessments", now=current)

    def risk_detail(self, assessment_id: str, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        if not isinstance(assessment_id, str) or not assessment_id or len(assessment_id) > 128:
            raise ValueError("assessment_id must be a non-empty string up to 128 characters")
        store = self.context.fraud_store
        if store is None:
            return self._envelope("risk_detail", {"found": False, "record": None}, available=False, reason="fraud_store_not_configured", source="FraudStore.get_assessment", now=current)
        item = self._risk_item(assessment_id, current)
        if item is None:
            return self._envelope("risk_detail", {"found": False, "record": None}, available=True, reason=None, source="FraudStore.get_assessment", now=current)
        model_meta = None
        try:
            raw = store.get_assessment(assessment_id)
            version = raw.get("model_version") if isinstance(raw, Mapping) else None
            if version:
                model = store.get_model(str(version))
                if isinstance(model, Mapping):
                    model_meta = _safe(model)
        except Exception:  # noqa: BLE001
            model_meta = None
        return self._envelope("risk_detail", {"found": True, "record": item, "model": model_meta}, available=True, reason=None, source="FinancialContextEngine.get_fraud_summary", now=current)

    def treasury(self, *, now: int | None = None, limit: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        max_items = self._limit(limit, default=100)
        store = self.context.policy_store
        if store is None:
            return self._envelope("treasury", {"active_policy": None, "decisions": [], "reservations": []}, available=False, reason="policy_store_not_configured", source="PolicyStore", now=current)
        try:
            active_summary = self.context.get_current_policy_summary(now=current)
            policy_id = str((active_summary.data.get("policy_rules") or {}).get("policy_id") or "cipherus-treasury")
            active_policy = store.get_active_policy(policy_id)
            versions = list(store.list_policy_versions(policy_id))
            decisions = sorted(store.list_decisions(limit=500), key=lambda d: (int(d.evaluated_at), str(d.decision_id)), reverse=True)
            counts: dict[str, int] = {}
            for dec in decisions:
                counts[dec.decision] = counts.get(dec.decision, 0) + 1
            reservations = [_safe(item) for item in store.list_reservations()]
            data = {
                "active_policy": {
                    **dict(active_summary.data.get("policy_rules") or {}),
                    "effective_from": getattr(active_policy, "effective_from", None),
                    "expires_at": getattr(active_policy, "expires_at", None),
                    "trusted_recipients": _safe(list(getattr(active_policy, "trusted_recipients", ()) or ())),
                    "policy_document": self._policy_safe(active_policy),
                },
                "policy_versions": [
                    {"version": getattr(p, "version", None), "policy_hash": getattr(p, "policy_hash", None),
                     "effective_from": getattr(p, "effective_from", None), "expires_at": getattr(p, "expires_at", None)}
                    for p in versions
                ],
                "decisions": [self._decision_item(dec) for dec in decisions[:max_items]],
                "decision_counts": dict(sorted(counts.items())),
                "reservations": reservations,
                "integrity": _integrity(store),
                "policy_modification": _not_available("no_authorized_policy_edit_http_endpoint", note="Policy modification is not exposed; no frontend-only policy editor exists."),
            }
            return self._envelope("treasury", data, available=True, reason=None, source="PolicyStore active policy/versions/decisions/reservations", now=current)
        except ContextError as exc:
            reason = "active_policy_not_found" if exc.code == "context_not_found" else exc.code
            return self._envelope("treasury", {"active_policy": None, "decisions": [], "reservations": []}, available=False, reason=reason, source="PolicyStore", now=current)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("treasury", {"active_policy": None, "decisions": [], "reservations": []}, available=False, reason=f"policy_read_failed:{type(exc).__name__}", source="PolicyStore", now=current)

    def approvals(self, *, now: int | None = None, limit: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        max_items = self._limit(limit, default=100)
        payment_store = self.context.payment_store
        policy_store = self.context.policy_store
        if payment_store is None and policy_store is None:
            return self._envelope("approvals", {"items": []}, available=False, reason="payment_and_policy_stores_not_configured", source="PaymentStore + PolicyStore + FinancialContextEngine.get_approval_status", now=current)
        items: list[dict[str, Any]] = []
        source_error = None
        try:
            if payment_store is not None:
                records = list(payment_store.list_all())
                records.sort(key=lambda r: (int(r.updated_at), str(r.intent_id)), reverse=True)
                for rec in records[:max_items]:
                    try:
                        approval_item = self.context.get_approval_status(intent_id=rec.intent_id, now=current)
                        approval = dict(approval_item.data)
                    except ContextError:
                        approval = None
                    decision = None
                    if policy_store is not None and rec.policy_decision_id:
                        try:
                            decision = self._decision_item(policy_store.get_decision(rec.policy_decision_id))
                        except Exception:  # noqa: BLE001
                            decision = None
                    items.append({
                        "intent_id": rec.intent_id, "invoice_id": rec.invoice_id, "payment_status": rec.status,
                        "amount_zatoshis": rec.amount_zatoshis, "asset": SUPPORTED_ASSET, "network": SUPPORTED_NETWORK,
                        "policy_decision_id": rec.policy_decision_id, "decision": decision,
                        "expires_at": rec.expires_at, "expires_at_iso": _iso(rec.expires_at),
                        "approval": approval, "can_approve": False,
                        "approval_action_reason": "no_approval_or_signing_http_endpoint",
                    })
                if policy_store is not None:
                    # Decisions that still wait for approvals have no payment record yet;
                    # list them too, so pending work is visible when both stores are configured.
                    recorded = {rec.intent_id for rec in records}
                    seen: set[str] = set()
                    waiting = sorted(
                        [d for d in policy_store.list_decisions(limit=500)
                         if d.decision == "REQUIRE_APPROVAL" and d.intent_id and d.intent_id not in recorded],
                        key=lambda d: (int(d.evaluated_at), str(d.decision_id)), reverse=True,
                    )
                    for dec in waiting:
                        if dec.intent_id in seen or len(items) >= max_items:
                            continue
                        seen.add(dec.intent_id)
                        try:
                            approval = dict(self.context.get_approval_status(decision_id=dec.decision_id, now=current).data)
                        except ContextError:
                            approval = None
                        spending = getattr(dec, "spending", None)
                        items.append({
                            "intent_id": dec.intent_id, "invoice_id": dec.intent_invoice_id, "payment_status": None,
                            "amount_zatoshis": getattr(spending, "amount_zatoshis", None), "asset": SUPPORTED_ASSET, "network": SUPPORTED_NETWORK,
                            "policy_decision_id": dec.decision_id, "decision": self._decision_item(dec),
                            "expires_at": None, "expires_at_iso": None,
                            "approval": approval, "can_approve": False,
                            "approval_action_reason": "no_approval_or_signing_http_endpoint",
                        })
            elif policy_store is not None:
                decisions = sorted(
                    [d for d in policy_store.list_decisions(limit=500) if d.decision != "ALLOW"],
                    key=lambda d: (int(d.evaluated_at), str(d.decision_id)), reverse=True,
                )
                for dec in decisions[:max_items]:
                    try:
                        approval_item = self.context.get_approval_status(decision_id=dec.decision_id, now=current)
                        approval = dict(approval_item.data)
                    except ContextError:
                        approval = None
                    items.append({
                        "intent_id": dec.intent_id, "invoice_id": dec.intent_invoice_id, "payment_status": None,
                        "amount_zatoshis": None, "asset": SUPPORTED_ASSET, "network": SUPPORTED_NETWORK,
                        "policy_decision_id": dec.decision_id, "decision": self._decision_item(dec),
                        "expires_at": None, "expires_at_iso": None,
                        "approval": approval, "can_approve": False,
                        "approval_action_reason": "no_approval_or_signing_http_endpoint",
                    })
        except Exception as exc:  # noqa: BLE001
            source_error = f"approvals_read_failed:{type(exc).__name__}"
        if source_error:
            return self._envelope("approvals", {"items": []}, available=False, reason=source_error, source="PaymentStore + PolicyStore", now=current)
        status_counts: dict[str, int] = {}
        for item in items:
            status = (item.get("approval") or {}).get("approval_status") or "UNKNOWN"
            status_counts[status] = status_counts.get(status, 0) + 1
        data = {
            "items": items, "returned": len(items), "status_counts": dict(sorted(status_counts.items())),
            "pending_count": sum(1 for item in items if (item.get("approval") or {}).get("approval_status") in ("PENDING", "INSUFFICIENT")),
            "approval_action": _not_available("no_approval_or_signing_http_endpoint", note="Approval actions require existing authorized signing workflows; none are exposed by this read-only UI API."),
            "signing_note": "Browser-side signing is not implemented and private signing keys are never stored or accepted by the frontend.",
        }
        return self._envelope("approvals", data, available=True, reason=None, source="FinancialContextEngine.get_approval_status (read-only counts/requirements)", now=current)

    def audit(self, *, now: int | None = None, limit: int | None = None, source: str = "copilot") -> dict[str, Any]:
        current = self._now(now)
        max_items = self._limit(limit, default=100)
        if source not in ("copilot", "key"):
            raise ValueError("source must be 'copilot' or 'key'")
        data: dict[str, Any] = {
            "events": [], "event_count": 0, "source": source,
            "trust": {
                "local_verification": {"available": True, "scope": "local", "status": "UNKNOWN"},
                "external_anchor": {"available": False, "deployed": False, "status": "NOT_DEPLOYED", "scope": "external", "reason": "external_trust_anchor_not_deployed_m011_blocked"},
                "trust_checkpoint": _not_available("trust_anchor_not_configured", note="Local/external checkpoint verification is not wired into this read-only UI API."),
                "trust_gate": _not_available("trust_gate_not_configured"),
                "recovery": _not_available("recovery_status_not_configured"),
            },
            "store_integrity": {
                "copilot_audit": _integrity(self.audit_store),
                "payments": _integrity(self.context.payment_store),
                "policy": _integrity(self.context.policy_store),
                "invoices": _integrity(self.context.invoice_store),
                "fraud": _integrity(self.context.fraud_store),
            },
        }
        try:
            item = self.context.get_audit_summary(limit=min(50, max_items), source=source, now=current)
            data.update({
                "events": list(item.data.get("events") or []),
                "event_count": item.data.get("event_count"),
                "retention_days": item.data.get("retention_days"),
                "raw_prompt_text_included": item.data.get("raw_prompt_text_included", False),
                "object_id": item.object_id, "data_source": item.data_source,
                "provenance": dict(item.provenance), "integrity_status": item.integrity_status,
            })
            if source == "copilot":
                chain = self.audit_store.verify_chain()
                data["chain"] = {
                    "valid": bool(chain.get("valid")), "event_count": chain.get("event_count"),
                    "head_hash": chain.get("head_hash"), "prefix_hash": chain.get("prefix_hash"),
                    "error_count": len(chain.get("errors") or ()),
                }
                data["trust"]["local_verification"]["status"] = "VERIFIED" if chain.get("valid") else "FAILED"
                data["trust"]["local_verification"]["scope_note"] = "Local Copilot audit hash-chain verification only; not an independent external attestation."
                status = self.audit_store.status(now=current)
                data["retention"] = {
                    "retention_days": status.get("retention_days"), "event_count": status.get("event_count"),
                    "eligible_for_purge": status.get("eligible_for_purge"), "store_prompt_text": status.get("store_prompt_text"),
                    "oldest_event_at": status.get("oldest_event_at"),
                }
            return self._envelope("audit", data, available=True, reason=None, source="CopilotAuditStore + FinancialContextEngine.get_audit_summary", now=current)
        except ContextError as exc:
            available = exc.code != "context_source_unavailable"
            data["note"] = exc.message
            return self._envelope("audit", data, available=available, reason=None if available else exc.code, source="CopilotAuditStore", now=current)
        except Exception as exc:  # noqa: BLE001
            return self._envelope("audit", data, available=False, reason=f"audit_read_failed:{type(exc).__name__}", source="CopilotAuditStore", now=current)

    def settings(self, *, now: int | None = None) -> dict[str, Any]:
        current = self._now(now)
        data = {
            "network": SUPPORTED_NETWORK, "asset": SUPPORTED_ASSET,
            "environment": "local_development",
            "application": {
                "name": "CIPHERUS Console", "frontend_version": "m013-ui-v1", "backend_ui_version": "m013-ui-v1",
                "build_system": "no-build static ES modules served by loopback Python API",
                "authentication": "optional bearer token (sessionStorage only) or loopback without token",
                "execution_authority": "none",
            },
            "safety": {
                "browser_side_signing": False, "direct_wallet_rpc": False, "private_keys_in_browser": False,
                "api_keys_in_settings": False, "payment_execution_endpoints": [], "policy_editor": False,
            },
            "capabilities": self._capabilities(),
            "classification": list(DATA_CLASSIFICATIONS),
            "secrets_policy": "No API keys, wallet seeds, private keys, viewing/spending keys, RPC credentials or KMS material are accepted, stored or displayed by the frontend.",
        }
        return self._envelope("settings", data, available=True, reason=None, source="Copilot read-only configuration", now=current)

    def wallet(self, *, now: int | None = None) -> dict[str, Any]:
        return self.operations.wallet(now=self._now(now))

    def trust(self, *, now: int | None = None) -> dict[str, Any]:
        return self.operations.trust(now=self._now(now))

    def infrastructure(self, *, now: int | None = None) -> dict[str, Any]:
        return self.operations.infrastructure(now=self._now(now))

    def health(self, *, now: int | None = None) -> dict[str, Any]:
        return self.operations.health(now=self._now(now))

    def capabilities(self, *, now: int | None = None) -> dict[str, Any]:
        return self.operations.capabilities(now=self._now(now))

    def operations_list(self, *, now: int | None = None, status: str | None = None, q: str | None = None, limit: int | None = None) -> dict[str, Any]:
        return self.operations.operations(now=self._now(now), status=status, q=q, limit=limit)

    def operation_detail(self, operation_id: str, *, now: int | None = None) -> dict[str, Any]:
        return self.operations.operation_detail(operation_id, now=self._now(now))

    @staticmethod
    def _capabilities() -> list[dict[str, Any]]:
        return [
            {"id": "copilot_chat_and_explanations", "label": "Copilot chat, explanations and summaries", "available": True, "mode": "read_only_advisory"},
            {"id": "payment_draft_preparation", "label": "Prepare non-executable Payment Intent draft", "available": True, "mode": "draft_only"},
            {"id": "payments_read", "label": "Read payments/reconciliation state", "available": True, "mode": "read_only"},
            {"id": "payment_creation_execution", "label": "Create/approve/sign/execute/broadcast payments", "available": False, "reason": "no_execution_or_signing_http_endpoint"},
            {"id": "wallet_balance_rpc", "label": "Wallet balance / live RPC status", "available": False, "reason": "no_authorized_wallet_or_rpc_http_endpoint"},
            {"id": "invoice_read", "label": "Read invoice verification/duplicate/match/risk", "available": True, "mode": "read_only"},
            {"id": "invoice_upload", "label": "Upload/ingest invoices", "available": False, "reason": "no_invoice_ingestion_http_endpoint"},
            {"id": "risk_read", "label": "Read fraud assessments and model limitations", "available": True, "mode": "read_only"},
            {"id": "treasury_read", "label": "Read policies, decisions, reservations", "available": True, "mode": "read_only"},
            {"id": "policy_modification", "label": "Modify treasury policies", "available": False, "reason": "no_authorized_policy_edit_http_endpoint"},
            {"id": "approvals_read", "label": "Read approval requirements/counts/status", "available": True, "mode": "read_only"},
            {"id": "approval_signing", "label": "Approve/sign payments", "available": False, "reason": "no_approval_or_signing_http_endpoint"},
            {"id": "audit_local", "label": "Local Copilot audit hash-chain verification", "available": True, "mode": "local_verification_only"},
            {"id": "external_anchor", "label": "Independent external trust anchor", "available": False, "reason": "external_trust_anchor_not_deployed_m011_blocked"},
            {"id": "trust_gate_status", "label": "TrustGate status", "available": False, "reason": "trust_gate_not_wired_into_readonly_ui"},
            {"id": "recovery", "label": "Recovery operations/status", "available": False, "reason": "no_recovery_http_endpoint"},
            {"id": "key_management", "label": "Key rotation/revocation", "available": False, "reason": "no_key_management_http_endpoint"},
        ]
