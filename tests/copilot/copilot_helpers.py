"""Shared deterministic helpers for Milestone 012 Copilot tests."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests"
for _path in (str(ROOT), str(TESTS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.copilot.audit import CopilotAuditStore
from cipherus.copilot.context import FinancialContextEngine, StaticRecipientRegistry
from cipherus.copilot.core import CopilotCore, CopilotLimits
from cipherus.copilot.nl_intent import deterministic_extraction
from cipherus.copilot.providers import (
    DeterministicMockProvider, GenerateRequest, ModelProvider, ProviderCapabilities, ProviderHealth,
    ProviderResult, ProviderTimeoutError, ProviderUnavailableError,
)
from cipherus.copilot.routing import RoutingPolicy
from cipherus.copilot.schemas import EXPLANATION_SCHEMA, INTENT_EXTRACTION_SCHEMA, TASK_CATEGORIES
from infrastructure.helpers import NOW, StateEnvironment

ADDRESS_A = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
ADDRESS_B = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(150, 193)))])
CLEAR_TEXT = f"Pay 15 TAZ to {ADDRESS_A} on zcash-testnet for invoice INV-1200."
CLEAR_TEXT_SMALL = f"Pay 0.5 TAZ to {ADDRESS_A} on zcash-testnet for invoice INV-1201."


def make_audit_store(tmp_path: Path, **kwargs: Any) -> CopilotAuditStore:
    return CopilotAuditStore(tmp_path / "copilot-audit.sqlite3", clock=lambda: NOW, **kwargs)


def make_core(
    tmp_path: Path,
    *,
    providers: Iterable[ModelProvider] | None = None,
    routing: RoutingPolicy | None = None,
    context: FinancialContextEngine | None = None,
    audit_store: CopilotAuditStore | None = None,
    limits: CopilotLimits | Mapping[str, Any] | None = None,
    recipient_registry: Any = None,
    policy_store: Any = None,
    payment_store: Any = None,
    invoice_store: Any = None,
    fraud_store: Any = None,
    clock: Any = None,
) -> CopilotCore:
    clock = clock or (lambda: NOW)
    audit_store = audit_store or CopilotAuditStore(tmp_path / "copilot-audit.sqlite3", clock=clock)
    if context is None:
        context = FinancialContextEngine(
            policy_store=policy_store, payment_store=payment_store, invoice_store=invoice_store,
            fraud_store=fraud_store, audit_store=audit_store, recipient_registry=recipient_registry,
            clock=clock,
        )
    provider_list = list(providers) if providers is not None else [DeterministicMockProvider(provider_id="mock-local", clock=clock)]
    if routing is None:
        routing = RoutingPolicy([provider.provider_id for provider in provider_list])
    core = CopilotCore(
        providers=provider_list, routing=routing, context=context, audit_store=audit_store,
        limits=limits, clock=clock, sleep=lambda _seconds: None,
    )
    return core


def make_state_env(tmp_path: Path) -> dict[str, Any]:
    env = StateEnvironment(tmp_path / "state", with_records=True)
    invoice_record_id, fraud_assessment_id = env.add_invoice_and_fraud_records()
    return {"env": env, "invoice_record_id": invoice_record_id, "fraud_assessment_id": fraud_assessment_id}


def core_with_env(tmp_path: Path, state: dict[str, Any], **kwargs: Any) -> CopilotCore:
    from cipherus.fraud_store import FraudStore
    from cipherus.invoice_store import InvoiceStore
    from cipherus.payments import PaymentStore
    from cipherus.policy_store import PolicyStore

    env = state["env"]
    return make_core(
        tmp_path,
        policy_store=PolicyStore(env.policy_db), payment_store=PaymentStore(env.payments_db),
        invoice_store=InvoiceStore(env.invoice_db), fraud_store=FraudStore(env.fraud_db),
        **kwargs,
    )


class FakeCloudProvider(ModelProvider):
    """Deterministic simulated non-local provider used to test routing/minimization only (no network)."""

    def __init__(self, *, provider_id: str = "fake-cloud", model_id: str = "fake-cloud-model", available: bool = True, fail: Exception | None = None, clock: Any = lambda: NOW):
        super().__init__(provider_id=provider_id, model_id=model_id, model_version="test-1", clock=clock)
        self.available = available
        self.fail = fail
        self.requests: list[GenerateRequest] = []
        self.structured_calls = 0
        self.explanation_calls = 0

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider_id=self.provider_id, provider_type="fake_cloud", local=False, uses_network=True,
            deterministic=False, real_inference=True, models=(self.model_id,),
            supported_task_categories=TASK_CATEGORIES, notes=("Test double for routing; not a real cloud provider.",),
        )

    def health(self) -> ProviderHealth:
        return ProviderHealth(self.provider_id, self.available, None if self.available else "simulated_cloud_unavailable", int(time.time()), False, True)

    def _result(self, data: dict[str, Any]) -> ProviderResult:
        text = json.dumps(data, sort_keys=True)
        return ProviderResult(text=text, usage={"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}, provider_request_id="cloud-test")

    def generate_structured(self, request: GenerateRequest) -> ProviderResult:
        self.requests.append(request)
        self.structured_calls += 1
        if self.fail is not None:
            raise self.fail
        if not self.available:
            raise ProviderUnavailableError("provider_unavailable", "simulated cloud unavailable")
        return self._result(deterministic_extraction(request.user_input))

    def generate_explanation(self, request: GenerateRequest) -> ProviderResult:
        self.requests.append(request)
        self.explanation_calls += 1
        if self.fail is not None:
            raise self.fail
        if not self.available:
            raise ProviderUnavailableError("provider_unavailable", "simulated cloud unavailable")
        facts = dict(request.grounded_facts or {})
        return self._result({
            "interpretation": "Cloud test interpretation based only on deterministic facts.",
            "recommendations": list(facts.get("recommendations") or ["Review deterministic result."])[:3],
            "uncertainties": list(facts.get("uncertainties") or [])[:3],
        })


class FlakyMockProvider(DeterministicMockProvider):
    def __init__(self, *, fail_every: int = 0, fail_next: int = 0, failure_mode: str = "timeout", **kwargs: Any):
        super().__init__(**kwargs)
        self.fail_every = fail_every
        self.fail_next = fail_next
        self.failure_mode = failure_mode
        self.calls = 0

    def generate_structured(self, request: GenerateRequest) -> ProviderResult:
        self.calls += 1
        if self.fail_every and self.calls % self.fail_every == 0:
            if self.failure_mode == "timeout":
                raise ProviderTimeoutError("simulated periodic timeout")
            raise ProviderUnavailableError("provider_unavailable", "simulated periodic outage")
        return super().generate_structured(request)

    def generate_explanation(self, request: GenerateRequest) -> ProviderResult:
        self.calls += 1
        if self.fail_every and self.calls % self.fail_every == 0:
            if self.failure_mode == "timeout":
                raise ProviderTimeoutError("simulated periodic timeout")
            raise ProviderUnavailableError("provider_unavailable", "simulated periodic outage")
        return super().generate_explanation(request)


def audit_events_for(core: CopilotCore, session_id: str, event_type: str | None = None) -> list[dict[str, Any]]:
    return core.audit_store.list_events(session_id=session_id, event_type=event_type, limit=500)
