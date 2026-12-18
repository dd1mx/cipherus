"""Shared helpers for M015 integrated operational validation.

Everything here uses real local deterministic services (SQLite stores, real
policy/approval/KMS/TrustGate/PaymentOrchestrator classes) with an explicitly
simulated ``ZcashBackend`` test double. No live wallet/RPC, mainnet, secrets or
real payment is used. Tests/evidence derived from this helper are labelled
``SIMULATION`` / ``INTEGRATION`` as appropriate.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
TESTS = ROOT / "tests"
COPILOT_TESTS = TESTS / "copilot"
for _path in (str(ROOT), str(TESTS), str(COPILOT_TESTS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from cipherus.approvals import approval_signing_bytes, evaluate_approvals, intent_hash  # noqa: E402
from cipherus.managed_approvals import create_managed_approval, evaluate_managed_approvals  # noqa: E402
from cipherus.operational_validation import EnvironmentPreflight, READY  # noqa: E402
from cipherus.payment_intent import verify_payment_intent  # noqa: E402
from cipherus.payments import PaymentOrchestrator, PaymentStore  # noqa: E402
from cipherus.policies import InvoicePolicyContext, TreasuryPolicy  # noqa: E402
from cipherus.policy import PolicyEngine  # noqa: E402
from cipherus.policy_store import PolicyStore  # noqa: E402
from cipherus.security_runtime import SecurityProfileConfig, start_security_runtime  # noqa: E402
from cipherus.trust_anchor import collect_local_state, create_checkpoint_from_local_state  # noqa: E402
from cipherus.trust_anchor_provider import DeterministicFakeAnchorProvider  # noqa: E402
from cipherus.trust_recovery import TrustStateManager  # noqa: E402
from cipherus.zcash_backend import BackendBalance  # noqa: E402
from infrastructure.helpers import FakeBackend, make_status  # noqa: E402
from key_fixtures import NOW, setup_team  # noqa: E402
from security.fault_injection import make_intent  # noqa: E402

APP_ID = "cipherus"
NETWORK = "zcash-testnet"
TXID = "ab" * 32
BLOCK_HASH = "00" * 32
BLOCK_HEIGHT = 4_746_000
SIMULATED_BACKEND_ID = "m015-simulated-zcash"
SIMULATED_PROVIDER_TYPE = "simulated_test_double"
PENDING_STATUS = make_status(txid=TXID, confirmations=0, block_height=None, block_hash=None, tip=BLOCK_HEIGHT - 1)
CONFIRMED_STATUS = make_status(txid=TXID, confirmations=2, block_height=BLOCK_HEIGHT, block_hash=BLOCK_HASH, tip=BLOCK_HEIGHT + 1)
OPERATOR_FIXTURE = {
    "authenticated": True,
    "operator_id": "m015-operator",
    "role": "operator",
    "permissions": ["operations.read", "copilot.use", "session.read"],
    "source": "m015_test_fixture_operator",
    "production_identity_provider_configured": False,
}


def simulated_backend(*, statuses: list[Any] | None = None, send_behavior: Any = None, balance_zats: int = 1_000_000, **overrides: Any) -> FakeBackend:
    """Explicitly simulated ``ZcashBackend`` test double (never live Zcash)."""
    params: dict[str, Any] = {
        "backend_id": SIMULATED_BACKEND_ID,
        "provider_type": SIMULATED_PROVIDER_TYPE,
        "notes": ("M015 deterministic simulation test double; not a live Zcash wallet/RPC.",),
        "balance": BackendBalance(balance_zats, balance_zats, 0, 0),
        "statuses": list(statuses) if statuses is not None else [PENDING_STATUS, CONFIRMED_STATUS],
        "details": {"txid": TXID, "confirmations": 2, "block_height": BLOCK_HEIGHT, "simulated": True},
        "send_behavior": send_behavior,
    }
    params.update(overrides)
    return FakeBackend(**params)


def build_integrated_stack(
    root: Path,
    *,
    now: int = NOW,
    policy: TreasuryPolicy | None = None,
    backend: FakeBackend | None = None,
    publish_checkpoint: bool = True,
) -> dict[str, Any]:
    """Build real local services with a simulated Zcash backend and local/fake anchor."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    team = setup_team(root / "kms", clock_now=now)
    key_service = team["service"]
    key_store = team["store"]
    key_db = key_store.path
    policy_db = root / "policy.sqlite3"
    payments_db = root / "payments.sqlite3"
    policy_store = PolicyStore(policy_db)
    policy = policy or TreasuryPolicy(required_approval_roles=("treasury", "compliance"))
    policy_store.add_policy(policy, now=now)
    engine = PolicyEngine(policy_store, clock=lambda: now)
    payment_store = PaymentStore(payments_db)
    backend = backend or simulated_backend()
    state_paths = {"policy": policy_db, "payments": payments_db, "keys": key_db}
    provider = DeterministicFakeAnchorProvider(
        application_id=APP_ID, network=NETWORK, anchor_id="m015-local-dev-anchor",
        clock=lambda: now,
    )
    checkpoint = None
    if publish_checkpoint:
        initial_snapshot = collect_local_state(policy_db=policy_db, key_db=key_db, store_paths=state_paths)
        checkpoint = create_checkpoint_from_local_state(
            provider, initial_snapshot, created_at=now, application_id=APP_ID, network=NETWORK,
        )
    manager = TrustStateManager(root / "trust_state.sqlite3", allowed_admins=("admin-primary",))
    runtime = start_security_runtime(
        SecurityProfileConfig(
            profile="development", application_id=APP_ID, network=NETWORK,
            anchor_id="m015-local-dev-anchor", recovery_db=str(root / "trust_state.sqlite3"),
            max_checkpoint_age_seconds=3600, max_verification_age_seconds=900,
        ),
        provider=provider, state_paths=state_paths, policy_db=policy_db, key_db=key_db,
        recovery_manager=manager, clock=lambda: now, now=now, activate=False,
    )
    trust_evaluation = runtime.verify_now(now=now) if publish_checkpoint else None
    # Dev-profile gate enforcement on KMS and PolicyStore (the runtime is intentionally not globally activated).
    key_service.trust_gate = runtime.gate
    policy_store._trust_gate = runtime.gate
    orchestrator = PaymentOrchestrator(
        backend, payment_store, policy_engine=engine, key_management=key_service, trust_gate=runtime.gate,
        min_confirmations=1, confirm_timeout_seconds=120, poll_interval_seconds=1,
        clock=lambda: now, sleep=lambda _seconds: None,
    )
    return {
        "root": root, "now": now, "team": team, "key_service": key_service, "key_store": key_store,
        "key_db": key_db, "policy": policy, "policy_store": policy_store, "policy_db": policy_db,
        "engine": engine, "payment_store": payment_store, "payments_db": payments_db,
        "backend": backend, "provider": provider, "manager": manager, "runtime": runtime,
        "gate": runtime.gate, "orchestrator": orchestrator, "checkpoint": checkpoint,
        "trust_evaluation": trust_evaluation, "state_paths": state_paths,
    }


def preflight_for_stack(stack: dict[str, Any], *, now: int | None = None) -> dict[str, Any]:
    now = stack["now"] if now is None else now
    preflight = EnvironmentPreflight(
        configured_network=NETWORK,
        wallet_backend=stack["backend"],
        wallet_sync_probe=lambda: {"scanning": False, "synced": True, "source": "m015_simulated_sync_probe"},
        fee_policy={"source": "m015_configured_safe_fee_policy", "max_fee_zats": 10_000},
        payment_store=stack["payment_store"],
        policy_store=stack["policy_store"],
        key_management=stack["key_service"],
        trust_gate=stack["gate"],
        security_runtime=stack["runtime"],
        operator=dict(OPERATOR_FIXTURE),
        clock=lambda: now,
    )
    return preflight.run(now=now)


def integrity_summary(report: Any) -> dict[str, Any]:
    if isinstance(report, dict):
        return {"valid": report.get("valid") is True, "code": report.get("code")}
    return {"valid": getattr(report, "valid", None) is True, "code": getattr(report, "code", None)}


def run_simulated_lifecycle(root: Path, *, now: int = NOW, invoice_id: str = "INV-M015-E2E-1", amount_zats: int = 20_000) -> dict[str, Any]:
    """Run the complete M015 payment lifecycle through existing local services (SIMULATION)."""
    stack = build_integrated_stack(root, now=now)
    preflight = preflight_for_stack(stack, now=now)
    if preflight["overall_status"] != READY:
        raise AssertionError(f"simulated preflight not READY: {preflight['blocking_checks']}")
    backend = stack["backend"]
    policy_store = stack["policy_store"]
    payment_store = stack["payment_store"]
    engine = stack["engine"]
    orchestrator = stack["orchestrator"]
    gate = stack["gate"]
    runtime = stack["runtime"]
    key_service = stack["key_service"]

    # 1-4. Create/validate intent, recipient, amount/asset, invoice metadata.
    intent = make_intent(
        amount=amount_zats, invoice_id=invoice_id, now=now,
        purpose="M015 integrated policy-controlled payment lifecycle (simulation)",
    )
    intent_verification = verify_payment_intent(intent, now=now)
    if not intent_verification.valid:
        raise AssertionError(f"intent verification failed: {intent_verification.code}")
    recipient_validation = backend.validate_address(intent["recipient_address"])
    if not recipient_validation.get("valid"):
        raise AssertionError("simulated backend rejected recipient")
    invoice_context = InvoicePolicyContext(
        risk_level="LOW", risk_score=0, verification_passed=True, reason_codes=(),
        duplicate_outcome="NO_DUPLICATE", match_outcome="MATCH",
    )
    # 5-6. Evaluate Treasury Policy and verify decision.
    decision = orchestrator.evaluate_policy(intent, invoice_context=invoice_context, now=now)
    if not decision.authorizing or decision.required_approvals < 1:
        raise AssertionError(f"expected authorizing approval-required decision, got {decision.decision}")
    active_policy = engine.current_policy()
    decision_policy_matches = (
        decision.policy_id == active_policy.policy_id
        and decision.policy_version == active_policy.version
        and decision.policy_hash == active_policy.policy_hash
        and decision.intent_id == intent["intent_id"]
        and decision.intent_hash == intent_hash(intent)
    )
    if not decision_policy_matches:
        raise AssertionError("policy decision does not match active policy/intent binding")
    # 7-10. Approvals through managed KMS keys; cryptographic and policy binding verification.
    approvals = [
        create_managed_approval(key_service, intent, "treasury-1", "treasury", now=now + 1, decision=decision),
        create_managed_approval(key_service, intent, "compliance-1", "compliance", now=now + 1, decision=decision),
    ]
    approval_policy = engine.approval_policy_for(decision)
    crypto_eval = evaluate_approvals(intent, approvals, approval_policy, now=now + 1, decision=decision)
    managed_eval = evaluate_managed_approvals(key_service, intent, approvals, approval_policy, now=now + 1, decision=decision)
    if not crypto_eval.valid or not managed_eval.valid:
        raise AssertionError(f"approval verification failed: {crypto_eval.code}/{managed_eval.code}")
    # 11-13. TrustGate, KMS availability, idempotent approval/execution preparation.
    gate_allowed_before = bool(gate.is_allowed("payment.execute"))
    if not gate_allowed_before:
        raise AssertionError("TrustGate did not authorize payment.execute")
    record_approved = orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=now + 2)
    if record_approved.status != "approved":
        raise AssertionError(f"expected approved record, got {record_approved.status}")
    # 14-16. Execute through existing orchestrator; simulated backend broadcast only once.
    record_broadcast = orchestrator.execute(intent, now=now + 3)
    if record_broadcast.status != "broadcast" or record_broadcast.txid != TXID:
        raise AssertionError(f"unexpected broadcast record: {record_broadcast.status}/{record_broadcast.txid}")
    second_execute = orchestrator.execute(intent, now=now + 4)  # idempotent refresh, never resend
    if second_execute.status not in ("broadcast", "confirmed"):
        raise AssertionError(f"unexpected idempotent execute status: {second_execute.status}")
    # 17-19. Reconcile and obtain confirmations; recipient-side not supported by single simulated backend.
    record_reconciled = orchestrator.reconcile(intent["intent_id"], now=now + 5)
    if record_reconciled.status != "confirmed" or record_reconciled.confirmations < 2:
        raise AssertionError(f"reconciliation did not confirm: {record_reconciled.status}/{record_reconciled.confirmations}")
    record_confirmed = orchestrator.reconcile(intent["intent_id"], now=now + 6)
    if record_confirmed.status != "confirmed":
        raise AssertionError("confirmed record regressed")
    if len(backend.send_calls) != 1:
        raise AssertionError(f"expected exactly one simulated send, got {len(backend.send_calls)}")
    details = backend.get_transaction_details(record_confirmed.txid)
    # 20. Audit journal/checkpoint/lifecycle evidence (local integrity only; no external trust claim).
    post_snapshot = collect_local_state(policy_db=stack["policy_db"], key_db=stack["key_db"], store_paths=stack["state_paths"])
    post_checkpoint = create_checkpoint_from_local_state(
        stack["provider"], post_snapshot, created_at=now + 10, application_id=APP_ID, network=NETWORK,
    )
    post_evaluation = runtime.verify_now(now=now + 10)
    runtime_health = runtime.health(now=now + 10)
    payment_integrity = integrity_summary(payment_store.verify_integrity())
    policy_integrity = integrity_summary(policy_store.verify_integrity())
    kms_audit = key_service.verify_audit()
    kms_integrity = {"valid": getattr(kms_audit, "valid", False) is True}
    events = key_service.get_audit_events(event_type="SIGN_SUCCEEDED")
    sign_metadata = []
    for event in events:
        details_obj = event.get("details") or {}
        sign_metadata.append({
            "event_type": event.get("event_type"),
            "key_id": event.get("key_id"),
            "identity_id": event.get("identity_id"),
            "operation_ref": event.get("operation_ref"),
            "timestamp": event.get("timestamp"),
            "statement_sha256": details_obj.get("statement_sha256") if isinstance(details_obj, dict) else None,
        })
    approval_summaries = []
    for statement in approvals:
        approval_summaries.append({
            "protocol_version": statement.get("protocol_version"),
            "role": statement.get("role"),
            "approver_public_key": statement.get("approver_public_key"),
            "intent_id": statement.get("intent_id"),
            "intent_hash": statement.get("intent_hash"),
            "policy_decision_id": statement.get("policy_decision_id"),
            "policy_id": statement.get("policy_id"),
            "policy_version": statement.get("policy_version"),
            "policy_hash": statement.get("policy_hash"),
            "required_approvals": statement.get("required_approvals"),
            "decided_at": statement.get("decided_at"),
            "expires_at": statement.get("expires_at"),
            "signature_present": isinstance(statement.get("signature"), str) and bool(statement.get("signature")),
            "statement_sha256": hashlib.sha256(approval_signing_bytes(statement)).hexdigest(),
        })
    reservation = policy_store.get_reservation(decision.decision_id)
    evidence = {
        "schema": "cipherus-m015-lifecycle-evidence-v1",
        "generated_at": now,
        "execution_type": "SIMULATION",
        "environment": "temporary local SQLite + real local KMS/Policy/Approval/TrustGate/PaymentOrchestrator services + simulated ZcashBackend test double + deterministic fake local anchor provider (development profile)",
        "live_testnet": False,
        "real_zcash_transaction": False,
        "mainnet_used": False,
        "network": NETWORK,
        "backend": {
            "backend_id": SIMULATED_BACKEND_ID,
            "provider_type": SIMULATED_PROVIDER_TYPE,
            "api_version": backend.capabilities.api_version,
            "fee_reporting": backend.capabilities.fee_reporting,
            "supports_send": backend.capabilities.supports_send,
            "supports_shielded": backend.capabilities.supports_shielded,
            "simulated_txid": record_confirmed.txid,
            "simulated_txid_note": "fixed deterministic test-double txid ('ab'*32); NOT a real testnet transaction",
            "send_call_count": len(backend.send_calls),
            "status_call_count": len(backend.status_calls),
        },
        "preflight": {
            "overall_status": preflight["overall_status"],
            "live_execution_allowed": preflight["live_execution_allowed"],
            "checks": {name: {"status": item["status"], "reason": item["reason"]} for name, item in preflight["checks"].items()},
            "note": "READY only for this explicitly simulated test-double stack; actual live environment preflight is BLOCKED (see evidence/m015-environment-readiness.json).",
        },
        "intent": {
            "intent_id": intent["intent_id"],
            "intent_hash": intent_hash(intent),
            "amount_zatoshis": intent["amount"],
            "asset": intent["asset"],
            "network": intent["network"],
            "invoice_id": intent["invoice_id"],
            "recipient_address": intent["recipient_address"],
            "recipient_validation": {"valid": bool(recipient_validation.get("valid")), "is_shielded": bool(recipient_validation.get("is_shielded")), "wallet_isvalid": recipient_validation.get("wallet_isvalid")},
            "issuer_public_key": intent["issuer_public_key"],
            "verification": {"valid": intent_verification.valid, "code": intent_verification.code},
            "expires_at": intent["expires_at"],
        },
        "invoice_context": {
            "risk_level": invoice_context.risk_level,
            "risk_score": invoice_context.risk_score,
            "verification_passed": invoice_context.verification_passed,
            "duplicate_outcome": invoice_context.duplicate_outcome,
            "match_outcome": invoice_context.match_outcome,
        },
        "policy": {
            "policy_id": decision.policy_id,
            "policy_version": decision.policy_version,
            "policy_hash": decision.policy_hash,
            "decision_id": decision.decision_id,
            "decision": decision.decision,
            "decision_hash": decision.decision_hash,
            "reason_codes": list(decision.reason_codes),
            "required_approvals": decision.required_approvals,
            "required_roles": list(decision.required_roles),
            "allowed_roles": list(decision.allowed_roles),
            "active_policy_matches_decision": decision_policy_matches,
            "reservation_final_status": reservation.get("status") if isinstance(reservation, dict) else None,
        },
        "approvals": {
            "identities": ["treasury-1", "compliance-1"],
            "roles": [statement.get("role") for statement in approvals],
            "statements_count": len(approval_summaries),
            "cryptographic_verification": {"valid": crypto_eval.valid, "code": crypto_eval.code, "approvals_count": crypto_eval.approvals_count, "roles": list(crypto_eval.roles)},
            "managed_kms_verification": {"valid": managed_eval.valid, "code": managed_eval.code, "approvals_count": managed_eval.approvals_count, "roles": list(managed_eval.roles)},
            "policy_binding_verified": crypto_eval.valid and managed_eval.valid,
            "statements": approval_summaries,
        },
        "trust_gate": {
            "profile": runtime.profile,
            "hardened_mode_active": runtime.hardened,
            "trust_state": stack["manager"].state(),
            "payment_execute_allowed_before": gate_allowed_before,
            "payment_execute_allowed_after": bool(gate.is_allowed("payment.execute")),
            "local_trust_evaluation_after": getattr(post_evaluation, "outcome", None),
            "external_anchor_deployed": bool(runtime_health.get("external_anchor_deployed")),
            "security_status": runtime_health.get("security_status"),
            "note": "development profile with local/fake in-memory anchor; local integrity/checkpoint only, NOT independent external trust",
        },
        "kms": {
            "provider_id": getattr(key_service.provider, "provider_id", None),
            "provider_type": key_service.capabilities.provider_type,
            "security_level": key_service.capabilities.security_level,
            "hardware_backed": key_service.capabilities.hardware_backed,
            "external_kms": bool(getattr(key_service.capabilities, "external_kms", False)),
            "sign_succeeded_events": sign_metadata,
            "audit_chain": kms_integrity,
        },
        "execution": {
            "approved_record": {"status": record_approved.status, "approvals_count": record_approved.approvals_count, "approval_roles": list(record_approved.approval_roles), "policy_decision_id": record_approved.policy_decision_id, "policy_hash": record_approved.policy_hash},
            "broadcast_record": {"status": record_broadcast.status, "txid": record_broadcast.txid, "confirmations": record_broadcast.confirmations},
            "second_execute_idempotent": {"status": second_execute.status, "send_calls_after": len(backend.send_calls), "note": "same intent execute returned current record; no second send"},
            "reconciled_record": {"status": record_reconciled.status, "confirmations": record_reconciled.confirmations, "block_height": record_reconciled.block_height, "block_hash": record_reconciled.block_hash},
            "final_confirmed_record": {"status": record_confirmed.status, "txid": record_confirmed.txid, "confirmations": record_confirmed.confirmations, "block_height": record_confirmed.block_height, "block_hash": record_confirmed.block_hash, "confirmed_at": record_confirmed.confirmed_at, "send_call_count": len(backend.send_calls)},
            "fee": {"fee_zats": None, "fee_estimation_available": False, "configured_fee_policy": {"source": "m015_configured_safe_fee_policy", "max_fee_zats": 10_000}, "note": "simulated backend has no fee reporting; no fee value was fabricated"},
            "recipient_side_verification": {"supported": False, "status": "NOT_SUPPORTED_IN_SINGLE_BACKEND_SIMULATION", "note": "single simulated backend test double; no independent recipient wallet"},
            "backend_transaction_details": {"txid_matches": details.get("txid") == record_confirmed.txid, "confirmations": details.get("confirmations"), "simulated": details.get("simulated")},
        },
        "audit_integrity": {
            "payment_store": payment_integrity,
            "policy_store": policy_integrity,
            "kms_audit": kms_integrity,
            "trust_state_events": integrity_summary(stack["manager"].verify_events()),
        },
        "checkpoints": {
            "initial": {"sequence": stack["checkpoint"]["sequence"], "checkpoint_id": stack["checkpoint"]["checkpoint_id"], "created_at": stack["checkpoint"]["created_at"]},
            "post_lifecycle": {"sequence": post_checkpoint["sequence"], "checkpoint_id": post_checkpoint["checkpoint_id"], "created_at": post_checkpoint["created_at"]},
            "provider_type": "deterministic_fake_test_only",
            "independent_external_trust": False,
            "external_anchor_deployed": False,
            "local_trust_evaluation_after": getattr(post_evaluation, "outcome", None),
        },
        "limitations": [
            "No live Zcash wallet/RPC was used; backend is an injected simulated test double.",
            "No real testnet broadcast, fee, confirmation or recipient-wallet evidence exists in this evidence.",
            "Trust anchor is deterministic fake in development profile; local integrity only, no independent external trust.",
            "KMS is local encrypted software provider (hardware_backed=false), not HSM/external KMS.",
            "HTTP controlled financial workflow is unavailable; lifecycle was exercised through existing Python services.",
        ],
        "secrets_included": False,
    }
    return {"stack": stack, "intent": intent, "decision": decision, "approvals": approvals, "record": record_confirmed, "preflight": preflight, "evidence": evidence}


def _latency_stats(samples_ns: list[int]) -> dict[str, Any]:
    ordered = sorted(samples_ns)
    count = len(ordered)
    if count == 0:
        return {"samples": 0, "unit": "milliseconds"}
    middle = count // 2
    median = ordered[middle] if count % 2 == 1 else (ordered[middle - 1] + ordered[middle]) / 2
    return {
        "samples": count,
        "unit": "milliseconds",
        "min_ms": round(ordered[0] / 1_000_000, 4),
        "median_ms": round(median / 1_000_000, 4),
        "mean_ms": round(sum(ordered) / count / 1_000_000, 4),
        "max_ms": round(ordered[-1] / 1_000_000, 4),
    }


def measure_m015_performance(root: Path, *, now: int = NOW) -> dict[str, Any]:
    """Measure actual local processing latency/memory with the simulated backend.

    Blockchain confirmation wait and live network time are intentionally not
    measured because no live wallet/network is used.
    """
    import itertools
    import time
    import tracemalloc

    from cipherus.copilot.api import CopilotAPI, CopilotHttpServer
    from cipherus.copilot.operational_visibility import OperationalVisibilityService
    from cipherus.copilot.providers import DeterministicMockProvider
    from cipherus.copilot.routing import RoutingPolicy
    from copilot_helpers import make_core

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    send_counter = itertools.count(1)

    def _unique_simulated_send(recipient: str, amount: int, memo: str) -> str:
        return hashlib.sha256(f"m015-perf-simulated-tx-{next(send_counter)}".encode("utf-8")).hexdigest()

    def _status_for_txid(txid: str):
        return make_status(txid=txid, confirmations=2, block_height=BLOCK_HEIGHT, block_hash=BLOCK_HASH, tip=BLOCK_HEIGHT + 1)

    stack = build_integrated_stack(
        root / "perf-stack", now=now,
        backend=simulated_backend(statuses=[_status_for_txid], send_behavior=_unique_simulated_send, history=[]),
    )
    backend = stack["backend"]
    orchestrator = stack["orchestrator"]
    policy_store = stack["policy_store"]
    key_service = stack["key_service"]
    errors_observed = 0
    samples: dict[str, list[int]] = {
        "payment_intent_creation": [], "policy_evaluation": [], "approval_verification": [],
        "kms_signing": [], "broadcast_request_simulated_backend": [], "reconciliation_simulated_backend": [],
        "api_readonly_overview_response": [],
    }
    intents = []
    try:
        # Payment Intent creation.
        for index in range(30):
            start = time.perf_counter_ns()
            intent = make_intent(invoice_id=f"INV-M015-PERF-{index}", now=now + index)
            samples["payment_intent_creation"].append(time.perf_counter_ns() - start)
            intents.append(intent)
        # Policy evaluation for distinct intents.
        decisions = []
        for index, intent in enumerate(intents):
            start = time.perf_counter_ns()
            decision = orchestrator.evaluate_policy(intent, now=now + index)
            samples["policy_evaluation"].append(time.perf_counter_ns() - start)
            decisions.append(decision)
        # KMS signing / approval creation for 20 managed approvals on first intent.
        base_intent, base_decision = intents[0], decisions[0]
        created = []
        for _ in range(20):
            start = time.perf_counter_ns()
            created.append(create_managed_approval(
                key_service, base_intent, "treasury-1", "treasury", now=now + 1, decision=base_decision,
            ))
            samples["kms_signing"].append(time.perf_counter_ns() - start)
        # Approval verification (policy + signature + KMS registry checks) 20 times.
        companion = create_managed_approval(
            key_service, base_intent, "compliance-1", "compliance", now=now + 1, decision=base_decision,
        )
        approval_policy = stack["engine"].approval_policy_for(base_decision)
        for _ in range(20):
            start = time.perf_counter_ns()
            result = evaluate_managed_approvals(
                key_service, base_intent, [created[0], companion], approval_policy, now=now + 2, decision=base_decision,
            )
            samples["approval_verification"].append(time.perf_counter_ns() - start)
            if not result.valid:
                errors_observed += 1
        # Prepare 5 approved intents, measure simulated broadcast request and reconciliation separately.
        approved = []
        for index in range(1, 6):
            intent, decision = intents[index], decisions[index]
            approvals = [
                create_managed_approval(key_service, intent, "treasury-1", "treasury", now=now + 1, decision=decision),
                create_managed_approval(key_service, intent, "compliance-1", "compliance", now=now + 1, decision=decision),
            ]
            orchestrator.approve(intent, approvals, decision_id=decision.decision_id, now=now + 2)
            approved.append(intent)
        for intent in approved:
            start = time.perf_counter_ns()
            record = orchestrator.execute(intent, now=now + 3)
            samples["broadcast_request_simulated_backend"].append(time.perf_counter_ns() - start)
            if record.status != "broadcast":
                errors_observed += 1
        for intent in approved:
            start = time.perf_counter_ns()
            record = orchestrator.reconcile(intent["intent_id"], now=now + 4)
            samples["reconciliation_simulated_backend"].append(time.perf_counter_ns() - start)
            if record.status != "confirmed":
                errors_observed += 1
        # API read-only overview response over real loopback HTTP.
        core = make_core(
            root / "perf-core", policy_store=policy_store, payment_store=stack["payment_store"],
            providers=[DeterministicMockProvider(provider_id="mock-local", clock=lambda: now)],
            routing=RoutingPolicy(["mock-local"]), clock=lambda: now,
        )
        core.operations_service = OperationalVisibilityService(
            core, clock=lambda: now, wallet_backend=backend, security_runtime=stack["runtime"],
            kms_config={"provider_type": "local_software", "security_level": "software_encrypted_local", "hardware_backed": False},
            kms_key_db=str(stack["key_db"]),
        )
        server = CopilotHttpServer(CopilotAPI(core), port=0).start()
        try:
            import requests

            for _ in range(20):
                start = time.perf_counter_ns()
                response = requests.get(server.base_url + "/v1/ui/overview", timeout=10)
                samples["api_readonly_overview_response"].append(time.perf_counter_ns() - start)
                if response.status_code != 200 or not response.json().get("ok"):
                    errors_observed += 1
        finally:
            server.stop()
        # Python allocation peak during a representative create/evaluate/sign/verify workload.
        tracemalloc.start()
        try:
            mem_intent = make_intent(invoice_id="INV-M015-PERF-MEM", now=now + 100)
            mem_decision = orchestrator.evaluate_policy(mem_intent, now=now + 100)
            mem_a = create_managed_approval(key_service, mem_intent, "treasury-1", "treasury", now=now + 101, decision=mem_decision)
            mem_b = create_managed_approval(key_service, mem_intent, "compliance-1", "compliance", now=now + 101, decision=mem_decision)
            mem_policy = stack["engine"].approval_policy_for(mem_decision)
            mem_eval = evaluate_managed_approvals(key_service, mem_intent, [mem_a, mem_b], mem_policy, now=now + 102, decision=mem_decision)
            if not mem_eval.valid:
                errors_observed += 1
            current_mem, peak_mem = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    finally:
        pass
    metrics = {name: _latency_stats(values) for name, values in samples.items()}
    metrics["confirmation_waiting_time"] = {
        "measured": False, "reason": "no real blockchain confirmation wait; simulated backend status transitions are immediate",
    }
    metrics["fee_estimation_latency"] = {"measured": False, "reason": "backend fee_reporting=false; no fee estimator exists"}
    metrics["memory_python_peak"] = {
        "bytes": int(peak_mem), "mib": round(peak_mem / (1024 * 1024), 4),
        "current_bytes_after_workload": int(current_mem),
        "method": "tracemalloc Python allocations during intent+policy+two approval signs+verification; not process RSS",
        "workload_completed": True,
    }
    return {
        "schema": "cipherus-m015-performance-v1",
        "generated_at": now,
        "execution_type": "INTEGRATION",
        "environment": "local temporary SQLite + local software KMS + deterministic fake local anchor + simulated ZcashBackend test double; single local process",
        "measurement_classification": "local_process_processing_latency_only",
        "live_testnet": False,
        "network_request_time": "NOT_MEASURED_SIMULATION_ONLY",
        "blockchain_confirmation_time": "NOT_MEASURED_SIMULATION_ONLY",
        "metrics": metrics,
        "errors_observed": errors_observed,
        "limitations": [
            "No network or blockchain latency was measured; only local in-process service processing.",
            "Measurements are environment-specific (Windows host, local temp SQLite, local software KMS with reduced test scrypt cost) and must not be compared to live testnet/production.",
            "Memory is tracemalloc Python peak for a small workload, not full process RSS.",
            "Fake backend returns immediate statuses; confirmation wait is not measured.",
        ],
        "secrets_included": False,
    }
