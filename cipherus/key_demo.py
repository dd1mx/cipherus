"""Offline showcase for Milestone 006 — HSM/KMS & Key Management.

Uses isolated temporary storage, a fresh in-memory passphrase and ephemeral
test keys. No real financial credentials, no existing production key material,
no network and no Zcash broadcast.

Demonstrates managed identities, explicit administrator-authorized role
binding, policy-bound v2 approvals signed through KMS key handles, rotation
with historical verification, revocation preventing new authorization, and the
append-only hash-chained audit log.
"""

from __future__ import annotations

import secrets
import tempfile
from pathlib import Path
from typing import Any

from .address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from .approvals import evaluate_approvals
from .key_management import KeyManagementService
from .key_provider import KeyManagementError
from .key_revocation import revoke_key
from .key_rotation import rotate_key
from .key_store import KeyStore
from .local_key_provider import AUDIT_WARNING, LocalKeyProvider
from .managed_approvals import (
    create_managed_approval,
    evaluate_managed_approvals,
    verify_historical_approval,
)
from .payment_intent import IssuerKeyPair, create_payment_intent
from .policies import DECISION_REQUIRE_APPROVAL, TreasuryPolicy
from .policy import PolicyEngine
from .policy_store import PolicyStore

NOW = 1_800_000_000


def run_keys_demo() -> dict[str, Any]:
    recipient = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])
    intent_issuer = IssuerKeyPair.from_private_bytes(bytes([9]) * 32)  # ephemeral demo key
    policy = TreasuryPolicy(required_approval_roles=("treasury", "compliance"))
    steps: list[dict[str, Any]] = []

    def step(name: str, ok: bool, **details: Any) -> None:
        steps.append({"step": name, "ok": bool(ok), **details})

    with tempfile.TemporaryDirectory(prefix="cipherus-kms-demo-") as tmp:
        root = Path(tmp)
        passphrase = secrets.token_urlsafe(32)  # ephemeral; never printed/stored
        provider = LocalKeyProvider(root / "keys", passphrase)
        store = KeyStore(root / "kms.sqlite3")
        service = KeyManagementService(store, provider, clock=lambda: NOW)

        # 1. Bootstrap the local administrator identity + first managed key.
        admin = service.bootstrap_administrator("admin-primary", "CIPHERUS KMS Administrator", now=NOW)
        admin_key_id = admin["key"]["key_id"]
        step(
            "bootstrap_administrator",
            admin["key"]["status"] == "ACTIVE" and admin["identity"]["status"] == "ACTIVE",
            identity_id="admin-primary",
            key_id=admin_key_id,
            role="administrator",
        )

        # 2. Create three persistent approver identities with managed keys and
        #    explicitly administrator-authorized roles.
        approvers: dict[str, dict[str, Any]] = {}
        for identity_id, display_name, role in (
            ("treasury-primary", "Treasury Approver One", "treasury"),
            ("compliance-primary", "Compliance Approver One", "compliance"),
            ("risk-primary", "Risk Approver One", "risk"),
        ):
            service.create_identity("admin-primary", identity_id, display_name, now=NOW)
            key = service.generate_key("admin-primary", identity_id, now=NOW)
            assignment = service.assign_role("admin-primary", identity_id, role, reason="demo role provisioning", now=NOW)
            approvers[role] = {
                "identity_id": identity_id,
                "role": role,
                "key_id": key["key_id"],
                "public_key": key["public_key"],
                "assignment_id": assignment["assignment_id"],
                "granted_by": assignment["granted_by"],
            }
        step(
            "create_managed_approver_identities",
            len(approvers) == 3 and all(item["granted_by"] == "admin-primary" for item in approvers.values()),
            identities=[{k: item[k] for k in ("identity_id", "role", "key_id", "granted_by")} for item in approvers.values()],
        )

        # 3. Treasury policy decision requiring policy-bound approvals.
        policy_store = PolicyStore(root / "policy.sqlite3")
        policy_store.add_policy(policy, now=NOW)
        engine = PolicyEngine(policy_store, clock=lambda: NOW + 1)
        intent = create_payment_intent(
            intent_issuer,
            recipient_address=recipient,
            amount=20_000,
            invoice_id="INV-KMS-DEMO-1",
            purpose="Managed key approval demo",
            now=NOW,
            ttl_seconds=3_600,
        )
        decision = engine.evaluate(intent, now=NOW + 1)
        step(
            "policy_decision",
            decision.decision == DECISION_REQUIRE_APPROVAL and decision.required_approvals == 2,
            decision=decision.decision,
            required_approvals=decision.required_approvals,
            allowed_roles=list(decision.allowed_roles),
            required_roles=list(decision.required_roles),
            policy_hash=policy.policy_hash,
        )

        # 4. Policy-bound v2 approvals signed through KMS key handles.
        approvals = [
            create_managed_approval(service, intent, approvers[role]["identity_id"], role, now=NOW + 1, decision=decision)
            for role in ("treasury", "compliance", "risk")
        ]
        statement_fields = sorted(approvals[0].keys())
        step(
            "create_managed_v2_approvals",
            all(a["protocol_version"] == "2" and a["policy_decision_id"] == decision.decision_id for a in approvals),
            approvals_count=len(approvals),
            signed_fields=statement_fields,
            note="Statements were signed via KMS key handles; private key bytes were never returned to approval code.",
        )

        # 5. Verify the approval set cryptographically and organizationally.
        managed = evaluate_managed_approvals(service, intent, approvals, now=NOW + 2, decision=decision)
        step(
            "verify_managed_approvals",
            managed.valid and managed.code == "ok" and len(managed.identity_ids) == 3,
            code=managed.code,
            approvals_count=managed.approvals_count,
            roles=list(managed.roles),
            identity_ids=list(managed.identity_ids),
            key_ids=list(managed.key_ids),
        )

        # 6. Rotate one approver key (treasury) through PENDING → AUTHORIZED → ACTIVE → RETIRED.
        old_treasury_key = approvers["treasury"]["key_id"]
        rotation = rotate_key(service, "admin-primary", old_treasury_key, reason="demo routine rotation", now=NOW + 10)
        new_treasury_key = rotation["new_key"]["key_id"]
        approvers["treasury"]["key_id"] = new_treasury_key
        step(
            "rotate_treasury_key",
            rotation["old_key"]["status"] == "RETIRED"
            and rotation["new_key"]["status"] == "ACTIVE"
            and rotation["rotation"]["status"] == "RETIRED",
            old_key_id=old_treasury_key,
            new_key_id=new_treasury_key,
            rotation_id=rotation["rotation"]["rotation_id"],
            rotation_states=rotation["steps"],
            old_key_status=rotation["old_key"]["status"],
            new_key_status=rotation["new_key"]["status"],
        )

        # 7. Historical approvals remain cryptographically/historically verifiable
        #    but the retired key cannot authorize a new payment.
        old_treasury_approval = approvals[0]
        historical = verify_historical_approval(service, old_treasury_approval, intent, decision=decision, now=NOW + 20)
        base_still_valid = evaluate_approvals(intent, approvals, now=NOW + 20, decision=decision).valid
        managed_after_rotation = evaluate_managed_approvals(service, intent, approvals, now=NOW + 20, decision=decision)
        step(
            "historical_verification_after_rotation",
            historical.valid and base_still_valid and (not managed_after_rotation.valid) and managed_after_rotation.code == "key_retired",
            historical=historical.to_dict(),
            raw_approval_set_still_valid=base_still_valid,
            managed_authorization_code=managed_after_rotation.code,
            managed_authorization_valid=managed_after_rotation.valid,
        )

        # Fresh intent with the rotated key produces valid new approvals.
        intent2 = create_payment_intent(
            intent_issuer,
            recipient_address=recipient,
            amount=20_000,
            invoice_id="INV-KMS-DEMO-2",
            purpose="Managed key approval demo after rotation",
            now=NOW + 20,
            ttl_seconds=3_600,
        )
        decision2 = engine.evaluate(intent2, now=NOW + 21)
        fresh_approvals = [
            create_managed_approval(
                service, intent2, approvers[role]["identity_id"], role, now=NOW + 21, decision=decision2
            )
            for role in ("treasury", "compliance")
        ]
        fresh_result = evaluate_managed_approvals(service, intent2, fresh_approvals, now=NOW + 22, decision=decision2)
        step(
            "new_approvals_with_rotated_key",
            decision2.decision == DECISION_REQUIRE_APPROVAL and fresh_result.valid and new_treasury_key in fresh_result.key_ids,
            decision=decision2.decision,
            code=fresh_result.code,
            key_ids=list(fresh_result.key_ids),
            identity_ids=list(fresh_result.identity_ids),
        )

        # 8. Revoke the new treasury key (simulated compromise).
        revoked = revoke_key(service, "admin-primary", new_treasury_key, reason="simulated key compromise", now=NOW + 30)
        step(
            "revoke_treasury_key",
            revoked["status"] == "REVOKED",
            key_id=new_treasury_key,
            status=revoked["status"],
            reason="simulated key compromise",
        )

        # 9. A revoked key cannot authorize a new payment or produce a new approval.
        after_revoke = evaluate_managed_approvals(service, intent2, fresh_approvals, now=NOW + 31, decision=decision2)
        historical_after_revoke = verify_historical_approval(service, fresh_approvals[0], intent2, decision=decision2, now=NOW + 31)
        sign_error_code: str | None = None
        sign_denied = False
        try:
            service.sign_with_key(
                new_treasury_key,
                b"attempted approval after revocation",
                now=NOW + 31,
                required_role="treasury",
                purpose="approval",
            )
        except KeyManagementError as exc:
            sign_error_code = exc.code
            sign_denied = exc.code == "key_revoked"
        approval_denied_code: str | None = None
        try:
            create_managed_approval(
                service, intent2, approvers["treasury"]["identity_id"], "treasury",
                key_id=new_treasury_key, now=NOW + 31, decision=decision2,
            )
        except KeyManagementError as exc:
            approval_denied_code = exc.code
        step(
            "revoked_key_cannot_authorize_new_payment",
            (not after_revoke.valid) and after_revoke.code == "key_revoked" and sign_denied and approval_denied_code == "key_revoked"
            and historical_after_revoke.valid,
            managed_authorization_code=after_revoke.code,
            managed_authorization_valid=after_revoke.valid,
            signing_denied_code=sign_error_code,
            approval_creation_denied_code=approval_denied_code,
            historical_signature_still_valid=historical_after_revoke.valid,
        )

        # 10. Verify the append-only hash-chained audit log.
        verification = service.verify_audit()
        checkpoint = service.audit_checkpoint()
        events = service.get_audit_events()
        event_types = sorted({event["event_type"] for event in events})
        step(
            "verify_audit_chain",
            verification.valid and verification.event_count == checkpoint["event_count"] == len(events),
            event_count=verification.event_count,
            head_hash=verification.head_hash,
            checkpoint=checkpoint,
            event_types=event_types,
        )

        active_keys = [
            {"identity_id": key["identity_id"], "key_id": key["key_id"], "status": key["status"]}
            for key in store.list_keys()
        ]
        identities = [
            {
                "identity_id": identity["identity_id"],
                "display_name": identity["display_name"],
                "status": identity["status"],
                "roles": [row["role"] for row in service.list_roles(identity["identity_id"])],
            }
            for identity in store.list_identities()
        ]

    ok = all(item["ok"] for item in steps)
    capabilities = provider.get_capabilities()
    return {
        "demo": "kms-key-management",
        "ok": ok,
        "provider": {
            "provider_id": provider.provider_id,
            "provider_type": capabilities.provider_type,
            "security_level": capabilities.security_level,
            "hardware_backed": capabilities.hardware_backed,
            "encrypted_at_rest": capabilities.encrypted_at_rest,
            "kdf": capabilities.kdf,
            "cipher": capabilities.cipher,
            "warning": AUDIT_WARNING,
        },
        "keys": active_keys,
        "identities": identities,
        "steps": steps,
        "note": (
            "Offline demo with isolated temporary storage, an ephemeral in-memory passphrase and test keys only. "
            "No Zcash broadcast, no real credentials, no production key material. The provider is a local software "
            "KMS (scrypt + AES-256-GCM files outside SQLite); it is NOT an HSM and makes no hardware-security claim. "
            "Administrative commands are authorized by the local registry actor, not by a separate admin signature."
        ),
        "policy_hash": policy.policy_hash,
        "now": NOW,
    }
