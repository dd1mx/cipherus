#!/usr/bin/env python3
"""Generate additive M010 evidence for non-live capabilities (external anchor status, independent
verifier local/loopback tests, alerting local/loopback tests, rollback exercise, benchmarks).

Never claims a loopback stub/fake provider/deterministic simulation as a real external deployment.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

KEY = bytes([7]) * 32


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def external_anchor_evidence(now: int) -> dict[str, Any]:
    return {
        "schema": "cipherus-external-anchor-evidence-m010-v1",
        "generated_at": now,
        "milestone": "M010",
        "provider_name": None,
        "provider_account_or_deployment_id": None,
        "provider_identity": None,
        "application_id": "cipherus",
        "network": "zcash-testnet",
        "retention_configuration": None,
        "immutability_status": "NOT_DEPLOYED",
        "immutability_supporting_evidence": None,
        "checkpoint_id": None,
        "sequence": None,
        "checkpoint_hash": None,
        "signature_verification_result": "not_performed_no_external_deployment",
        "publication_timestamp": None,
        "independent_retrieval_result": "not_performed_no_external_deployment",
        "independent_verification_result": "not_performed_no_external_deployment",
        "deployment_status": "NOT_DEPLOYED",
        "external_anchor_deployed": False,
        "independent_administration_verified": False,
        "external_alerting_deployed": False,
        "prevented_deployment_reason": (
            "No independently administered external account/service or credentials were available in this environment; "
            "only local zecd/testnet wallet RPC credentials exist. Cloud/provider CLIs/SDK credentials were absent, no paid "
            "infrastructure was authorized, and running a local loopback HTTP server or local file provider would not provide "
            "independent administrative control, enforced immutability/retention, or rollback protection. Therefore no external "
            "anchor was deployed and no deployment is claimed."
        ),
        "discovery": {
            "environment_variables_checked": ["AWS_*", "AZURE_*", "GCP/GOOGLE_*", "CLOUD_*", "S3/MINIO/B2/WASABI", "DIGITALOCEAN_*", "TOKEN/SECRET/KEY/WEBHOOK/SMTP/ALERT"],
            "credentials_found": "none for external trust storage or external alert/webhook/SMTP providers (names only checked; values never printed)",
            "tools_checked": {"aws": "missing", "az": "missing", "gcloud": "missing", "rclone": "missing", "minio": "missing", "docker": "missing"},
            "available_infrastructure": "local Windows host, WSL2 Ubuntu, zecd 0.12.0-rc2 testnet wallet servers, repository files; no independent administrative domain or external immutable store",
        },
        "candidate_evaluation": [
            {"candidate": "AWS S3 Object Lock (compliance mode) + versioning + separate account", "independent_admin_control": "yes if separate account/org", "api_auth": "IAM/SigV4", "versioning": "yes", "enforced_retention": "yes (Object Lock compliance mode)", "auditability": "CloudTrail/access logs", "availability": "high", "cost": "paid, not authorized", "deployment_complexity": "moderate-high (bucket lock, legal hold, IAM split)", "status": "not_deployed_no_credentials_or_paid_authorization"},
            {"candidate": "Google Cloud Storage Bucket Lock + versioning", "independent_admin_control": "yes if separate project", "api_auth": "IAM/service account", "versioning": "yes", "enforced_retention": "yes (retention policy lock)", "auditability": "Cloud Audit Logs", "availability": "high", "cost": "paid, not authorized", "deployment_complexity": "moderate", "status": "not_deployed_no_credentials_or_paid_authorization"},
            {"candidate": "Azure Blob immutable storage (time-based retention/legal hold)", "independent_admin_control": "yes if separate tenant/subscription", "api_auth": "Entra ID/SAS", "versioning": "yes (versioning + immutable policy)", "enforced_retention": "yes when policy locked", "auditability": "Azure Monitor/storage logs", "availability": "high", "cost": "paid, not authorized", "deployment_complexity": "moderate-high", "status": "not_deployed_no_credentials_or_paid_authorization"},
            {"candidate": "Backblaze B2 / Wasabi S3-compatible object lock", "independent_admin_control": "yes if separate account", "api_auth": "S3-compatible keys", "versioning": "yes", "enforced_retention": "depends on provider/object lock configuration", "auditability": "provider logs", "availability": "high", "cost": "paid, not authorized", "deployment_complexity": "moderate", "status": "not_deployed_no_credentials_or_paid_authorization"},
            {"candidate": "Self-hosted MinIO/S3-compatible with Object Lock", "independent_admin_control": "only with genuinely separate host/admin domain", "api_auth": "S3 keys", "versioning": "yes", "enforced_retention": "yes if object lock configured and separately administered", "auditability": "server logs", "availability": "depends on operator", "cost": "no license cost but requires separate infrastructure", "deployment_complexity": "high (separate host, TLS, admin separation, backup)", "status": "not_deployed_no_independent_host_or_credentials"},
            {"candidate": "Transparency log (e.g. Trillian/Rekor-style append-only log)", "independent_admin_control": "yes with independent operator", "api_auth": "service auth", "versioning": "append-only log", "enforced_retention": "depends on log policy/operator", "auditability": "inclusion/consistency proofs", "availability": "depends", "cost": "infrastructure", "deployment_complexity": "high", "status": "not_deployed_not_implemented"},
            {"candidate": "LocalAnchorProvider files / loopback RemoteAnchorStub", "independent_admin_control": "no (same trust domain / test stub)", "api_auth": "n/a or test token", "versioning": "local files", "enforced_retention": "no enforced external immutability", "auditability": "local logs only", "availability": "local", "cost": "free", "deployment_complexity": "low", "status": "local_development_or_test_only_never_claimed_independent"},
        ],
        "recommended_future_provider": "S3-compatible object storage with Object Lock in compliance mode + versioning, configured in an independently administered account/project by a different administrator, behind the authenticated /v1 anchor API with server-side monotonic/conflict enforcement and pinned Ed25519 verification key.",
        "deployment_automation_provided": [
            "scripts/external_anchor_preflight.py (read-only pinned identity/health/chain readiness check)",
            "scripts/external_anchor_publish.py (publish one signed checkpoint via configured HTTP provider + independent read-back verification)",
            "scripts/independent_verify.py and `cipherus trust independent-verify` (read-only remote/offline verification)",
            "docs/examples/hardened-runtime-m010.example.json and independent-verifier-m010.example.json",
            "docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md operator checklist",
        ],
        "operator_checklist_path": "docs/EXTERNAL_TRUST_DEPLOYMENT_M010.md",
        "local_tests_only": [
            "HttpTrustAnchorProvider against tests/infrastructure/remote_anchor_stub.py (loopback HTTP test stub)",
            "Independent verifier against loopback stub and offline exported bundles",
            "Retention/immutability metadata is provider-reported in tests; not externally verified",
        ],
        "secrets_included": False,
    }


def independent_verification_evidence(now: int) -> dict[str, Any]:
    from cipherus.independent_verifier import PinnedVerifierConfig, export_bundle, verify_offline_bundle, verify_remote
    from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
    from cipherus.trust_checkpoint import public_key_b64_for_private
    from infrastructure.remote_anchor_stub import RemoteAnchorStub

    public = public_key_b64_for_private(KEY)
    fields = {
        "application_id": "cipherus", "network": "zcash-testnet", "anchor_id": "remote-anchor",
        "audit_event_count": 7, "audit_head_hash": "a" * 64, "treasury_policy_id": "cipherus-treasury",
        "treasury_policy_version": 1, "treasury_policy_hash": "b" * 64,
        "journal_heads": {"payments": {"count": 2, "head_hash": "c" * 64}, "policy": {"count": 1, "head_hash": "d" * 64}},
    }
    with tempfile.TemporaryDirectory(prefix="cipherus-m010-verify-evidence-") as temp:
        root = Path(temp)
        stub = RemoteAnchorStub(public_key_b64=public, provider_id="m010-evidence-loopback-stub").start()
        try:
            token_file = root / "token.txt"
            token_file.write_text(stub.token + "\n", encoding="utf-8")
            provider = HttpTrustAnchorProvider(
                RemoteAnchorConfig(base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file), expected_public_key_b64=public, timeout_seconds=2.0, max_retries=0, retry_backoff_seconds=0.01),
                application_id="cipherus", network="zcash-testnet", anchor_id="remote-anchor", private_key=KEY,
            )
            checkpoints = [provider.publish_checkpoint({**fields, "created_at": now + i}) for i in range(3)]
            config = PinnedVerifierConfig.from_mapping({
                "provider_url": stub.base_url, "provider_id": stub.provider_id, "expected_public_key_b64": public,
                "application_id": "cipherus", "network": "zcash-testnet", "anchor_id": "remote-anchor",
                "token_file": str(token_file), "timeout_seconds": 2.0, "max_retries": 0, "retry_backoff_seconds": 0.01,
                "max_checkpoint_age_seconds": 3600,
            })
            remote_result = verify_remote(config, now=now + 10)
            bundle = export_bundle(checkpoints, latest=checkpoints[-1])
            offline_result = verify_offline_bundle(config, bundle, now=now + 10)
        finally:
            stub.stop()
        unavailable_result = verify_remote(config, now=now + 10)
        return {
            "schema": "cipherus-independent-verification-evidence-m010-v1",
            "generated_at": now,
            "milestone": "M010",
            "utility": "scripts/independent_verify.py + `python -m cipherus trust independent-verify` + cipherus/independent_verifier.py",
            "read_only": True,
            "requires_full_application_runtime": False,
            "pinned_verification_key": public,
            "pinned_identity": {"application_id": "cipherus", "network": "zcash-testnet", "anchor_id": "remote-anchor", "provider_id": "m010-evidence-loopback-stub"},
            "external_anchor_deployed": False,
            "real_external_verification_performed": False,
            "classification": "LOCAL_LOOPBACK_TEST_ONLY_NOT_REAL_EXTERNAL_DEPLOYMENT",
            "local_loopback_remote_verification": remote_result,
            "offline_bundle_verification_after_provider_stopped": offline_result,
            "unavailable_provider_result": unavailable_result,
            "checks": {
                "valid_remote_loopback_test": remote_result["outcome"] == "VALID_INDEPENDENTLY_RETRIEVED_CHAIN",
                "valid_offline_bundle_test": offline_result["outcome"] == "VALID_OFFLINE_BUNDLE_CHAIN_LOCAL_TRUST_ONLY",
                "unavailable_provider_not_success": unavailable_result["outcome"] == "REMOTE_PROVIDER_UNAVAILABLE" and unavailable_result["ok"] is False,
                "remote_and_offline_distinguished": remote_result["outcome"] != offline_result["outcome"],
                "secrets_included": False,
            },
            "note": "Loopback HTTP stub is a local test double, not an independently administered external anchor. Outcomes are honestly distinguished; unavailable provider exit code 2 is not success.",
            "secrets_included": False,
        }


def alerting_evidence(now: int) -> dict[str, Any]:
    from cipherus.alerts import AlertConfig, AlertManager, DeterministicFakeAlertProvider

    with tempfile.TemporaryDirectory(prefix="cipherus-m010-alert-evidence-") as temp:
        root = Path(temp)
        fake = DeterministicFakeAlertProvider()
        manager = AlertManager(root / "alerts.sqlite3", fake, config=AlertConfig(dedup_window_seconds=60, storm_window_seconds=60, max_per_type_in_storm_window=2, max_attempts=2, retry_base_seconds=0, retry_max_seconds=0), clock=lambda: now, sleep=lambda _s: None)
        delivered = manager.emit("remote_anchor_unavailable", subject_id="provider", now=now + 1, details={"reason": "provider health unavailable", "token": "should-be-redacted", "password": "should-be-redacted"})
        duplicate = manager.emit("remote_anchor_unavailable", subject_id="provider", now=now + 2)
        storm1 = manager.emit("checkpoint_conflict", subject_id="a", now=now + 3)
        storm2 = manager.emit("checkpoint_conflict", subject_id="b", now=now + 4)
        storm3 = manager.emit("checkpoint_conflict", subject_id="c", now=now + 5)
        failing_manager = AlertManager(root / "alerts-fail.sqlite3", DeterministicFakeAlertProvider(always_fail=True), config=AlertConfig(max_attempts=2, retry_base_seconds=0, retry_max_seconds=0), clock=lambda: now)
        failed = failing_manager.emit("checkpoint_publication_failure", subject_id="provider", now=now + 6)
        retry_provider = DeterministicFakeAlertProvider(fail_next=1)
        retry_manager = AlertManager(root / "alerts-retry.sqlite3", retry_provider, config=AlertConfig(max_attempts=2, retry_base_seconds=0, retry_max_seconds=0), clock=lambda: now, sleep=lambda _s: None)
        retried = retry_manager.emit("scheduler_failure", subject_id="scheduler", now=now + 7)
        redaction_serialized = json.dumps(fake.delivered) + json.dumps(manager.status(now=now + 8))
        return {
            "schema": "cipherus-alerting-evidence-m010-v1",
            "generated_at": now,
            "milestone": "M010",
            "external_alerting_deployed": False,
            "external_alerting_configured": False,
            "prevented_external_deployment_reason": "No externally administered webhook/SMTP/notification credentials or channel were available; no paid or external notification infrastructure was configured. WebhookAlertProvider is a real transport implementation but was exercised only against a loopback receiver in tests.",
            "classification": "FAKE_PROVIDER_AND_LOOPBACK_TRANSPORT_TESTS_ONLY",
            "implemented_components": ["AlertProvider interface", "DeterministicFakeAlertProvider (test double)", "WebhookAlertProvider (HTTPS transport; loopback-tested only)", "AlertManager SQLite incident/delivery tracking", "dedup + storm suppression + bounded retry/backoff + secret redaction"],
            "supported_events": ["remote_anchor_unavailable", "checkpoint_publication_failure", "checkpoint_verification_failure", "stale_checkpoint", "sequence_rollback", "checkpoint_conflict", "trustgate_quarantine", "hardened_startup_failure", "recovery_initiated", "recovery_completed", "scheduler_failure", "repeated_failed_verification"],
            "local_tests": {
                "successful_delivery": delivered,
                "duplicate_suppressed": duplicate,
                "storm_suppression": {"first": storm1.get("delivery_status"), "second": storm2.get("delivery_status"), "third": storm3.get("delivery_status"), "storm_prevented": bool(storm3.get("storm_prevented"))},
                "failed_delivery_retains_local_incident": failed,
                "retry_then_success": retried,
                "secret_redaction_verified": all(secret not in redaction_serialized for secret in ("should-be-redacted",)),
                "status_summary": manager.status(now=now + 9),
            },
            "loopback_webhook_transport_test": "covered by tests/infrastructure/test_alerts_m010.py::test_webhook_provider_real_transport_loopback_with_retry_and_auth",
            "note": "Alert delivery failure is tracked separately from the original security incident; local incident records persist if delivery fails.",
            "secrets_included": False,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    parser.add_argument("--skip-bench", action="store_true")
    args = parser.parse_args(argv)
    now = int(time.time())
    out_dir = Path(args.evidence_dir)
    _write(out_dir / "external-anchor-m010.json", external_anchor_evidence(now))
    _write(out_dir / "independent-verification-m010.json", independent_verification_evidence(now))
    _write(out_dir / "alerting-m010.json", alerting_evidence(now))
    from infrastructure.m010_helpers import run_rollback_exercise

    with tempfile.TemporaryDirectory(prefix="cipherus-m010-rollback-evidence-") as temp:
        exercise = run_rollback_exercise(Path(temp) / "exercise")
        _write(out_dir / "rollback-exercise-m010.json", {
            "schema": "cipherus-rollback-exercise-evidence-m010-v1", "generated_at": now, "milestone": "M010",
            "external_anchor_deployed": False, "exercise": exercise, "secrets_included": False,
        })
    if not args.skip_bench:
        from cipherus.infrastructure_bench import run_benchmarks

        bench = run_benchmarks()
        _write(out_dir / "infrastructure-benchmark-m010.json", bench)
    print(json.dumps({"ok": True, "evidence_dir": str(out_dir), "generated": ["external-anchor-m010.json", "independent-verification-m010.json", "alerting-m010.json", "rollback-exercise-m010.json"] + ([] if args.skip_bench else ["infrastructure-benchmark-m010.json"]), "secrets_included": False}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
