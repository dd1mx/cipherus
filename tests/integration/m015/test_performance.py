"""M015 local operational performance measurement (INTEGRATION, local services + simulated backend)."""
from __future__ import annotations

import pytest

from .helpers import NOW, measure_m015_performance

pytestmark = [pytest.mark.m015, pytest.mark.m015_integration]
EXECUTION_TYPE = "INTEGRATION"
ENVIRONMENT = "real local SQLite/KMS/Policy/Approval/PaymentCode/TrustGate/loopback HTTP API + simulated ZcashBackend test double; single local process"
LIMITATIONS = "Local processing latency only; no live network or blockchain confirmation timing; tracemalloc Python peak is not process RSS."


def test_local_performance_metrics_are_measured_and_environment_separated(tmp_path):
    report = measure_m015_performance(tmp_path / "perf", now=NOW)
    assert report["schema"] == "cipherus-m015-performance-v1"
    assert report["execution_type"] == "INTEGRATION"
    assert report["live_testnet"] is False and report["secrets_included"] is False
    assert report["network_request_time"] == "NOT_MEASURED_SIMULATION_ONLY"
    assert report["blockchain_confirmation_time"] == "NOT_MEASURED_SIMULATION_ONLY"
    assert report["errors_observed"] == 0
    metrics = report["metrics"]
    for name, minimum_samples in (
        ("payment_intent_creation", 30), ("policy_evaluation", 30), ("approval_verification", 20),
        ("kms_signing", 20), ("broadcast_request_simulated_backend", 5),
        ("reconciliation_simulated_backend", 5), ("api_readonly_overview_response", 20),
    ):
        item = metrics[name]
        assert item["samples"] >= minimum_samples, name
        assert item["unit"] == "milliseconds"
        assert item["min_ms"] >= 0 and item["median_ms"] >= item["min_ms"] and item["max_ms"] >= item["median_ms"], name
    assert metrics["confirmation_waiting_time"]["measured"] is False
    assert metrics["fee_estimation_latency"]["measured"] is False
    assert metrics["memory_python_peak"]["bytes"] > 0 and metrics["memory_python_peak"]["workload_completed"] is True
    assert "not process rss" in metrics["memory_python_peak"]["method"].lower()
    assert report["limitations"]
