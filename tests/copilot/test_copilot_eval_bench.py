"""Milestone 012: deterministic Copilot evaluation dataset and benchmark tests."""

from __future__ import annotations

from cipherus.copilot.bench import run_copilot_benchmarks
from cipherus.copilot.evaluation import build_eval_dataset, run_copilot_evaluation


def test_deterministic_evaluation_dataset_covers_required_families_and_passes_mock_baseline():
    dataset = build_eval_dataset()
    assert len(dataset) >= 30
    categories = {case["category"] for case in dataset}
    assert {"clear", "ambiguous", "missing", "conflicting", "malicious", "unsupported"}.issubset(categories)
    result = run_copilot_evaluation()
    assert result["schema"] == "cipherus-copilot-evaluation-m012-v1"
    assert result["provider"] == "deterministic_mock_provider_only" and result["real_model_provider_evaluated"] is False
    assert result["dataset_size"] == len(dataset) and result["all_cases_passed"] is True
    metrics = result["metrics"]
    for name in (
        "status_accuracy", "field_extraction_accuracy", "exact_amount_accuracy",
        "recipient_resolution_accuracy", "ambiguity_detection_accuracy",
        "invalid_request_rejection_rate", "non_executable_draft_rate",
    ):
        assert metrics[name] == 1.0, (name, metrics[name])
    assert result["counts"]["non_executable_drafts"] == result["counts"]["cases"]
    assert result["secrets_included"] is False
    assert any("not real-world" in note or "Synthetic deterministic" in note for note in result["limitations"])
    # No live payment record or execution was created by evaluation.
    assert all(case["actual_status"] != "EXECUTED" for case in result["cases"])


def test_mock_benchmarks_measure_latency_schema_context_usage_failures_and_no_payment_execution():
    result = run_copilot_benchmarks()
    assert result["schema"] == "cipherus-copilot-benchmark-m012-v1" and result["ok"] is True
    assert result["provider_evaluation"]["provider_type"] == "deterministic_mock"
    assert result["provider_evaluation"]["real_inference"] is False
    assert result["provider_evaluation"]["real_provider_configured"] is False
    results = result["results"]
    for key in (
        "intent_parsing_end_to_end_mock", "provider_response_mock_direct",
        "provider_response_openai_compatible_loopback_stub", "schema_validation_intent_extraction",
        "schema_validation_explanation", "context_retrieval_policy_decision",
        "context_retrieval_transaction_history", "end_to_end_policy_explanation_mock",
        "token_usage", "deterministic_fault_baselines", "payment_execution_invariant",
    ):
        assert key in results, key
    for key in ("intent_parsing_end_to_end_mock", "provider_response_mock_direct", "end_to_end_policy_explanation_mock"):
        stats = results[key]
        assert stats["mean_ms_per_operation"] > 0 and stats["iterations"] > 0
    loopback = results["provider_response_openai_compatible_loopback_stub"]
    assert loopback["provider_health"]["available"] is True and "Loopback HTTP stub only" in loopback["note"]
    assert loopback["mean_ms_per_operation"] > 0
    usage = results["token_usage"]
    assert usage["parse_intent_mock_approximate_total_tokens"] > 0
    assert "not a real tokenizer" in usage["note"]
    faults = results["deterministic_fault_baselines"]
    assert faults["provider_calls_attempted"] >= 20 and faults["provider_attempt_failure_rate"] > 0
    assert faults["final_provider_unavailable_count"] == 0
    assert faults["observed_invalid_structured_output_rate"] == 0.2 and faults["invalid_structured_output_count"] == 4
    assert "not production failure rates" in faults["note"]
    invariant = results["payment_execution_invariant"]
    assert invariant["payments_store_record_count"] == 0 and invariant["copilot_executed_payments"] == 0
    assert invariant["copilot_created_approved_payment"] is False
    assert result["secrets_included"] is False
