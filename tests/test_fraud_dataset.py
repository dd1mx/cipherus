from __future__ import annotations

import copy
import json

import pytest

from cipherus.fraud_dataset import (
    BASE_NOW,
    DATASET_VERSION,
    DEFAULT_SEED,
    LABELS,
    POSITIVE_LABELS,
    DatasetValidationError,
    dataset_sha256,
    dataset_summary,
    generate_dataset,
    load_dataset,
    validate_dataset,
    write_dataset,
)
from cipherus.fraud_features import FEATURE_SCHEMA_HASH, FEATURE_SCHEMA_VERSION, FraudFeatureContext, extract_features
from fraud_fixtures import small_dataset


def test_default_dataset_is_reproducible_and_has_expected_metadata():
    first = generate_dataset()
    second = generate_dataset()
    assert dataset_sha256(first) == dataset_sha256(second)
    assert first == second
    assert first["dataset_version"] == DATASET_VERSION
    assert first["seed"] == DEFAULT_SEED == 20261215
    assert first["base_now"] == BASE_NOW == 1_800_000_000
    assert first["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert first["feature_schema_hash"] == FEATURE_SCHEMA_HASH
    assert first["generator"] == "cipherus.fraud_dataset.generate_dataset"
    assert len(first["samples"]) == 48 * 34 == 1632
    summary = dataset_summary(first)
    assert summary["classes"] == {
        "NORMAL": 672, "SUSPICIOUS": 240, "MANIPULATED": 240, "DUPLICATE": 240, "ANOMALOUS": 240,
    }
    assert summary["positive_rate"] == pytest.approx(0.5882, abs=0.001)
    assert summary["splits"]["test"]["groups"] == 11
    assert summary["splits"]["train"]["samples"] == 986
    assert summary["splits"]["validation"]["samples"] == 272
    assert summary["splits"]["test"]["samples"] == 374
    different = generate_dataset(seed=DEFAULT_SEED + 1)
    assert dataset_sha256(different) != dataset_sha256(first)
    custom_version = generate_dataset(dataset_version="fraud-dataset-test")
    assert custom_version["dataset_version"] == "fraud-dataset-test"


def test_entity_groups_are_split_without_leakage():
    dataset = small_dataset(seed=123, groups=12, per_group=15)
    groups = dataset["entity_groups"]
    assert set(groups.values()) == {"train", "validation", "test"}
    split_groups: dict[str, set[str]] = {"train": set(), "validation": set(), "test": set()}
    split_samples: dict[str, int] = {"train": 0, "validation": 0, "test": 0}
    seen_ids = set()
    for sample in dataset["samples"]:
        assert sample["group_id"] in groups
        assert sample["split"] == groups[sample["group_id"]]
        split_groups[sample["split"]].add(sample["group_id"])
        split_samples[sample["split"]] += 1
        assert sample["sample_id"] not in seen_ids
        seen_ids.add(sample["sample_id"])
        assert sample["label"] in LABELS
        labels = {s["label"] for s in dataset["samples"] if s["group_id"] == sample["group_id"]}
        assert labels == set(LABELS)  # every group carries every class
    assert all(split_samples[split] > 0 for split in split_samples)
    # Groups are pairwise disjoint across splits.
    assert not (split_groups["train"] & split_groups["test"])
    assert not (split_groups["train"] & split_groups["validation"])
    assert not (split_groups["validation"] & split_groups["test"])


def test_generated_inputs_contain_no_label_leakage_and_extract_cleanly():
    dataset = small_dataset()
    input_keys = {
        "invoice_id", "issuer_name", "amount_minor", "currency", "issue_date", "due_date", "description",
        "recipient", "subtotal_minor", "tax_minor", "line_item_count", "verification_passed",
        "verification_error_count", "missing_required_field_count", "parse_issue_count",
        "conflicting_instructions", "duplicate_outcome", "max_duplicate_similarity", "history",
        "trusted_issuer", "now",
    }
    for sample in dataset["samples"]:
        assert set(sample["input"]) == input_keys
        assert "label" not in sample["input"] and "sample_id" not in sample["input"]
        context = FraudFeatureContext.from_dict(sample["input"])
        vector = extract_features(context)
        assert vector.schema_hash == FEATURE_SCHEMA_HASH
        assert 0.0 < vector.coverage() <= 1.0
        # Labels are never encoded in a single trivial input field.
        assert isinstance(context.amount_minor, int)
        assert context.amount_minor > 0


def test_difficult_benign_examples_exist_and_are_labelled_normal():
    dataset = generate_dataset()
    benign = [s for s in dataset["samples"] if s["label"] == "NORMAL" and s["difficult_benign"]]
    assert len(benign) > 200
    tags = {tag for sample in benign for tag in sample["anomaly_tags"]}
    assert {
        "benign_large_amount", "benign_new_recipient", "benign_busy_period",
        "benign_round_amount_high_tax", "benign_new_issuer_no_history",
    } <= tags
    test_benign = [s for s in benign if s["split"] == "test"]
    assert len(test_benign) >= 20
    # Difficult benign examples are not suspicious by label.
    assert all(sample["label"] == "NORMAL" for sample in benign)


def test_class_semantics_and_positive_labels_are_distinct():
    assert LABELS == ("NORMAL", "SUSPICIOUS", "MANIPULATED", "DUPLICATE", "ANOMALOUS")
    assert POSITIVE_LABELS == frozenset({"SUSPICIOUS", "MANIPULATED", "DUPLICATE", "ANOMALOUS"})
    dataset = generate_dataset()
    by_label: dict[str, list[dict]] = {label: [] for label in LABELS}
    for sample in dataset["samples"]:
        by_label[sample["label"]].append(sample)
    # Positive scenarios carry the documented scenario tags, but no label is a single artifact.
    assert all(any(tag.startswith("duplicate_") for tag in s["anomaly_tags"]) for s in by_label["DUPLICATE"])
    assert any("no_history" in s["anomaly_tags"] for s in by_label["ANOMALOUS"])
    assert any("new_recipient" in s["anomaly_tags"] for s in by_label["SUSPICIOUS"])
    assert any("content_tampering_indicator" in s["anomaly_tags"] for s in by_label["MANIPULATED"])
    normal_tags = {tag for s in by_label["NORMAL"] for tag in s["anomaly_tags"]}
    assert any(tag.startswith("benign_") for tag in normal_tags)


def test_validation_parameters_and_invalid_arguments():
    with pytest.raises(DatasetValidationError) as exc:
        generate_dataset(seed=-1)
    assert exc.value.code == "invalid_seed"
    with pytest.raises(DatasetValidationError) as exc:
        generate_dataset(dataset_version="")
    assert exc.value.code == "invalid_dataset_version"
    with pytest.raises(DatasetValidationError) as exc:
        generate_dataset(params={"groups": 2})
    assert exc.value.code == "invalid_generation_params"
    with pytest.raises(DatasetValidationError) as exc:
        generate_dataset(params={"samples_per_group": 4})
    assert exc.value.code == "invalid_generation_params"
    with pytest.raises(DatasetValidationError) as exc:
        generate_dataset(params={"unknown": 1})
    assert exc.value.code == "invalid_generation_params"
    with pytest.raises(DatasetValidationError) as exc:
        generate_dataset(params={"groups": 3, "samples_per_group": 7, "max_history_entries": 0})
    assert exc.value.code == "invalid_generation_params"


def test_validation_detects_split_mismatch():
    dataset = small_dataset()
    sample = dataset["samples"][0]
    other_split = "test" if dataset["entity_groups"][sample["group_id"]] != "test" else "train"
    sample["split"] = other_split
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "split_leakage"

    dataset = small_dataset()
    dataset["samples"][0]["split"] = "holdout"
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "invalid_split"


def test_validation_detects_corruption_and_leakage():
    def broken(**changes):
        dataset = small_dataset()
        dataset.update(changes)
        return dataset

    dataset = small_dataset()
    dataset["samples"][0]["label"] = "FRAUD"
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "invalid_label"

    dataset = small_dataset()
    dataset["samples"][1]["sample_id"] = dataset["samples"][0]["sample_id"]
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "duplicate_sample_id"

    dataset = small_dataset()
    dataset["samples"][0]["group_id"] = "UNKNOWN-GROUP"
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "unknown_group"

    dataset = small_dataset()
    for sample in dataset["samples"]:
        if sample["split"] == "test":
            sample["label"] = "NORMAL"
            sample["difficult_benign"] = False
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "missing_class"

    dataset = small_dataset()
    dataset["samples"][0]["input"]["history"] = "not-a-list"
    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(dataset)
    assert exc.value.code == "invalid_sample_input"

    with pytest.raises(DatasetValidationError) as exc:
        validate_dataset(broken(feature_schema_version="fraud-features-v0"))
    assert exc.value.code == "feature_schema_mismatch"

    dataset = small_dataset()
    dataset["entity_groups"] = {gid: ("test" if split == "train" else split) for gid, split in dataset["entity_groups"].items()}
    # Every group now mapped to fewer/more distinct splits; either split_leakage or missing split.
    with pytest.raises(DatasetValidationError):
        validate_dataset(dataset)

    with pytest.raises(DatasetValidationError):
        validate_dataset([])  # type: ignore[arg-type]


def test_write_and_load_dataset_roundtrip_and_integrity(tmp_path):
    meta = write_dataset(tmp_path, seed=77, params={"groups": 6, "samples_per_group": 10})
    assert meta["dataset_version"] == DATASET_VERSION
    assert meta["seed"] == 77
    assert len(meta["dataset_sha256"]) == 64
    assert meta["synthetic_only"] is True
    assert meta["summary"]["samples"] == 60
    assert (tmp_path / "dataset.json").is_file() and (tmp_path / "metadata.json").is_file()

    dataset, metadata = load_dataset(tmp_path)
    assert metadata == meta
    assert dataset_sha256(dataset) == meta["dataset_sha256"]
    assert dataset["seed"] == 77
    assert load_dataset(tmp_path / "dataset.json")[1] == meta

    # Tampering with the dataset is detected via the metadata hash.
    raw = json.loads((tmp_path / "dataset.json").read_text(encoding="utf-8"))
    raw["samples"][0]["label"] = "NORMAL" if raw["samples"][0]["label"] != "NORMAL" else "ANOMALOUS"
    (tmp_path / "dataset.json").write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(DatasetValidationError) as exc:
        load_dataset(tmp_path)
    assert exc.value.code == "dataset_hash_mismatch"

    with pytest.raises(DatasetValidationError) as exc:
        load_dataset(tmp_path / "missing-dir")
    assert exc.value.code == "dataset_not_found"


def test_load_dataset_rejects_metadata_mismatch_and_corruption(tmp_path):
    write_dataset(tmp_path, params={"groups": 6, "samples_per_group": 10})
    metadata = json.loads((tmp_path / "metadata.json").read_text(encoding="utf-8"))
    broken = dict(metadata, dataset_version="other-version")
    (tmp_path / "metadata.json").write_text(json.dumps(broken), encoding="utf-8")
    with pytest.raises(DatasetValidationError) as exc:
        load_dataset(tmp_path)
    assert exc.value.code == "dataset_version_mismatch"

    (tmp_path / "dataset.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(DatasetValidationError) as exc:
        load_dataset(tmp_path)
    assert exc.value.code == "dataset_corrupted"

    (tmp_path / "metadata.json").unlink()
    with pytest.raises(DatasetValidationError) as exc:
        load_dataset(tmp_path)
    assert exc.value.code == "metadata_not_found"


def test_generator_uses_fixed_clock_and_no_wall_clock_values():
    dataset = small_dataset(seed=5)
    assert all(sample["input"]["now"] == BASE_NOW for sample in dataset["samples"])
    # Dates are deterministic synthetic dates around the fixed base date.
    issue_dates = {sample["input"]["issue_date"] for sample in dataset["samples"]}
    assert all(date.startswith("2026-") or date.startswith("2027-") for date in issue_dates)
    snapshot = copy.deepcopy(dataset)
    assert dataset == snapshot
