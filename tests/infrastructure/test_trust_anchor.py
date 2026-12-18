"""Milestone 008: trust checkpoint format, local provider and trust evaluation."""

from __future__ import annotations

import copy
import json

import pytest

from cipherus.local_anchor_provider import LOCAL_PROVIDER_WARNING, LocalAnchorProvider
from cipherus.trust_anchor import (
    OUTCOME_ANCHOR_UNAVAILABLE,
    OUTCOME_CHECKPOINT_MISMATCH,
    OUTCOME_STALE_LOCAL_STATE,
    OUTCOME_TRUSTED,
    OUTCOME_VERIFICATION_FAILED,
    collect_local_state,
    evaluate_trust,
)
from cipherus.trust_anchor_provider import TrustAnchorError
from cipherus.trust_checkpoint import (
    CHECKPOINT_SCHEMA_VERSION,
    ZERO_HASH,
    TrustCheckpointError,
    checkpoint_id_for_hash,
    compute_checkpoint_hash,
    create_signed_checkpoint,
    verify_checkpoint,
)
from cipherus.trust_recovery import TrustStateManager
from infrastructure.helpers import (
    ANCHOR_APP_ID,
    ANCHOR_KEY,
    ANCHOR_NETWORK,
    NOW,
    RECIPIENT,
    StateEnvironment,
)


def test_initial_checkpoint_lifecycle_and_public_fields(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    checkpoint = env.checkpoint()
    assert checkpoint["schema_version"] == CHECKPOINT_SCHEMA_VERSION
    assert checkpoint["sequence"] == 1
    assert checkpoint["previous_checkpoint_hash"] == ZERO_HASH
    assert checkpoint["application_id"] == ANCHOR_APP_ID
    assert checkpoint["network"] == ANCHOR_NETWORK
    assert checkpoint["anchor_id"] == "test-anchor"
    assert checkpoint["checkpoint_id"] == checkpoint_id_for_hash(checkpoint["checkpoint_hash"])
    assert checkpoint["authentication"]["algorithm"] == "Ed25519"
    assert checkpoint["audit_event_count"] >= 22
    assert len(checkpoint["audit_head_hash"]) == 64
    assert checkpoint["treasury_policy_id"] == "cipherus-treasury"
    assert checkpoint["treasury_policy_version"] == 1
    assert checkpoint["treasury_policy_hash"] == "07433633bfaa431f69d574a9230fcf53e37eab8c30d18d32e2cc3df5327cf687"
    assert set(checkpoint["journal_heads"]) == {"policy", "payments", "invoice", "fraud"}
    assert checkpoint["journal_heads"]["payments"]["count"] > 0
    assert compute_checkpoint_hash(checkpoint) == checkpoint["checkpoint_hash"]
    verification = env.provider.verify_checkpoint(checkpoint)
    assert verification.valid is True and verification.code == "ok"
    assert verify_checkpoint(checkpoint, public_key_b64=env.provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).valid is True
    # Retrieve by immutable id and latest.
    assert env.provider.retrieve_checkpoint(checkpoint["checkpoint_id"]) == checkpoint
    assert env.provider.get_latest_checkpoint() == checkpoint
    # Evaluation of unchanged local state is TRUSTED.
    result = env.evaluate()
    assert result.outcome == OUTCOME_TRUSTED and result.valid is True
    assert result.checkpoint_id == checkpoint["checkpoint_id"]
    assert result.local_state["treasury_policy_hash"] == checkpoint["treasury_policy_hash"]


def StateEnvironment_for_test(tmp_path, **kwargs):
    return StateEnvironment(tmp_path, **kwargs)


def test_checkpoint_contains_only_hashes_and_minimal_metadata_no_sensitive_data(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    checkpoint = env.checkpoint()
    serialized = json.dumps(checkpoint, sort_keys=True)
    assert env.intent is not None and env.intent["invoice_id"] not in serialized
    assert RECIPIENT not in serialized
    assert "INV-M008-1" not in serialized
    assert "passphrase" not in serialized.lower()
    assert "private" not in serialized.lower()
    assert "memo" not in serialized.lower()
    assert set(checkpoint) == {
        "schema_version", "checkpoint_id", "sequence", "application_id", "network", "anchor_id",
        "created_at", "audit_event_count", "audit_head_hash", "treasury_policy_id",
        "treasury_policy_version", "treasury_policy_hash", "journal_heads", "previous_checkpoint_hash",
        "checkpoint_hash", "authentication",
    }
    # Anchor directory contains dev provider metadata and checkpoints; dev key has an explicit warning.
    meta = env.provider.metadata()
    assert meta["provider_type"] == "local_development_file_store"
    assert meta["independent_trust_anchor"] is False and meta["rollback_protected"] is False
    assert LOCAL_PROVIDER_WARNING in meta["description"]
    # When no signing key is supplied, the local provider writes a clearly labelled development key file.
    auto = LocalAnchorProvider(tmp_path / "auto-anchor", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="auto")
    key_file = tmp_path / "auto-anchor" / "dev_anchor_key.json"
    assert key_file.exists()
    key_meta = json.loads(key_file.read_text(encoding="utf-8"))
    assert "warning" in key_meta and "NOT an independent trust anchor" in key_meta["warning"]
    assert auto.get_capabilities().independent_trust_anchor is False


def test_local_provider_capabilities_never_claim_independent_anchor(tmp_path):
    env = StateEnvironment_for_test(tmp_path, with_records=False)
    caps = env.provider.get_capabilities()
    assert caps.provider_type == "local_development_file_store"
    assert caps.independent_trust_anchor is False
    assert caps.immutable_storage is False
    assert caps.rollback_protected is False
    assert caps.supports_remote_attestation is False
    assert caps.supports_append_only_chain is True
    data = caps.to_dict()
    assert any("NOT an independent trust anchor" in note for note in data["notes"])
    assert "NOT an independent trust anchor" in data["description"]


def test_invalid_checkpoints_signature_hash_identity_and_structure_are_rejected(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    cp = env.checkpoint()
    # Tamper a covered field -> hash mismatch and signature still fails for the new hash.
    tampered = copy.deepcopy(cp)
    tampered["audit_event_count"] += 1
    result = verify_checkpoint(tampered, public_key_b64=env.provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert result.valid is False and result.code == "invalid_checkpoint_hash"
    # Tamper hash + recompute hash but leave signature -> invalid signature.
    resigned_wrong = copy.deepcopy(cp)
    resigned_wrong["audit_event_count"] += 1
    resigned_wrong["checkpoint_hash"] = compute_checkpoint_hash(resigned_wrong)
    resigned_wrong["checkpoint_id"] = checkpoint_id_for_hash(resigned_wrong["checkpoint_hash"])
    result2 = verify_checkpoint(resigned_wrong, public_key_b64=env.provider.anchor_public_key_b64)
    assert result2.valid is False and result2.code == "invalid_signature"
    # Flip signature bytes.
    bad_sig = copy.deepcopy(cp)
    sig = bad_sig["authentication"]["signature"]
    bad_sig["authentication"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    assert verify_checkpoint(bad_sig, public_key_b64=env.provider.anchor_public_key_b64).code == "invalid_signature"
    # Signed by a different key than the pinned anchor key.
    other = create_signed_checkpoint(
        {k: cp[k] for k in ("application_id", "network", "anchor_id", "created_at", "audit_event_count", "audit_head_hash", "treasury_policy_id", "treasury_policy_version", "treasury_policy_hash", "journal_heads")},
        bytes([9]) * 32, sequence=1, previous_checkpoint_hash=ZERO_HASH,
    )
    assert verify_checkpoint(other, public_key_b64=env.provider.anchor_public_key_b64).code == "invalid_signature"
    # Wrong application/network.
    assert verify_checkpoint(cp, public_key_b64=env.provider.anchor_public_key_b64, expected_application_id="other-app").code == "wrong_application_id"
    assert verify_checkpoint(cp, public_key_b64=env.provider.anchor_public_key_b64, expected_network="zcash-mainnet").code == "wrong_network"
    # Unexpected/extra field, malformed auth, missing fields, bad structure.
    extra = copy.deepcopy(cp)
    extra["raw_memo"] = "secret memo"
    assert verify_checkpoint(extra).code == "invalid_checkpoint_format"
    missing = copy.deepcopy(cp)
    del missing["journal_heads"]
    assert verify_checkpoint(missing).code == "invalid_checkpoint_format"
    for bad in (None, [], "string", {}, {"schema_version": "wrong"}):
        assert verify_checkpoint(bad).valid is False
    # Malformed provider records.
    for field, value in (
        ("audit_event_count", -1), ("audit_head_hash", "zz"), ("sequence", 0), ("created_at", -1),
        ("journal_heads", {"payments": {"count": -1, "head_hash": "0" * 64}}),
        ("authentication", {"algorithm": "RSA", "public_key": "x", "signature": "y"}),
    ):
        bad_cp = copy.deepcopy(cp)
        bad_cp[field] = value
        assert verify_checkpoint(bad_cp).valid is False


def test_anchor_directory_configuration_and_corruption_fail_closed(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    cp = env.checkpoint()
    # Different config over same directory is refused.
    with pytest.raises(TrustAnchorError) as exc:
        LocalAnchorProvider(env.anchor_dir, application_id="other-app", network=ANCHOR_NETWORK, anchor_id="test-anchor", private_key=ANCHOR_KEY)
    assert exc.value.code == "anchor_config_mismatch"
    with pytest.raises(TrustAnchorError) as exc:
        LocalAnchorProvider(env.anchor_dir, application_id=ANCHOR_APP_ID, network="zcash-mainnet", anchor_id="test-anchor", private_key=ANCHOR_KEY)
    assert exc.value.code == "anchor_config_mismatch"
    # Different signing key over same anchor identity is refused (no silent new chain).
    with pytest.raises(TrustAnchorError) as exc:
        LocalAnchorProvider(env.anchor_dir, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="test-anchor", private_key=bytes([8]) * 32)
    assert exc.value.code == "anchor_key_mismatch"
    # Reopening with the same key works and sees the same chain.
    reopened = LocalAnchorProvider(env.anchor_dir, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="test-anchor", private_key=ANCHOR_KEY)
    assert reopened.get_latest_checkpoint() == cp
    # Corrupted latest pointer -> TrustAnchorError; evaluation fails closed.
    latest = env.anchor_dir / "latest.json"
    original = latest.read_bytes()
    latest.write_text("{broken", encoding="utf-8")
    with pytest.raises(TrustAnchorError) as exc2:
        reopened.get_latest_checkpoint()
    assert exc2.value.code == "anchor_corrupted"
    result = env.evaluate()
    assert result.outcome == OUTCOME_VERIFICATION_FAILED and result.valid is False
    latest.write_bytes(original)
    # Pointer to a missing checkpoint file.
    latest.write_text(json.dumps({"checkpoint_id": "cp_" + "0" * 24, "sequence": 1}), encoding="utf-8")
    with pytest.raises(TrustAnchorError) as exc3:
        reopened.get_latest_checkpoint()
    assert exc3.value.code == "anchor_corrupted"
    latest.write_bytes(original)
    # Tampered stored checkpoint file -> verification failure on evaluation.
    cp_path = env.anchor_dir / "checkpoints" / f"{cp['checkpoint_id']}.json"
    stored = json.loads(cp_path.read_text(encoding="utf-8"))
    stored["audit_event_count"] += 5
    cp_path.write_text(json.dumps(stored), encoding="utf-8")
    result2 = env.evaluate()
    assert result2.outcome == OUTCOME_VERIFICATION_FAILED and result2.valid is False


def test_missing_anchor_or_network_mismatch_outcomes(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    snapshot = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    # No checkpoint/provider -> ANCHOR_UNAVAILABLE, fail closed.
    assert evaluate_trust(snapshot, None).outcome == OUTCOME_ANCHOR_UNAVAILABLE
    assert evaluate_trust(snapshot, env.provider).outcome == OUTCOME_ANCHOR_UNAVAILABLE
    # Create a valid checkpoint first.
    env.checkpoint()
    # Wrong expected application/network -> CHECKPOINT_MISMATCH.
    wrong_app = evaluate_trust(snapshot, env.provider, expected_application_id="other-app", expected_network=ANCHOR_NETWORK)
    assert wrong_app.outcome == OUTCOME_CHECKPOINT_MISMATCH and not wrong_app.valid
    wrong_net = evaluate_trust(snapshot, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network="zcash-mainnet")
    assert wrong_net.outcome == OUTCOME_CHECKPOINT_MISMATCH
    # Pinned key mismatch -> VERIFICATION_FAILED (checkpoint signed by unexpected key).
    other_provider_key = LocalAnchorProvider(tmp_path / "other-anchor", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="test-anchor", private_key=bytes([9]) * 32)
    wrong_key = evaluate_trust(snapshot, env.provider, public_key_b64=other_provider_key.anchor_public_key_b64)
    assert wrong_key.outcome == OUTCOME_VERIFICATION_FAILED


def test_local_ahead_state_is_trusted_and_new_checkpoint_extends_chain(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    cp1 = env.checkpoint()
    # Add invoice + fraud records after checkpoint 1 so local journals advance.
    env.add_invoice_and_fraud_records()
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    result = evaluate_trust(state2, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert result.outcome == OUTCOME_TRUSTED
    assert result.uncheckpointed["invoice"]["count"] >= 1
    assert result.uncheckpointed["fraud"]["count"] >= 1
    # Creating a second checkpoint is monotonic, linked and verifies.
    from cipherus.trust_anchor import create_checkpoint_from_local_state

    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 200, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert cp2["sequence"] == 2
    assert cp2["previous_checkpoint_hash"] == cp1["checkpoint_hash"]
    assert cp2["checkpoint_id"] != cp1["checkpoint_id"]
    assert env.provider.verify_checkpoint(cp2).valid is True
    assert env.evaluate().outcome == OUTCOME_TRUSTED
    # Evaluation passes with local state exactly at cp2.
    assert collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths).journal_heads != {}


def test_local_record_verification_detects_tampering_before_checkpointing(tmp_path):
    env = StateEnvironment_for_test(tmp_path)
    env.checkpoint()
    assert env.verify_records()["valid"] is True
    import sqlite3

    conn = sqlite3.connect(str(env.payments_db), isolation_level=None)
    try:
        conn.execute("UPDATE payments SET amount_zatoshis = 1 WHERE intent_id = ?", (env.intent["intent_id"],))
    finally:
        conn.close()
    report = env.verify_records()
    assert report["valid"] is False
    assert report["stores"]["payments"]["valid"] is False
    assert any(error["code"] == "record_content_mismatch" for error in report["stores"]["payments"]["errors"])
