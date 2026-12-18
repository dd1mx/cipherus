"""Milestone 008: checkpoint chain integrity, monotonicity and replacement detection."""

from __future__ import annotations

import copy
import json
import shutil
import threading

import pytest

from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.trust_anchor import (
    OUTCOME_ANCHOR_UNAVAILABLE,
    OUTCOME_CHECKPOINT_MISMATCH,
    OUTCOME_ROLLBACK_DETECTED,
    OUTCOME_TRUSTED,
    collect_local_state,
    create_checkpoint_from_local_state,
    evaluate_trust,
)
from cipherus.trust_anchor_provider import TrustAnchorError
from cipherus.trust_checkpoint import (
    ZERO_HASH,
    TrustCheckpointError,
    checkpoint_id_for_hash,
    compute_checkpoint_hash,
    create_signed_checkpoint,
    verify_checkpoint,
    verify_checkpoint_chain,
)
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_KEY, ANCHOR_NETWORK, NOW, StateEnvironment


def _fields(cp, **overrides):
    fields = {
        k: copy.deepcopy(cp[k])
        for k in (
            "application_id", "network", "anchor_id", "created_at", "audit_event_count",
            "audit_head_hash", "treasury_policy_id", "treasury_policy_version", "treasury_policy_hash",
            "journal_heads",
        )
    }
    fields.update(overrides)
    return fields


def _manual_chain(count=3, *, key=ANCHOR_KEY, app=ANCHOR_APP_ID, network=ANCHOR_NETWORK, created_base=NOW):
    chain = []
    previous = ZERO_HASH
    for seq in range(1, count + 1):
        cp = create_signed_checkpoint(
            {
                "application_id": app, "network": network, "anchor_id": "manual",
                "created_at": created_base + seq, "audit_event_count": seq,
                "audit_head_hash": hashlib_hex(seq), "treasury_policy_id": "cipherus-treasury",
                "treasury_policy_version": 1, "treasury_policy_hash": hashlib_hex(100 + seq),
                "journal_heads": {"payments": {"count": seq, "head_hash": hashlib_hex(200 + seq)}},
            },
            key, sequence=seq, previous_checkpoint_hash=previous,
        )
        chain.append(cp)
        previous = cp["checkpoint_hash"]
    return chain


def hashlib_hex(n: int) -> str:
    import hashlib

    return hashlib.sha256(f"test-{n}".encode()).hexdigest()


def test_monotonic_checkpoint_sequence_links_and_verifies(tmp_path):
    env = StateEnvironment(tmp_path)
    cp1 = env.checkpoint()
    env.add_invoice_and_fraud_records()
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 200, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert cp2["sequence"] == 2 and cp2["previous_checkpoint_hash"] == cp1["checkpoint_hash"]
    # Publish a third through the provider directly.
    cp3 = env.provider.publish_checkpoint(
        {
            "audit_event_count": state2.audit_event_count,
            "audit_head_hash": state2.audit_head_hash,
            "treasury_policy_id": state2.treasury_policy_id,
            "treasury_policy_version": state2.treasury_policy_version,
            "treasury_policy_hash": state2.treasury_policy_hash,
            "journal_heads": state2.journal_heads,
            "created_at": NOW + 300,
        }
    )
    assert cp3["sequence"] == 3 and cp3["previous_checkpoint_hash"] == cp2["checkpoint_hash"]
    checkpoints = env.provider.list_checkpoints()
    assert [cp["sequence"] for cp in checkpoints] == [1, 2, 3]
    chain = verify_checkpoint_chain(checkpoints, public_key_b64=env.provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert chain.valid is True and chain.count == 3 and chain.latest_sequence == 3 and chain.head_hash == cp3["checkpoint_hash"]
    assert env.provider.verify_checkpoint(cp3).valid is True
    assert env.provider.get_latest_checkpoint()["checkpoint_id"] == cp3["checkpoint_id"]


def test_broken_chains_are_rejected_or_detected():
    chain = _manual_chain(3)
    ok = verify_checkpoint_chain(chain, public_key_b64=verify_checkpoint(chain[0]).to_dict() and chain[0]["authentication"]["public_key"], expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert ok.valid is True
    pub = chain[0]["authentication"]["public_key"]
    # Duplicate sequence.
    dup = [chain[0], copy.deepcopy(chain[1]), copy.deepcopy(chain[1])]
    assert verify_checkpoint_chain(dup, public_key_b64=pub).valid is False
    # Missing sequence in the middle -> gap/broken chain.
    gap = [chain[0], chain[2]]
    result = verify_checkpoint_chain(gap, public_key_b64=pub)
    assert result.valid is False and {e["code"] for e in result.errors} & {"sequence_gap", "broken_chain"}
    # Tampered previous hash + re-signed hash/signature still breaks the link.
    broken = copy.deepcopy(chain)
    broken[1]["previous_checkpoint_hash"] = hashlib_hex(999)
    broken[1]["checkpoint_hash"] = compute_checkpoint_hash(broken[1])
    broken[1]["checkpoint_id"] = checkpoint_id_for_hash(broken[1]["checkpoint_hash"])
    result2 = verify_checkpoint_chain(broken, public_key_b64=pub)
    assert result2.valid is False and any(e["code"] == "broken_chain" for e in result2.errors)
    # Empty chain.
    empty = verify_checkpoint_chain([], public_key_b64=pub)
    assert empty.valid is False and empty.code == "empty_chain"
    # Non-contiguous start (first checkpoint sequence 2).
    result3 = verify_checkpoint_chain([chain[1]], public_key_b64=pub)
    assert result3.valid is False
    # Wrong network/application on any checkpoint.
    assert verify_checkpoint_chain(chain, public_key_b64=pub, expected_network="zcash-mainnet").valid is False
    assert verify_checkpoint_chain(chain, public_key_b64=pub, expected_application_id="other").valid is False
    # Duplicate identical entries.
    result4 = verify_checkpoint_chain([chain[0], chain[0]], public_key_b64=pub)
    assert result4.valid is False


def test_older_checkpoint_substitution_is_detected_with_remembered_high_water_mark(tmp_path):
    env = StateEnvironment(tmp_path)
    cp1 = env.checkpoint()
    env.add_invoice_and_fraud_records()
    state2 = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    cp2 = create_checkpoint_from_local_state(env.provider, state2, created_at=NOW + 200, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    # Attacker replaces latest.json with older cp1 (checkpoint replacement / replay of older checkpoint).
    latest = env.anchor_dir / "latest.json"
    latest.write_text(json.dumps({"checkpoint_id": cp1["checkpoint_id"], "sequence": 1, "checkpoint_hash": cp1["checkpoint_hash"]}), encoding="utf-8")
    snap = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    result = evaluate_trust(
        snap, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=cp2["sequence"],
    )
    assert result.outcome == OUTCOME_ROLLBACK_DETECTED and not result.valid
    assert any(error["code"] == "checkpoint_regression" for error in result.errors)
    # A different checkpoint at the same last-seen sequence is treated as replacement.
    forged = create_signed_checkpoint(
        _fields(cp2, created_at=cp2["created_at"] + 1, audit_event_count=cp2["audit_event_count"] + 0),
        ANCHOR_KEY, sequence=2, previous_checkpoint_hash=cp1["checkpoint_hash"],
    )
    # Note: forged reuses seq 2 but its hash differs; latest pointer to it.
    latest.write_text(json.dumps({"checkpoint_id": forged["checkpoint_id"], "sequence": 2, "checkpoint_hash": forged["checkpoint_hash"]}), encoding="utf-8")
    forged_path = env.anchor_dir / "checkpoints" / f"{forged['checkpoint_id']}.json"
    forged_path.write_text(json.dumps(forged, sort_keys=True), encoding="utf-8")
    result2 = evaluate_trust(
        snap, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK,
        last_seen_checkpoint_id=cp2["checkpoint_id"], last_seen_checkpoint_sequence=2,
    )
    assert result2.outcome == OUTCOME_CHECKPOINT_MISMATCH
    assert any(error["code"] == "checkpoint_replaced" for error in result2.errors)
    # Without remembered high-water mark an older checkpoint is a valid prefix and only appears as uncheckpointed local state.
    latest.write_text(json.dumps({"checkpoint_id": cp1["checkpoint_id"], "sequence": 1, "checkpoint_hash": cp1["checkpoint_hash"]}), encoding="utf-8")
    result3 = evaluate_trust(snap, env.provider, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert result3.outcome == OUTCOME_TRUSTED and "invoice" in result3.uncheckpointed


def test_invalid_provider_publication_and_unsupported_fields_fail_closed(tmp_path):
    env = StateEnvironment(tmp_path)
    cp = env.checkpoint()
    # Reserved fields cannot be supplied by caller.
    for reserved in ("sequence", "previous_checkpoint_hash", "checkpoint_hash", "checkpoint_id", "authentication", "schema_version"):
        with pytest.raises(TrustAnchorError) as exc:
            env.provider.publish_checkpoint({"audit_event_count": 1, "audit_head_hash": ZERO_HASH, reserved: "x"})
        assert exc.value.code == "invalid_checkpoint_fields"
    # Mismatched identity fields.
    with pytest.raises(TrustAnchorError) as exc:
        env.provider.publish_checkpoint({"application_id": "other-app", "audit_event_count": 1, "audit_head_hash": ZERO_HASH})
    assert exc.value.code == "anchor_config_mismatch"
    # Missing required fields raises checkpoint format error and leaves latest unchanged.
    with pytest.raises((TrustAnchorError, TrustCheckpointError)):
        env.provider.publish_checkpoint({"created_at": NOW + 500})
    assert env.provider.get_latest_checkpoint()["checkpoint_id"] == cp["checkpoint_id"]
    # Corrupt checkpoint directory file is detected by list/verify-chain.
    other_file = env.anchor_dir / "checkpoints" / ("cp_" + "f" * 24 + ".json")
    other_file.write_text("{broken", encoding="utf-8")
    with pytest.raises(TrustAnchorError) as exc2:
        env.provider.list_checkpoints()
    assert exc2.value.code == "anchor_corrupted"
    assert env.provider.verify_checkpoint(cp).valid is True


def test_concurrent_checkpoint_publication_is_serialized_and_chain_valid(tmp_path):
    env = StateEnvironment(tmp_path)
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    from cipherus.trust_anchor import checkpoint_fields_from_state

    base_fields = checkpoint_fields_from_state(state, created_at=NOW + 100, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    workers = 6
    barrier = threading.Barrier(workers)
    results: list[dict] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def publish(index: int) -> None:
        try:
            barrier.wait(timeout=10)
            cp = env.provider.publish_checkpoint(dict(base_fields))
            with lock:
                results.append(cp)
        except BaseException as exc:  # pragma: no cover - reported below
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=publish, args=(index,)) for index in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive()
    assert errors == []
    assert len(results) == workers
    sequences = sorted(cp["sequence"] for cp in results)
    assert sequences == list(range(1, workers + 1))
    checkpoints = env.provider.list_checkpoints()
    assert [cp["sequence"] for cp in checkpoints] == list(range(1, workers + 1))
    chain = verify_checkpoint_chain(checkpoints, public_key_b64=env.provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert chain.valid is True
    # Latest pointer is consistent with the last checkpoint.
    latest = env.provider.get_latest_checkpoint()
    assert latest["sequence"] == workers and env.provider.verify_checkpoint(latest).valid is True
