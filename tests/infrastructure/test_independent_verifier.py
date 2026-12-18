"""Milestone 010: independent read-only checkpoint verifier tests."""

from __future__ import annotations

import json
import pathlib

from cipherus import cli
from cipherus.independent_verifier import (
    OUTCOME_BROKEN_CHAIN,
    OUTCOME_CONFLICT,
    OUTCOME_IDENTITY_MISMATCH,
    OUTCOME_INCOMPLETE,
    OUTCOME_INVALID_SIGNATURE,
    OUTCOME_ROLLBACK,
    OUTCOME_STALE,
    OUTCOME_UNAVAILABLE,
    OUTCOME_VALID_OFFLINE,
    OUTCOME_VALID_REMOTE,
    OUTCOME_WRONG_NETWORK,
    PinnedVerifierConfig,
    export_bundle,
    verify_offline_bundle,
    verify_remote,
)
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.trust_checkpoint import public_key_b64_for_private
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW
from infrastructure.remote_anchor_stub import RemoteAnchorStub

KEY = bytes([7]) * 32
PUBLIC = public_key_b64_for_private(KEY)
FIELDS = {
    "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
    "audit_event_count": 3, "audit_head_hash": "a" * 64,
    "treasury_policy_id": "cipherus-treasury", "treasury_policy_version": 1, "treasury_policy_hash": "b" * 64,
    "journal_heads": {"payments": {"count": 1, "head_hash": "c" * 64}},
}


def _remote_env(tmp_path, *, count=3, stub_kwargs=None):
    tmp_path = pathlib.Path(tmp_path)
    tmp_path.mkdir(parents=True, exist_ok=True)
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, **(stub_kwargs or {})).start()
    token_file = tmp_path / "read-token.txt"
    token_file.write_text(stub.token + "\n", encoding="utf-8")
    provider = HttpTrustAnchorProvider(
        RemoteAnchorConfig(
            base_url=stub.base_url, provider_id=stub.provider_id, token_file=str(token_file),
            expected_public_key_b64=PUBLIC, timeout_seconds=1.0, max_retries=0, retry_backoff_seconds=0.01,
        ),
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY,
    )
    checkpoints = [provider.publish_checkpoint({**FIELDS, "created_at": NOW + 100 + i}) for i in range(count)]
    config = PinnedVerifierConfig.from_mapping({
        "provider_url": stub.base_url, "provider_id": stub.provider_id, "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "token_file": str(token_file), "timeout_seconds": 1.0, "max_retries": 0, "retry_backoff_seconds": 0.01,
        "max_checkpoint_age_seconds": 3600,
    })
    return stub, config, checkpoints


def test_valid_remote_chain_and_offline_bundle_are_distinguished(tmp_path):
    stub, config, checkpoints = _remote_env(tmp_path)
    try:
        remote = verify_remote(config, now=NOW + 200)
        assert remote["ok"] is True and remote["outcome"] == OUTCOME_VALID_REMOTE
        assert remote["exit_code"] == 0
        assert remote["valid_independently_retrieved_chain"] is True
        assert remote["valid_local_chain"] is False
        assert remote["latest_confirmed_checkpoint"]["sequence"] == 3
        assert remote["checkpoint_count"] == 3
        # Export/verify offline: no network, explicitly labelled local trust only.
        bundle = export_bundle(checkpoints, latest=checkpoints[-1])
        stub.stop()
        offline = verify_offline_bundle(config, bundle, now=NOW + 200)
        assert offline["ok"] is True and offline["outcome"] == OUTCOME_VALID_OFFLINE
        assert offline["valid_local_chain"] is True and offline["valid_independently_retrieved_chain"] is False
        assert offline["details"]["offline_bundle"] is True
    finally:
        stub.stop()


def test_unavailable_provider_is_never_success(tmp_path):
    stub, config, _checkpoints = _remote_env(tmp_path)
    stub.stop()
    result = verify_remote(config, now=NOW + 200)
    assert result["ok"] is False and result["outcome"] == OUTCOME_UNAVAILABLE and result["exit_code"] == 2
    assert result["details"]["remote_provider_unavailable"] is True
    assert result["valid_independently_retrieved_chain"] is False


def test_invalid_signature_wrong_network_and_identity_mismatch(tmp_path):
    _stub, config, checkpoints = _remote_env(tmp_path)
    # Invalid signature (tamper last character of signature).
    tampered = [dict(cp) for cp in checkpoints]
    auth = dict(tampered[1]["authentication"])
    sig = auth["signature"]
    auth["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    tampered[1] = {**tampered[1], "authentication": auth}
    bad_sig = verify_offline_bundle(config, export_bundle(tampered), now=NOW + 200)
    assert bad_sig["outcome"] == OUTCOME_INVALID_SIGNATURE and bad_sig["exit_code"] == 5
    # Wrong network: pinned testnet config against a bundle signed for another network.
    data = {
        "provider_url": config.provider_url, "provider_id": config.provider_id, "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": "zcash-mainnet", "anchor_id": "remote-anchor",
        "token_file": config.token_file, "max_checkpoint_age_seconds": 3600,
    }
    wrong = verify_offline_bundle(PinnedVerifierConfig.from_mapping(data), export_bundle(checkpoints), now=NOW + 200)
    assert wrong["outcome"] == OUTCOME_WRONG_NETWORK and wrong["exit_code"] == 6
    # Provider identity/key mismatch against pinned remote config.
    other_key = bytes([9]) * 32
    other_public = public_key_b64_for_private(other_key)
    mismatch_config = PinnedVerifierConfig.from_mapping({
        "provider_url": config.provider_url, "provider_id": config.provider_id, "expected_public_key_b64": other_public,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "token_file": config.token_file, "timeout_seconds": 1.0, "max_retries": 0,
    })
    stub2 = None
    try:
        # Restart a fresh stub with original key and ask the verifier to pin a different key.
        stub2, config2, cps2 = _remote_env(tmp_path / "other")
        mismatch_config = PinnedVerifierConfig.from_mapping({
            "provider_url": stub2.base_url, "provider_id": stub2.provider_id, "expected_public_key_b64": other_public,
            "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
            "token_file": config2.token_file, "timeout_seconds": 1.0, "max_retries": 0,
        })
        mismatch = verify_remote(mismatch_config, now=NOW + 200)
        assert mismatch["outcome"] == OUTCOME_IDENTITY_MISMATCH and mismatch["exit_code"] == 6
    finally:
        if stub2 is not None:
            stub2.stop()


def test_missing_conflicting_broken_chain_and_rollback_detection(tmp_path):
    _stub, config, checkpoints = _remote_env(tmp_path)
    # Missing history: gap (sequence 1 then 3) and history not starting at 1.
    cp1, cp2, cp3 = checkpoints
    gap = verify_offline_bundle(config, export_bundle([cp1, cp3]), now=NOW + 200)
    assert gap["outcome"] == OUTCOME_INCOMPLETE and gap["exit_code"] == 3
    starts_late = verify_offline_bundle(config, export_bundle([cp2, cp3]), now=NOW + 200)
    assert starts_late["outcome"] == OUTCOME_INCOMPLETE
    # Conflicting sequence: two differently-signed checkpoints at sequence 2.
    from cipherus.trust_checkpoint import create_signed_checkpoint

    conflict_cp = create_signed_checkpoint({**FIELDS, "created_at": NOW + 150, "audit_event_count": 99}, KEY, sequence=2, previous_checkpoint_hash=cp1["checkpoint_hash"])
    conflict = verify_offline_bundle(config, export_bundle([cp1, cp2, conflict_cp, cp3]), now=NOW + 200)
    assert conflict["outcome"] == OUTCOME_CONFLICT and conflict["exit_code"] == 5
    # Broken chain link: sequence 2 points at a wrong previous hash.
    broken_cp = create_signed_checkpoint({**FIELDS, "created_at": NOW + 150}, KEY, sequence=2, previous_checkpoint_hash="f" * 64)
    broken_bundle = {"checkpoints": [cp1, broken_cp], "latest": broken_cp}
    broken = verify_offline_bundle(config, broken_bundle, now=NOW + 200)
    assert broken["outcome"] == OUTCOME_BROKEN_CHAIN and broken["exit_code"] == 5
    # Rollback: pinned high-water sequence 3, bundle only reaches 2.
    rollback = verify_offline_bundle(
        config, export_bundle([cp1, cp2]), now=NOW + 200,
        pinned_state={"last_verified_sequence": 3, "last_verified_checkpoint_id": cp3["checkpoint_id"], "last_verified_checkpoint_hash": cp3["checkpoint_hash"]},
    )
    assert rollback["outcome"] == OUTCOME_ROLLBACK and rollback["exit_code"] == 4
    # Replacement at previously verified sequence 2 is a conflict.
    replaced = verify_offline_bundle(
        config, export_bundle([cp1, conflict_cp]), now=NOW + 200,
        pinned_state={"last_verified_sequence": 2, "last_verified_checkpoint_id": cp2["checkpoint_id"], "last_verified_checkpoint_hash": cp2["checkpoint_hash"]},
    )
    assert replaced["outcome"] == OUTCOME_CONFLICT


def test_stale_checkpoint_and_cli_exit_codes(tmp_path, capsys):
    _stub, config, checkpoints = _remote_env(tmp_path)
    # Offline stale with short max age.
    stale_config = PinnedVerifierConfig.from_mapping({
        "provider_url": config.provider_url, "provider_id": config.provider_id, "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "token_file": config.token_file, "max_checkpoint_age_seconds": 10,
    })
    stale = verify_offline_bundle(stale_config, export_bundle(checkpoints), now=NOW + 1000)
    assert stale["outcome"] == OUTCOME_STALE and stale["exit_code"] == 7
    # CLI offline valid, stale, invalid signature exit codes and structured JSON.
    cfg_path = tmp_path / "verifier.json"
    data = {
        "provider_url": config.provider_url, "provider_id": config.provider_id, "expected_public_key_b64": PUBLIC,
        "application_id": ANCHOR_APP_ID, "network": ANCHOR_NETWORK, "anchor_id": "remote-anchor",
        "token_file": config.token_file, "max_checkpoint_age_seconds": 3600,
    }
    cfg_path.write_text(json.dumps(data), encoding="utf-8")
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(export_bundle(checkpoints)), encoding="utf-8")
    code = cli.main(["trust", "independent-verify", "--config", str(cfg_path), "--bundle", str(bundle_path), "--now", str(NOW + 200)])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["outcome"] == OUTCOME_VALID_OFFLINE
    bad_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    auth = dict(bad_bundle["checkpoints"][0]["authentication"])
    auth["signature"] = ("A" if auth["signature"][-1] != "A" else "B") + auth["signature"][1:]
    bad_bundle["checkpoints"][0] = {**bad_bundle["checkpoints"][0], "authentication": auth}
    bad_path = tmp_path / "bad-bundle.json"
    bad_path.write_text(json.dumps(bad_bundle), encoding="utf-8")
    code2 = cli.main(["trust", "independent-verify", "--config", str(cfg_path), "--bundle", str(bad_path), "--now", str(NOW + 200)])
    out2 = json.loads(capsys.readouterr().out)
    assert code2 == 5 and out2["outcome"] == OUTCOME_INVALID_SIGNATURE
    assert out2["secrets_included"] is False
    assert "token_file" not in json.dumps(out2.get("pinned_config", {}))
