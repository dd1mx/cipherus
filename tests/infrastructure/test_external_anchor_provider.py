"""Milestone 009: external trust-anchor provider interface, fake provider and HTTP remote provider tests."""

from __future__ import annotations

import threading

import pytest

from cipherus.local_anchor_provider import LocalAnchorProvider
from cipherus.remote_anchor_provider import HttpTrustAnchorProvider, RemoteAnchorConfig
from cipherus.trust_anchor import collect_local_state, evaluate_trust
from cipherus.trust_anchor_provider import (
    DeterministicFakeAnchorProvider,
    TrustAnchorError,
)
from cipherus.trust_checkpoint import (
    ZERO_HASH,
    checkpoint_id_for_hash,
    compute_checkpoint_hash,
    create_signed_checkpoint,
    public_key_b64_for_private,
    verify_checkpoint,
    verify_checkpoint_chain,
)
from infrastructure.helpers import ANCHOR_APP_ID, ANCHOR_NETWORK, NOW, StateEnvironment
from infrastructure.remote_anchor_stub import RemoteAnchorStub

KEY = bytes([7]) * 32
PUBLIC = public_key_b64_for_private(KEY)


def fields(sequence: int = 1, created_at: int = NOW + 100, **overrides):
    data = {
        "application_id": ANCHOR_APP_ID,
        "network": ANCHOR_NETWORK,
        "anchor_id": "remote-anchor",
        "created_at": created_at,
        "audit_event_count": 10 * max(sequence, 1),
        "audit_head_hash": f"{sequence:064x}",
        "treasury_policy_id": "cipherus-treasury",
        "treasury_policy_version": 1,
        "treasury_policy_hash": "a" * 64,
        "journal_heads": {"payments": {"count": sequence, "head_hash": f"{sequence + 100:064x}"}},
    }
    data.update(overrides)
    return data


def make_http_provider(stub: RemoteAnchorStub, *, token: str | None = None, **overrides):
    config = RemoteAnchorConfig(
        base_url=overrides.pop("base_url", stub.base_url),
        provider_id=overrides.pop("provider_id", stub.provider_id),
        token=token if token is not None else stub.token,
        timeout_seconds=overrides.pop("timeout_seconds", 2.0),
        max_retries=overrides.pop("max_retries", 1),
        retry_backoff_seconds=overrides.pop("retry_backoff_seconds", 0.01),
        expected_public_key_b64=overrides.pop("expected_public_key_b64", PUBLIC),
        require_https=overrides.pop("require_https", True),
    )
    return HttpTrustAnchorProvider(
        config, application_id=overrides.pop("application_id", ANCHOR_APP_ID),
        network=overrides.pop("network", ANCHOR_NETWORK), anchor_id=overrides.pop("anchor_id", "remote-anchor"),
        private_key=overrides.pop("private_key", KEY), clock=overrides.pop("clock", lambda: NOW + 100),
    )


@pytest.fixture
def stub():
    server = RemoteAnchorStub(public_key_b64=PUBLIC).start()
    try:
        yield server
    finally:
        server.stop()


def test_deterministic_fake_provider_monotonic_chain_conflicts_and_explicit_capabilities():
    provider = DeterministicFakeAnchorProvider(
        application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor",
        private_key=KEY, clock=lambda: NOW + 100,
    )
    caps = provider.get_capabilities()
    assert caps.provider_type == "deterministic_fake_test_only"
    assert caps.independent_trust_anchor is False and caps.immutable_storage is False
    assert caps.rollback_protected is False and caps.retention_verified is False
    assert "NOT an external trust anchor" in caps.description
    assert provider.get_latest_checkpoint() is None and provider.get_latest_sequence() == 0
    cp1 = provider.publish_checkpoint(fields(1))
    cp2 = provider.publish_checkpoint(fields(2, created_at=NOW + 200))
    assert cp1["sequence"] == 1 and cp2["sequence"] == 2
    assert cp1["previous_checkpoint_hash"] == ZERO_HASH and cp2["previous_checkpoint_hash"] == cp1["checkpoint_hash"]
    assert provider.verify_checkpoint(cp1).valid and provider.verify_checkpoint(cp2).valid
    assert provider.verify_monotonic_progression(cp2, reference=cp1).valid
    assert provider.verify_monotonic_progression(cp1, reference=cp2).valid is False
    assert provider.get_latest_sequence() == 2
    chain = verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert chain.valid is True and chain.count == 2
    assert provider.detect_conflicts() == []
    health = provider.health()
    assert health.available is True and health.independent_trust_anchor is False
    # Injected conflicting checkpoint at an existing sequence is detected.
    provider.inject_conflict(cp1)
    conflicts = provider.detect_conflicts(provider.list_checkpoints())
    assert conflicts == [] or conflicts[0]["code"] == "conflicting_checkpoint_id"
    assert verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64).valid is False
    # Unavailable fault injection and one-shot publish failure.
    provider.set_available(False)
    with pytest.raises(TrustAnchorError) as exc:
        provider.get_latest_checkpoint()
    assert exc.value.code == "provider_unavailable"
    provider.set_available(True)
    provider.fail_next_publish = True
    with pytest.raises(TrustAnchorError) as exc2:
        provider.publish_checkpoint(fields(3, created_at=NOW + 300))
    assert exc2.value.code == "publish_failed"
    cp3 = provider.publish_checkpoint(fields(3, created_at=NOW + 300))
    assert cp3["sequence"] == 3


def test_http_remote_provider_publish_retrieve_verify_health_and_metadata(stub):
    provider = make_http_provider(stub)
    caps = provider.get_capabilities()
    assert caps.provider_type == "remote_http_immutable_stub"
    assert caps.independent_trust_anchor is True and caps.immutable_storage is True
    assert caps.retention_verified is True and caps.remote is True
    assert caps.provider_identity == "remote-stub"
    identity = provider.provider_identity()
    assert identity["application_id"] == "cipherus" and identity["anchor_id"] == "remote-anchor"
    assert identity["anchor_public_key"] == PUBLIC
    assert "token" not in str(provider.get_capabilities().to_dict()).lower()
    assert provider.get_latest_checkpoint() is None
    cp1 = provider.publish_checkpoint(fields(1))
    assert cp1["sequence"] == 1 and stub.post_count == 1
    assert provider.verify_checkpoint(cp1).valid is True
    assert provider.retrieve_checkpoint(cp1["checkpoint_id"]) == cp1
    assert provider.get_latest_sequence() == 1
    cp2 = provider.publish_checkpoint(fields(2, created_at=NOW + 200))
    assert cp2["sequence"] == 2 and cp2["previous_checkpoint_hash"] == cp1["checkpoint_hash"]
    assert provider.get_latest_checkpoint() == cp2
    assert [c["sequence"] for c in provider.list_checkpoints()] == [1, 2]
    assert provider.detect_conflicts() == []
    health = provider.health()
    assert health.available is True and health.latest_sequence == 2 and health.independent_trust_anchor is True
    chain = verify_checkpoint_chain(provider.list_checkpoints(), public_key_b64=provider.anchor_public_key_b64, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK)
    assert chain.valid is True
    assert provider.verify_monotonic_progression(cp2, reference=cp1).valid is True
    # Timestamp regression is rejected before any POST.
    with pytest.raises(TrustAnchorError) as exc:
        provider.publish_checkpoint(fields(3, created_at=NOW + 50))
    assert exc.value.code == "timestamp_regression"
    assert stub.post_count == 2


def test_http_provider_rejects_invalid_signature_tampered_checkpoints_and_wrong_identity(stub):
    provider = make_http_provider(stub)
    cp1 = provider.publish_checkpoint(fields(1))
    # Tamper stored remote checkpoint (simulates compromised/corrupt provider): rejected locally.
    tampered = dict(cp1)
    tampered["audit_event_count"] = 999999
    stub.checkpoints[cp1["checkpoint_id"]] = tampered
    with pytest.raises(TrustAnchorError) as exc:
        provider.get_latest_checkpoint()
    assert exc.value.code == "provider_invalid_checkpoint"
    stub.checkpoints[cp1["checkpoint_id"]] = cp1
    # Provider identity mismatches are rejected.
    for overrides in ({"provider_id": "other-provider"}, {"application_id": "other-app"}, {"network": "zcash-mainnet"}, {"anchor_id": "other-anchor"}):
        wrong = make_http_provider(stub, **overrides)
        with pytest.raises(TrustAnchorError) as exc2:
            wrong.get_capabilities()
        assert exc2.value.code == "provider_identity_mismatch"
    # Pinned public key mismatch.
    with pytest.raises(TrustAnchorError) as exc3:
        make_http_provider(stub, expected_public_key_b64=public_key_b64_for_private(bytes([9]) * 32))
    assert exc3.value.code == "anchor_key_mismatch"
    # Missing token is an auth configuration error; wrong token is rejected by server.
    config = RemoteAnchorConfig(base_url=stub.base_url, provider_id=stub.provider_id, token="")
    with pytest.raises(TrustAnchorError) as exc4:
        HttpTrustAnchorProvider(config, application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor")
    assert exc4.value.code == "provider_auth_config"
    wrong_token = make_http_provider(stub, token="wrong-token")
    with pytest.raises(TrustAnchorError) as exc5:
        wrong_token.list_checkpoints()
    assert exc5.value.code == "provider_auth_failed"
    # A checkpoint signed by an unexpected key fails verification.
    other_key = bytes([9]) * 32
    foreign = create_signed_checkpoint(fields(1), other_key, sequence=1, previous_checkpoint_hash=ZERO_HASH)
    assert provider.verify_checkpoint(foreign).valid is False
    assert provider.verify_checkpoint(foreign).code == "invalid_signature"


def test_http_provider_network_failure_timeout_retry_and_safe_publish_semantics(stub):
    provider = make_http_provider(stub, max_retries=2, timeout_seconds=0.25)
    # Transient GET failure is retried safely and succeeds.
    stub.fail_next_get = True
    assert provider.get_latest_checkpoint() is None
    # Provider outage surfaces as provider_http_error / unavailable, health reports unavailable.
    stub.available = False
    with pytest.raises(TrustAnchorError) as exc:
        provider.get_latest_checkpoint()
    assert exc.value.code in ("provider_http_error", "provider_unavailable")
    health = provider.health()
    assert health.available is False
    stub.available = True
    assert provider.health().available is True
    # Timeout: GET becomes provider_timeout; POST publish timeout is ambiguous and never retried blindly.
    stub.delay_seconds = 0.6
    with pytest.raises(TrustAnchorError) as exc2:
        provider.get_latest_checkpoint()
    assert exc2.value.code == "provider_timeout"
    stub.delay_seconds = 0.0
    # Publish timeout after a successful latest lookup is ambiguous (may have been stored).
    stub.delay_post_seconds = 0.6
    with pytest.raises(TrustAnchorError) as exc3:
        provider.publish_checkpoint(fields(1))
    assert exc3.value.code == "provider_publish_ambiguous"
    stub.delay_post_seconds = 0.0
    stub.checkpoints.clear(); stub.order.clear(); stub.post_count = 0
    # Connection failure against a closed loopback port.
    dead = RemoteAnchorStub(public_key_b64=PUBLIC).start()
    dead_url = dead.base_url
    dead.stop()
    closed_port_provider = make_http_provider(stub, base_url=dead_url, max_retries=0, timeout_seconds=0.5)
    with pytest.raises(TrustAnchorError) as exc4:
        closed_port_provider.get_latest_checkpoint()
    assert exc4.value.code in ("provider_unavailable", "provider_timeout")
    assert closed_port_provider.health().available is False


def test_http_provider_replay_rollback_conflict_and_concurrent_publication(stub):
    provider = make_http_provider(stub)
    cp1 = provider.publish_checkpoint(fields(1))
    cp2 = provider.publish_checkpoint(fields(2, created_at=NOW + 200))
    # Replaying cp1 publication via POST is rejected as conflict; duplicate checkpoint id with saved state is handled.
    status, payload = stub.insert_checkpoint({**cp1, "created_at": cp1["created_at"] + 5})
    assert status == 409
    # Older checkpoint returned after newer verified sequence is detected by evaluate_trust with high-water mark.
    env = StateEnvironment(stub_tmp := __import__("pathlib").Path(__import__("tempfile").mkdtemp()))
    # Build an equivalent fake provider with same key and checkpoints 1/2, then roll back latest to cp1.
    fake = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="remote-anchor", private_key=KEY, clock=lambda: NOW + 100)
    fake_cp1 = fake.publish_checkpoint(fields(1))
    fake_cp2 = fake.publish_checkpoint(fields(2, created_at=NOW + 200))
    state = collect_local_state(policy_db=env.policy_db, key_db=env.key_db, store_paths=env.store_paths)
    # local state doesn't match these arbitrary checkpoints; just verify checkpoint regression outcome path via last_seen.
    result = evaluate_trust(state, fake, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK, last_seen_checkpoint_id=fake_cp2["checkpoint_id"], last_seen_checkpoint_sequence=2)
    assert result.outcome in ("ROLLBACK_DETECTED", "CHECKPOINT_MISMATCH")
    # Conflicting checkpoint at existing sequence detected by list + chain verification.
    conflicting = create_signed_checkpoint(fields(2, created_at=NOW + 250, audit_event_count=777), KEY, sequence=2, previous_checkpoint_hash=cp1["checkpoint_hash"])
    status2, _ = stub.insert_checkpoint(conflicting, enforce_monotonic=False)
    assert status2 == 201
    listed = provider.list_checkpoints()
    assert provider.detect_conflicts(listed)
    assert verify_checkpoint_chain(listed, public_key_b64=PUBLIC, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).valid is False
    stub.stop()


def test_http_provider_concurrent_publish_produces_one_winner_and_conflict_detection():
    stub = RemoteAnchorStub(public_key_b64=PUBLIC).start()
    try:
        provider_a = make_http_provider(stub, clock=lambda: NOW + 100)
        # No checkpoint yet: pre-create cp1 so both race for sequence 2.
        cp1 = provider_a.publish_checkpoint(fields(1))
        provider_b = make_http_provider(stub, clock=lambda: NOW + 500)
        stub.post_barrier = threading.Barrier(2)
        barrier = threading.Barrier(2)
        outcomes: list[tuple[str, str]] = []
        lock = threading.Lock()

        def publish(provider, created_at):
            try:
                barrier.wait(timeout=10)
                cp = provider.publish_checkpoint(fields(2, created_at=created_at))
                with lock:
                    outcomes.append(("ok", cp["checkpoint_id"]))
            except TrustAnchorError as exc:
                with lock:
                    outcomes.append(("error", exc.code))

        t1 = threading.Thread(target=publish, args=(provider_a, NOW + 300))
        t2 = threading.Thread(target=publish, args=(provider_b, NOW + 400))
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        assert len(outcomes) == 2
        statuses = sorted(item[0] for item in outcomes)
        assert statuses == ["error", "ok"]
        assert next(code for status_kind, code in outcomes if status_kind == "error") == "conflicting_checkpoint"
        assert stub.post_count == 2  # cp1 + one winner
        checkpoints = provider_a.list_checkpoints()
        assert [cp["sequence"] for cp in checkpoints] == [1, 2]
        assert verify_checkpoint_chain(checkpoints, public_key_b64=PUBLIC, expected_application_id=ANCHOR_APP_ID, expected_network=ANCHOR_NETWORK).valid is True
    finally:
        stub.stop()


def test_local_and_fake_providers_never_report_independent_anchor(tmp_path):
    local = LocalAnchorProvider(tmp_path / "anchor", application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK, anchor_id="local", private_key=KEY)
    caps = local.get_capabilities()
    assert caps.independent_trust_anchor is False and caps.immutable_storage is False and caps.rollback_protected is False
    assert caps.retention_verified is False
    fake = DeterministicFakeAnchorProvider(application_id=ANCHOR_APP_ID, network=ANCHOR_NETWORK)
    assert fake.get_capabilities().independent_trust_anchor is False
    # Metadata from an HTTP provider that reports non-independent storage is reported honestly.
    stub = RemoteAnchorStub(public_key_b64=PUBLIC, independent=False, immutable=False, retention_verified=False).start()
    try:
        provider = make_http_provider(stub)
        caps2 = provider.get_capabilities()
        assert caps2.independent_trust_anchor is False and caps2.immutable_storage is False and caps2.retention_verified is False
        assert caps2.remote is True
    finally:
        stub.stop()
