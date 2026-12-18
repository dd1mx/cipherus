from __future__ import annotations

import base64
import json
import sqlite3

import pytest

from cipherus import cli
from cipherus.key_management import KeyManagementService
from cipherus.key_provider import (
    ALGORITHM_ED25519,
    PROVIDER_TYPE_LOCAL_SOFTWARE,
    SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL,
    KeyHandle,
    KeyProvider,
    KeyProviderError,
    KeyStatus,
    ProviderCapabilities,
    PublicKey,
    UnsupportedCapabilityError,
)
from cipherus.key_revocation import revoke_key
from cipherus.local_key_provider import KEY_FILE_FORMAT, LocalKeyProvider
from key_fixtures import ALT_PASSPHRASE, NOW, TEST_PASSPHRASE, make_provider, provision_approver, setup_team


def raw_private(provider: LocalKeyProvider, key_id: str) -> bytes:
    # Test-only access to the private provider helper to prove the bytes are not leaked elsewhere.
    private_bytes, _public = provider._decrypt_private(key_id)
    return bytes(private_bytes)


def test_private_key_never_appears_in_sqlite_envelopes_or_audit(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    treasury_key = env["treasury"]["key"]["key_id"]
    raw = raw_private(provider, treasury_key)
    assert len(raw) == 32
    # Run a signing operation and a revocation so audit/status history have entries.
    service.sign_with_key(treasury_key, b"payload", required_role="treasury", now=NOW + 1)
    revoke_key(service, "admin-primary", treasury_key, reason="test", now=NOW + 2)
    db_bytes = (tmp_path / "kms.sqlite3").read_bytes()
    db_text = db_bytes.decode("latin-1", errors="ignore")
    assert raw not in db_bytes
    assert raw.hex() not in db_text
    assert base64.b64encode(raw).decode("ascii") not in db_text
    assert base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") not in db_text
    assert TEST_PASSPHRASE.encode() not in db_bytes
    envelope_path = tmp_path / "kms-keys" / "keys" / f"{treasury_key}.key.json"
    envelope_bytes = envelope_path.read_bytes()
    assert raw not in envelope_bytes and raw.hex().encode() not in envelope_bytes
    assert TEST_PASSPHRASE.encode() not in envelope_bytes
    envelope = json.loads(envelope_bytes.decode("utf-8"))
    assert envelope["format"] == KEY_FILE_FORMAT
    assert raw not in base64.b64decode(envelope["cipher"]["ciphertext"])
    provider_meta = (tmp_path / "kms-keys" / "provider.json").read_bytes()
    assert raw not in provider_meta and TEST_PASSPHRASE.encode() not in provider_meta
    # Key file directory contains only provider metadata and per-key encrypted envelopes.
    all_files = sorted(p.name for p in (tmp_path / "kms-keys").rglob("*") if p.is_file())
    assert all(name in ("provider.json",) or name.endswith(".key.json") for name in all_files)


def test_sqlite_schema_contains_no_secret_columns(tmp_path):
    env = setup_team(tmp_path)
    conn = sqlite3.connect(str(tmp_path / "kms.sqlite3"))
    try:
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        forbidden = {"private_key", "private", "secret", "passphrase", "password", "kek", "seed", "ciphertext", "secret_key"}
        for table in ("keys", "identities", "role_assignments", "key_providers", "key_rotations", "key_status_history", "key_audit_events"):
            assert table in tables
            columns = {row[1].lower() for row in conn.execute(f"PRAGMA table_info({table})")}
            assert not (columns & forbidden), (table, columns & forbidden)
    finally:
        conn.close()
    # Provider metadata in SQLite only describes provider type/security level/capabilities.
    provider_row = env["store"].get_provider(env["provider"].provider_id)
    serialized = json.dumps(provider_row)
    assert "private" not in serialized.lower() and TEST_PASSPHRASE not in serialized
    assert provider_row["security_level"] == SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL
    assert provider_row["capabilities"]["hardware_backed"] is False


def test_public_api_objects_and_results_never_expose_private_material(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    treasury_key = env["treasury"]["key"]["key_id"]
    raw = raw_private(provider, treasury_key)
    raw_b64url = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sign_result = service.sign_with_key(treasury_key, b"hello", required_role="treasury", now=NOW + 1)
    outputs = [
        env["admin"]["key"],
        env["treasury"]["key"],
        service.handle_for(treasury_key).to_dict(),
        provider.get_public_key(treasury_key).to_dict(),
        service.key_status(treasury_key, now=NOW + 2),
        service.describe_key(treasury_key, now=NOW + 2),
        service.list_keys_view(now=NOW + 2),
        sign_result.to_dict(),
        service.get_audit_events(),
        store.list_identities(),
        store.list_role_assignments(),
        store.list_rotations(),
    ]
    serialized = json.dumps(outputs, default=str)
    assert TEST_PASSPHRASE not in serialized
    assert raw_b64url not in serialized
    assert raw.hex() not in serialized
    assert "private_key" not in serialized.lower()
    assert "ciphertext" not in serialized.lower()
    # No public method on the provider/service suggests returning private material.
    for obj in (provider, service, store):
        for name in dir(obj):
            if name.startswith("_"):
                continue
            lowered = name.lower()
            assert not any(word in lowered for word in ("private_key", "export_secret", "get_secret", "get_passphrase", "raw_key"))
    # Signature object carries only the detached signature, never a private key.
    signature = sign_result.signature
    assert set(signature.to_dict()) == {"key_id", "provider_id", "algorithm", "signature_b64"}
    assert len(signature.signature) == 64
    for obj in (
        KeyHandle(key_id="key_public_api", provider_id=provider.provider_id, provider_type=PROVIDER_TYPE_LOCAL_SOFTWARE, security_level=SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL),
        PublicKey(key_id="key_public_api", provider_id=provider.provider_id, algorithm=ALGORITHM_ED25519, public_key_b64="A" * 43),
        KeyStatus(key_id="key_public_api", provider_id=provider.provider_id, status="AVAILABLE", material_present=True),
    ):
        assert "private" not in json.dumps(obj.to_dict()).lower()


def test_exceptions_never_contain_passphrase_private_key_or_ciphertext(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    handle = provider.generate_key(key_id="key_exc_1")
    raw = raw_private(provider, handle.key_id)
    captured: list[str] = []
    with pytest.raises(KeyProviderError) as exc:
        make_provider(directory, passphrase=ALT_PASSPHRASE)
    captured.append(f"{exc.value!r} {exc.value} {exc.value.args}")
    assert exc.value.code == "authentication_failed"
    # Corrupt ciphertext / metadata / handle errors.
    path = directory / "keys" / "key_exc_1.key.json"
    original = path.read_text(encoding="utf-8")
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    captured.append(f"{exc.value!r} {exc.value} {exc.value.args}")
    assert exc.value.code == "key_file_corrupted"
    path.write_text(original, encoding="utf-8")
    for bad in ("../escape", "", 123):
        with pytest.raises(KeyProviderError) as exc:
            provider.sign(bad, b"x")  # type: ignore[arg-type]
        captured.append(f"{exc.value!r} {exc.value} {exc.value.args}")
    with pytest.raises(KeyProviderError) as exc:
        provider.delete_key(handle)
    captured.append(f"{exc.value!r} {exc.value} {exc.value.args}")
    provider.close()
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    captured.append(f"{exc.value!r} {exc.value} {exc.value.args}")
    assert exc.value.code == "provider_locked"
    # None of the exception representations contain the passphrase, alternate passphrase or key bytes.
    joined = "\n".join(captured)
    assert TEST_PASSPHRASE not in joined and ALT_PASSPHRASE not in joined
    assert raw.hex() not in joined
    assert base64.b64encode(raw).decode("ascii") not in joined


def test_locked_or_closed_provider_fails_closed_through_service(tmp_path):
    env = setup_team(tmp_path)
    service, store, provider = env["service"], env["store"], env["provider"]
    key_id = env["treasury"]["key"]["key_id"]
    provider.close()
    with pytest.raises(KeyProviderError) as exc:
        service.sign_with_key(key_id, b"x", required_role="treasury", now=NOW + 1)
    assert exc.value.code == "provider_locked"
    failed = store.get_audit_events(event_type="SIGN_FAILED")
    assert failed[-1]["reason_code"] == "provider_locked" and failed[-1]["key_id"] == key_id
    assert not store.get_audit_events(event_type="SIGN_SUCCEEDED")
    # Service-level read views still work from metadata, but authorization requires signing material.
    status = service.key_status(key_id, now=NOW + 1)
    assert status["provider_status"]["status"] == "AVAILABLE"  # envelope metadata is readable; signing still fails closed
    assert status["authorized_for_new_signatures"] is True  # registry view; sign_with_key enforces provider lock
    with pytest.raises(KeyProviderError) as exc:
        provision_approver(service, "new-identity", "risk", now=NOW + 2)
    assert exc.value.code == "provider_locked"


def test_plaintext_artifact_is_never_accepted_as_a_key_envelope(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    handle = provider.generate_key(key_id="key_plain_1")
    raw = raw_private(provider, handle.key_id)
    path = directory / "keys" / "key_plain_1.key.json"
    fake = {
        "format": KEY_FILE_FORMAT,
        "provider_id": provider.provider_id,
        "key_id": "key_plain_1",
        "algorithm": "Ed25519",
        "public_key": provider.get_public_key(handle).public_key_b64,
        "created_at": 1,
        "private_key": base64.b64encode(raw).decode("ascii"),
    }
    path.write_text(json.dumps(fake), encoding="utf-8")
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "key_file_corrupted"
    assert provider.get_key_status(handle).status == "CORRUPTED"


def test_cli_help_and_keys_commands_never_offer_passphrase_arguments():
    parser = cli.build_parser()
    help_text = parser.format_help()
    assert "--passphrase" not in help_text
    assert "--password" not in help_text
    # Locate the keys subparser programmatically and inspect option strings.
    keys_parser = None
    for action in parser._actions:
        if hasattr(action, "choices") and isinstance(action.choices, dict) and "keys" in action.choices:
            keys_parser = action.choices["keys"]
            break
    assert keys_parser is not None
    option_strings: list[str] = []
    for action in keys_parser._actions:
        option_strings.extend(action.option_strings)
        if hasattr(action, "choices") and isinstance(action.choices, dict):
            for sub in action.choices.values():
                for sub_action in sub._actions:
                    option_strings.extend(sub_action.option_strings)
    assert not any("passphrase" in opt or "password" in opt for opt in option_strings)
    assert "--private-key" not in option_strings
    # Passing an unsupported passphrase argument is rejected by argparse rather than accepted.
    with pytest.raises(SystemExit):
        cli.main(["keys", "generate", "--identity", "alice", "--actor", "admin", "--passphrase", "secret"])


class _FakeProvider(KeyProvider):
    def __init__(self, capabilities: ProviderCapabilities):
        self._capabilities = capabilities

    @property
    def provider_id(self) -> str:
        return "fake-provider-1"

    def get_capabilities(self) -> ProviderCapabilities:
        return self._capabilities

    def generate_key(self, key_id=None, *, context=None):
        raise AssertionError("generate_key must not be called when capability is unsupported")

    def get_public_key(self, key):
        raise AssertionError("not implemented")

    def sign(self, key, message):
        raise AssertionError("not implemented")

    def get_key_status(self, key):
        return KeyStatus(key_id="x", provider_id="fake-provider-1", status="MISSING", material_present=False)

    def delete_key(self, key, *, confirm=False):
        return False


def test_service_rejects_inconsistent_provider_capabilities_and_fails_explicitly_on_unsupported(tmp_path):
    from cipherus.key_store import KeyStore

    inconsistent = ProviderCapabilities(
        provider_type="local_software", security_level="software_encrypted_local", hardware_backed=True
    )
    with pytest.raises(Exception) as exc:
        KeyManagementService(KeyStore(tmp_path / "a.sqlite3"), _FakeProvider(inconsistent))
    assert getattr(exc.value, "code", None) == "invalid_provider"
    with pytest.raises(TypeError):
        KeyManagementService(KeyStore(tmp_path / "b.sqlite3"), object())  # type: ignore[arg-type]

    no_generate = ProviderCapabilities(
        provider_type="hsm", security_level="hsm", hardware_backed=True, supports_generate=False, encrypted_at_rest=True, algorithms=(ALGORITHM_ED25519,)
    )
    # Hardware flags are metadata only: no HSM implementation is shipped, and unsupported capabilities fail explicitly.
    service = KeyManagementService(KeyStore(tmp_path / "c.sqlite3"), _FakeProvider(no_generate))
    with pytest.raises(UnsupportedCapabilityError) as exc:
        service.bootstrap_administrator("admin-x", "Admin X", now=NOW)
    assert exc.value.code == "unsupported_capability"


def test_local_provider_metadata_explicitly_denies_hardware_backing(tmp_path):
    provider = make_provider(tmp_path / "keys")
    caps = provider.get_capabilities()
    assert caps.hardware_backed is False
    assert caps.security_level == SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL
    assert caps.provider_type == PROVIDER_TYPE_LOCAL_SOFTWARE
    assert any("NOT an HSM" in warning for warning in caps.warnings)
    meta = json.loads((tmp_path / "keys" / "provider.json").read_text(encoding="utf-8"))
    assert meta["provider_type"] == "local_software" and meta["security_level"] == "software_encrypted_local"
    assert "hardware" not in json.dumps(meta).lower().replace("software_encrypted_local", "")
