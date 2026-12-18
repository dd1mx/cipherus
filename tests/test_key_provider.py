from __future__ import annotations

import base64
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cipherus.key_provider import (
    ALGORITHM_ED25519,
    PROVIDER_STATUS_AVAILABLE,
    PROVIDER_STATUS_CORRUPTED,
    PROVIDER_STATUS_MISSING,
    PROVIDER_TYPE_LOCAL_SOFTWARE,
    SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL,
    KeyHandle,
    KeyProviderError,
    UnsupportedCapabilityError,
)
from cipherus.local_key_provider import (
    CIPHER_NAME,
    KDF_NAME,
    KEY_FILE_FORMAT,
    PROVIDER_META_FORMAT,
    LocalKeyProvider,
    validate_private_mode,
)
from key_fixtures import ALT_PASSPHRASE, TEST_PASSPHRASE, make_provider


def raw_public(public_key_b64: str) -> bytes:
    return base64.urlsafe_b64decode(public_key_b64 + "=" * (-len(public_key_b64) % 4))


def verify(public_key_b64: str, message: bytes, signature: bytes) -> None:
    Ed25519PublicKey.from_public_bytes(raw_public(public_key_b64)).verify(signature, message)


def test_provider_capabilities_and_metadata(tmp_path):
    provider = make_provider(tmp_path / "keys", provider_id="local-test-1")
    caps = provider.get_capabilities()
    assert provider.provider_id == "local-test-1"
    assert caps.provider_type == PROVIDER_TYPE_LOCAL_SOFTWARE
    assert caps.security_level == SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL
    assert caps.hardware_backed is False
    assert caps.encrypted_at_rest is True
    assert caps.supports_generate and caps.supports_sign and caps.supports_delete and caps.supports_export_public_key
    assert caps.algorithms == (ALGORITHM_ED25519,)
    assert caps.kdf.startswith("scrypt(n=4096,r=8,p=1)") and caps.cipher == CIPHER_NAME
    assert any("NOT an HSM" in warning for warning in caps.warnings)
    assert "NOT an HSM" in caps.description
    assert caps.os_permission_enforcement == (os.name == "posix")
    as_dict = caps.to_dict()
    json.dumps(as_dict)
    assert as_dict["hardware_backed"] is False and as_dict["security_level"] == "software_encrypted_local"
    caps.require("supports_generate")
    with pytest.raises(UnsupportedCapabilityError) as exc:
        caps.require("supports_attestation")
    assert exc.value.code == "unsupported_capability"

    meta = json.loads((tmp_path / "keys" / "provider.json").read_text(encoding="utf-8"))
    assert meta["format"] == PROVIDER_META_FORMAT
    assert meta["provider_id"] == "local-test-1"
    assert meta["provider_type"] == "local_software" and meta["security_level"] == "software_encrypted_local"
    assert meta["kdf"]["name"] == KDF_NAME and meta["cipher"]["name"] == CIPHER_NAME
    text = (tmp_path / "keys" / "provider.json").read_text(encoding="utf-8")
    assert TEST_PASSPHRASE not in text
    assert "private" not in text.lower()
    assert len(meta["passphrase_verifier"]) == 64


def test_generate_public_key_sign_and_verify(tmp_path):
    provider = make_provider(tmp_path / "keys")
    handle = provider.generate_key(key_id="key_provider_test_1", context={"identity_id": "alice", "purpose": "approval"})
    assert isinstance(handle, KeyHandle)
    assert handle.key_id == "key_provider_test_1"
    assert handle.provider_id == provider.provider_id
    assert handle.provider_type == "local_software" and handle.security_level == "software_encrypted_local"
    public = provider.get_public_key(handle)
    assert public.key_id == handle.key_id and public.provider_id == provider.provider_id
    assert public.algorithm == "Ed25519"
    assert len(raw_public(public.public_key_b64)) == 32
    # Accepts key_id string as well as a validated handle.
    assert provider.get_public_key(handle.key_id) == public

    message = b"approval-signing-bytes"
    signature = provider.sign(handle, message)
    assert signature.key_id == handle.key_id and signature.provider_id == provider.provider_id
    assert signature.algorithm == "Ed25519"
    assert len(signature.signature) == 64
    assert len(signature.signature_b64) == 86
    verify(public.public_key_b64, message, signature.signature)
    with pytest.raises(InvalidSignature):
        verify(public.public_key_b64, message + b"x", signature.signature)
    # Signatures are deterministic for Ed25519 and identical across calls.
    assert provider.sign(handle, message).signature == signature.signature
    # No private key material appears in public provider objects.
    for obj in (handle, public, signature, provider.get_capabilities()):
        payload = json.dumps(obj.to_dict(), default=str)
        assert "private" not in payload.lower()
        assert TEST_PASSPHRASE not in payload
    assert not hasattr(provider, "export_private_key")
    assert not hasattr(public, "private_key")


def test_keys_persist_across_provider_restart(tmp_path):
    directory = tmp_path / "keys"
    first = make_provider(directory)
    handle = first.generate_key(key_id="key_persist_1")
    public = first.get_public_key(handle)
    message = b"persisted message"
    signature = first.sign(handle, message)
    provider_id = first.provider_id
    first.close()
    # Locked/closed provider refuses to sign until re-opened.
    with pytest.raises(KeyProviderError) as exc:
        first.sign(handle, message)
    assert exc.value.code == "provider_locked"

    reopened = make_provider(directory)
    assert reopened.provider_id == provider_id
    assert reopened.get_public_key(handle) == public
    assert reopened.sign(handle, message).signature == signature.signature
    assert "key_persist_1" in reopened.list_key_ids()
    verify(public.public_key_b64, message, signature.signature)
    # Re-opening with a wrong passphrase fails explicitly and does not create a new provider.
    with pytest.raises(KeyProviderError) as exc:
        make_provider(directory, passphrase=ALT_PASSPHRASE)
    assert exc.value.code == "authentication_failed"
    assert ALT_PASSPHRASE not in exc.value.message and TEST_PASSPHRASE not in exc.value.message
    # Explicit provider_id must match the stored one.
    with pytest.raises(KeyProviderError) as exc:
        make_provider(directory, provider_id="local-other-id")
    assert exc.value.code == "provider_id_mismatch"


def test_passphrase_is_required_and_there_is_no_plaintext_fallback(tmp_path):
    directory = tmp_path / "never-created"
    for passphrase in (None, "", b""):
        with pytest.raises(KeyProviderError) as exc:
            LocalKeyProvider(directory, passphrase, scrypt_n=4096)
        assert exc.value.code == "passphrase_required"
        assert not directory.exists()
    with pytest.raises(KeyProviderError) as exc:
        LocalKeyProvider(tmp_path / "x", 12345)  # type: ignore[arg-type]
    assert exc.value.code == "passphrase_required"


def test_key_files_are_encrypted_with_unique_nonces_and_no_private_plaintext(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    first = provider.generate_key(key_id="key_enc_1")
    second = provider.generate_key(key_id="key_enc_2")
    files = sorted((directory / "keys").glob("*.key.json"))
    assert len(files) == 2
    envelopes = []
    for path in files:
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        raw = path.read_text(encoding="utf-8")
        assert TEST_PASSPHRASE not in raw
        envelope = json.loads(raw)
        assert envelope["format"] == KEY_FILE_FORMAT
        assert envelope["cipher"]["name"] == CIPHER_NAME
        assert len(base64.b64decode(envelope["cipher"]["nonce"])) == 12
        ciphertext = base64.b64decode(envelope["cipher"]["ciphertext"])
        assert len(ciphertext) == 32 + 16
        # Public key is metadata (not secret); private seed must not appear in clear.
        assert raw_public(envelope["public_key"]).hex() not in raw
        # The ciphertext must not contain the 32-byte seed in plaintext.
        public_raw = raw_public(envelope["public_key"])
        assert public_raw not in ciphertext
        envelopes.append(envelope)
    assert envelopes[0]["cipher"]["nonce"] != envelopes[1]["cipher"]["nonce"]
    assert envelopes[0]["cipher"]["ciphertext"] != envelopes[1]["cipher"]["ciphertext"]
    if os.name == "posix":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE((directory / "keys").stat().st_mode) == 0o700
        assert stat.S_IMODE((directory / "provider.json").stat().st_mode) == 0o600
    # Both keys sign independently with their own key material.
    assert provider.sign(first, b"m").signature != provider.sign(second, b"m").signature
    assert first.key_id != second.key_id


def test_tampered_or_corrupted_key_file_is_rejected(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    handle = provider.generate_key(key_id="key_tamper_1")
    path = directory / "keys" / "key_tamper_1.key.json"
    original = json.loads(path.read_text(encoding="utf-8"))

    def restore():
        path.write_text(json.dumps(original), encoding="utf-8")

    # Tampered ciphertext/tag -> authentication failure, no plaintext leakage.
    tampered = json.loads(json.dumps(original))
    ct = bytearray(base64.b64decode(tampered["cipher"]["ciphertext"]))
    ct[0] ^= 0x01
    tampered["cipher"]["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "key_file_corrupted"
    restore()

    # Tampered AAD metadata (created_at) also fails GCM authentication.
    tampered = json.loads(json.dumps(original))
    tampered["created_at"] = original["created_at"] + 1
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "key_file_corrupted"
    restore()

    # Replacing the stored public key with another valid key fails closed.
    other = make_provider(tmp_path / "other-keys")
    other_pub = other.get_public_key(other.generate_key())
    tampered = json.loads(json.dumps(original))
    tampered["public_key"] = other_pub.public_key_b64
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "key_file_corrupted"
    restore()

    # Non-JSON / empty / wrong format / wrong provider / wrong key id / bad nonce length.
    for content, code in (
        ("", "key_file_corrupted"),
        ("{not json", "key_file_corrupted"),
        (json.dumps([]), "key_file_corrupted"),
        (json.dumps({**original, "format": "other"}), "key_file_corrupted"),
        (json.dumps({**original, "provider_id": "local_other"}), "key_file_corrupted"),
        (json.dumps({**original, "key_id": "key_other"}), "key_file_corrupted"),
        (json.dumps({**original, "algorithm": "RSA"}), "key_file_corrupted"),
        (json.dumps({**original, "cipher": {**original["cipher"], "nonce": "AAAA"}}), "key_file_corrupted"),
        (json.dumps({**original, "cipher": {**original["cipher"], "name": "none"}}), "key_file_corrupted"),
        (json.dumps({**original, "created_at": "now"}), "key_file_corrupted"),
    ):
        path.write_text(content, encoding="utf-8")
        with pytest.raises(KeyProviderError) as exc:
            provider.sign(handle, b"x")
        assert exc.value.code == code, content[:60]
    restore()
    assert provider.sign(handle, b"x").key_id == handle.key_id

    # get_key_status distinguishes available / corrupted / missing.
    assert provider.get_key_status(handle).status == PROVIDER_STATUS_AVAILABLE
    path.write_text("{broken", encoding="utf-8")
    corrupted = provider.get_key_status(handle)
    assert corrupted.status == PROVIDER_STATUS_CORRUPTED and corrupted.material_present is True
    path.unlink()
    missing = provider.get_key_status(handle)
    assert missing.status == PROVIDER_STATUS_MISSING and missing.material_present is False
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "key_not_found"
    with pytest.raises(KeyProviderError) as exc:
        provider.get_public_key(handle)
    assert exc.value.code == "key_not_found"


def test_invalid_handles_messages_and_duplicate_generation(tmp_path):
    provider = make_provider(tmp_path / "keys")
    handle = provider.generate_key(key_id="key_handle_1")
    other = make_provider(tmp_path / "other")
    other_handle = other.generate_key(key_id="key_handle_2")
    for bad in ("../escape", "", "a", "key with spaces", "key_handle_1\n", 123, None):
        with pytest.raises(KeyProviderError) as exc:
            provider.sign(bad, b"x")  # type: ignore[arg-type]
        assert exc.value.code == "invalid_key_handle", bad
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(other_handle, b"x")
    assert exc.value.code == "invalid_key_handle"
    with pytest.raises(KeyProviderError) as exc:
        KeyHandle(key_id="../x", provider_id=provider.provider_id, provider_type="local_software", security_level="software_encrypted_local")
    assert exc.value.code == "invalid_key_handle"
    with pytest.raises(KeyProviderError) as exc:
        KeyHandle(key_id="key_ok", provider_id="bad provider", provider_type="local_software", security_level="software_encrypted_local")
    assert exc.value.code == "invalid_key_handle"
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, "not bytes")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_message"
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x" * (1024 * 1024 + 1))
    assert exc.value.code == "message_too_large"
    with pytest.raises(KeyProviderError) as exc:
        provider.generate_key(key_id="key_handle_1")
    assert exc.value.code == "key_already_exists"
    with pytest.raises(KeyProviderError) as exc:
        provider.generate_key(key_id="../escape")
    assert exc.value.code == "invalid_key_handle"
    with pytest.raises(KeyProviderError) as exc:
        provider.generate_key(context="not mapping")  # type: ignore[arg-type]
    assert exc.value.code == "invalid_key_context"
    # Existing key file is not overwritten by a failed duplicate generation.
    public_before = provider.get_public_key(handle)
    with pytest.raises(KeyProviderError):
        provider.generate_key(key_id="key_handle_1")
    assert provider.get_public_key(handle) == public_before


def test_delete_key_requires_confirmation_and_removes_material(tmp_path):
    provider = make_provider(tmp_path / "keys")
    handle = provider.generate_key(key_id="key_delete_1")
    assert provider.get_key_status(handle).material_present is True
    with pytest.raises(KeyProviderError) as exc:
        provider.delete_key(handle)
    assert exc.value.code == "confirmation_required"
    assert provider.get_key_status(handle).material_present is True
    assert provider.delete_key(handle, confirm=True) is True
    assert provider.get_key_status(handle).status == PROVIDER_STATUS_MISSING
    assert provider.delete_key(handle, confirm=True) is False
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "key_not_found"
    with pytest.raises(KeyProviderError) as exc:
        provider.get_public_key(handle)
    assert exc.value.code == "key_not_found"


def test_provider_initialization_validation_and_corrupt_metadata(tmp_path):
    with pytest.raises(KeyProviderError) as exc:
        make_provider(tmp_path / "missing", require_existing=True)
    assert exc.value.code == "provider_not_found"
    for n, r, p in ((1000, 8, 1), (4096, 0, 1), (4096, 8, 0), (4096, 33, 1), (4096, 8, 17), (True, 8, 1)):
        with pytest.raises(KeyProviderError) as exc:
            LocalKeyProvider(tmp_path / "bad-kdf", TEST_PASSPHRASE, scrypt_n=n, scrypt_r=r, scrypt_p=p)  # type: ignore[arg-type]
        assert exc.value.code == "invalid_kdf_parameters"
    with pytest.raises(KeyProviderError) as exc:
        make_provider(tmp_path / "bad-id", provider_id="../bad")
    assert exc.value.code == "invalid_provider_id"

    directory = tmp_path / "meta-corrupt"
    make_provider(directory)
    meta_path = directory / "provider.json"
    original = json.loads(meta_path.read_text(encoding="utf-8"))
    for mutate, code in (
        (lambda m: m.update({"format": "other"}), "provider_metadata_corrupted"),
        (lambda m: m.update({"provider_type": "hsm"}), "provider_metadata_corrupted"),
        (lambda m: m.update({"provider_id": "../bad"}), "provider_metadata_corrupted"),
        (lambda m: m["kdf"].update({"n": 1000}), "invalid_kdf_parameters"),
        (lambda m: m["kdf"].update({"salt": "AAAA"}), "provider_metadata_corrupted"),
        (lambda m: m.update({"passphrase_verifier": "short"}), "provider_metadata_corrupted"),
    ):
        broken = json.loads(json.dumps(original))
        mutate(broken)
        meta_path.write_text(json.dumps(broken), encoding="utf-8")
        with pytest.raises(KeyProviderError) as exc:
            make_provider(directory)
        assert exc.value.code == code
    meta_path.write_text("{bad", encoding="utf-8")
    with pytest.raises(KeyProviderError) as exc:
        make_provider(directory)
    assert exc.value.code == "provider_metadata_corrupted"


def test_permission_mode_validation_helpers():
    validate_private_mode(0o600, "key file")
    validate_private_mode(0o400, "key file")
    validate_private_mode(0o700, "key directory")
    for mode in (0o644, 0o640, 0o604, 0o660, 0o755, 0o777):
        with pytest.raises(KeyProviderError) as exc:
            validate_private_mode(mode, "test")
        assert exc.value.code == "insecure_permissions"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode enforcement only")
def test_posix_insecure_permissions_are_rejected_on_read(tmp_path):
    directory = tmp_path / "keys"
    provider = make_provider(directory)
    handle = provider.generate_key(key_id="key_perm_1")
    path = directory / "keys" / "key_perm_1.key.json"
    os.chmod(path, 0o644)
    with pytest.raises(KeyProviderError) as exc:
        provider.sign(handle, b"x")
    assert exc.value.code == "insecure_permissions"
    os.chmod(path, 0o600)
    assert provider.sign(handle, b"x").key_id == handle.key_id


def test_concurrent_key_generation_and_signing(tmp_path):
    provider = make_provider(tmp_path / "keys")
    directory = tmp_path / "keys"

    def generate(_index: int):
        worker = make_provider(directory)
        try:
            handle = worker.generate_key(key_id="key_race_same")
            return ("ok", handle.key_id)
        except KeyProviderError as exc:
            return ("error", exc.code)
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(generate, range(6)))
    assert [result[0] for result in results].count("ok") == 1
    assert {code for status, code in results if status == "error"} == {"key_already_exists"}

    handle = provider.generate_key(key_id="key_concurrent_sign")

    def sign(_index: int):
        return provider.sign(handle, b"concurrent message").signature_b64

    with ThreadPoolExecutor(max_workers=6) as pool:
        signatures = list(pool.map(sign, range(12)))
    assert len(set(signatures)) == 1
    assert len(signatures[0]) == 86
