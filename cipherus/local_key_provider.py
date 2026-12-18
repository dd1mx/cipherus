"""Encrypted local software key provider (development / controlled deployment).

Security level: **software-encrypted local software KMS**, not hardware-backed
and not an HSM. Private keys never leave this provider as bytes: callers only
receive an opaque :class:`KeyHandle`, the public key and detached signatures.

Storage design
--------------

* Each Ed25519 private key is stored in its own file under
  ``<directory>/keys/<key_id>.key.json``; metadata/public keys live in SQLite
  through :class:`~cipherus.key_store.KeyStore` (never private bytes).
* A provider-level random salt (``provider.json``) plus the operator-supplied
  passphrase is stretched with **scrypt** (n=2^15, r=8, p=1 by default) into a
  256-bit KEK. The passphrase is never stored; a keyed verifier allows explicit
  wrong-passphrase detection at unlock.
* Every key file is encrypted with **AES-256-GCM** using a unique random
  12-byte nonce. The canonical header (format, provider, key id, algorithm,
  public key, created_at) is authenticated as AAD, so metadata tampering fails
  decryption. The stored public key is re-derived from the decrypted private
  key on every signature.
* Files are written atomically and exclusively (no silent overwrite) with
  owner-only permissions where the OS enforces them (POSIX 0600/0700). On
  Windows, ACLs are **not** verified by this module (documented warning).
* There is no plaintext fallback: a missing/empty passphrase raises
  ``passphrase_required`` before any file is created or read.
* Exceptions contain only error codes and non-secret context (key IDs/paths);
  passphrases, KEKs and private key bytes are never logged or embedded.

Residual limitations: while signing, decrypted key material and the derived KEK
exist in process memory; a compromised host/process with access to the
passphrase source and key directory can sign. This provider does not provide
hardware isolation, attestation or resistance to a full-host compromise. Use a
real HSM/external KMS provider for production custody.
"""

from __future__ import annotations

import base64
import hmac
import hashlib
import json
import os
import re
import secrets
import stat
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .key_provider import (
    ALGORITHM_ED25519,
    KEY_ID_RE,
    MAX_SIGN_MESSAGE_BYTES,
    PROVIDER_ID_RE,
    PROVIDER_STATUS_AVAILABLE,
    PROVIDER_STATUS_CORRUPTED,
    PROVIDER_STATUS_MISSING,
    PROVIDER_TYPE_LOCAL_SOFTWARE,
    SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL,
    KeyHandle,
    KeyProvider,
    KeyProviderError,
    KeyStatus,
    ProviderCapabilities,
    PublicKey,
    Signature,
)

PROVIDER_META_FORMAT = "cipherus-local-kms-provider-v1"
KEY_FILE_FORMAT = "cipherus-local-key-v1"
CIPHER_NAME = "AES-256-GCM"
KDF_NAME = "scrypt"
DEFAULT_SCRYPT_N = 2 ** 15
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
KEK_LENGTH = 32
SALT_BYTES = 16
NONCE_BYTES = 12
PASSPHRASE_VERIFIER_CONTEXT = b"cipherus-local-kms-passphrase-check-v1"
AUDIT_WARNING = (
    "LOCAL SOFTWARE KMS: keys are encrypted on disk with scrypt+AES-256-GCM, but this is NOT an HSM "
    "and provides no hardware isolation, attestation or protection against a compromised host."
)

_POSIX_PERMISSION_ENFORCEMENT = os.name == "posix"


def _now() -> int:
    return int(time.time())


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: Any, *, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise KeyProviderError("key_file_corrupted", f"{field} must be a non-empty base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise KeyProviderError("key_file_corrupted", f"{field} is not valid base64") from exc


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, *, field: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise KeyProviderError("key_file_corrupted", f"{field} is not canonical base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise KeyProviderError("key_file_corrupted", f"{field} is not valid base64url") from exc
    if _b64url_encode(raw) != value:
        raise KeyProviderError("key_file_corrupted", f"{field} is not canonical base64url")
    return raw


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def validate_private_mode(mode: int, label: str = "key file") -> None:
    """Reject group/world-accessible POSIX modes for secret files/directories."""
    if mode & 0o077:
        raise KeyProviderError(
            "insecure_permissions",
            f"{label} permissions {oct(stat.S_IMODE(mode))} allow group/world access; expected owner-only (0600/0700)",
        )


def _ensure_private_directory(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    if _POSIX_PERMISSION_ENFORCEMENT:
        try:
            os.chmod(directory, 0o700)
        except OSError as exc:
            raise KeyProviderError("permission_error", f"cannot restrict directory permissions: {exc}") from exc
        validate_private_mode(stat.S_IMODE(directory.stat().st_mode), "key directory")


def _check_private_file(path: Path) -> None:
    if _POSIX_PERMISSION_ENFORCEMENT:
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError as exc:
            raise KeyProviderError("key_file_unreadable", f"cannot stat key file: {exc}") from exc
        validate_private_mode(mode, "key file")


def _atomic_create(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically create ``path`` with restrictive permissions; never overwrite."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(tmp), flags, mode)
    except OSError as exc:
        raise KeyProviderError("file_write_error", f"cannot create temporary key file: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if _POSIX_PERMISSION_ENFORCEMENT:
            os.chmod(tmp, mode)
            try:
                os.link(tmp, path)  # atomic; raises FileExistsError instead of overwriting
            except FileExistsError as exc:
                raise KeyProviderError("key_already_exists", f"key file already exists: {path.name}") from exc
            except OSError as exc:
                raise KeyProviderError("file_write_error", f"cannot persist key file: {exc}") from exc
            try:
                os.unlink(tmp)
            except OSError:
                pass
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        else:
            if path.exists():
                raise KeyProviderError("key_already_exists", f"key file already exists: {path.name}")
            try:
                os.rename(tmp, path)  # Windows refuses to replace an existing target
            except FileExistsError as exc:
                raise KeyProviderError("key_already_exists", f"key file already exists: {path.name}") from exc
            except OSError as exc:
                raise KeyProviderError("file_write_error", f"cannot persist key file: {exc}") from exc
            if path.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
    except BaseException:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise


class LocalKeyProvider(KeyProvider):
    """Encrypted local software KMS provider (NOT hardware-backed)."""

    def __init__(
        self,
        directory: str | Path,
        passphrase: str | bytes | bytearray | None = None,
        *,
        provider_id: str | None = None,
        scrypt_n: int = DEFAULT_SCRYPT_N,
        scrypt_r: int = DEFAULT_SCRYPT_R,
        scrypt_p: int = DEFAULT_SCRYPT_P,
        require_existing: bool = False,
    ):
        if passphrase is None:
            raise KeyProviderError("passphrase_required", "a KMS passphrase is required; plaintext key storage is not supported")
        if isinstance(passphrase, str):
            pass_bytes = passphrase.encode("utf-8")
        elif isinstance(passphrase, (bytes, bytearray)):
            pass_bytes = bytes(passphrase)
        else:
            raise KeyProviderError("passphrase_required", "passphrase must be a string or bytes")
        if not pass_bytes:
            raise KeyProviderError("passphrase_required", "a non-empty KMS passphrase is required")
        self._validate_kdf_params(scrypt_n, scrypt_r, scrypt_p)
        self.directory = Path(directory)
        self._keys_dir = self.directory / "keys"
        self._meta_path = self.directory / "provider.json"
        self._kek: bytes | None = None
        self._provider_type = PROVIDER_TYPE_LOCAL_SOFTWARE
        self._security_level = SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL
        self._capabilities = ProviderCapabilities(
            provider_type=self._provider_type,
            security_level=self._security_level,
            algorithms=(ALGORITHM_ED25519,),
            supports_generate=True,
            supports_sign=True,
            supports_delete=True,
            supports_export_public_key=True,
            encrypted_at_rest=True,
            hardware_backed=False,
            os_permission_enforcement=_POSIX_PERMISSION_ENFORCEMENT,
            kdf=f"{KDF_NAME}(n={scrypt_n},r={scrypt_r},p={scrypt_p})",
            cipher=CIPHER_NAME,
            description=(
                "Local software key provider: Ed25519 keys encrypted at rest with scrypt-derived KEK and "
                "AES-256-GCM in owner-only files outside SQLite. Software-only; NOT an HSM."
            ),
            warnings=(
                "NOT an HSM and not hardware-backed; no hardware isolation or attestation.",
                "Decrypted key material and KEK exist in process memory during signing.",
                "Windows ACLs are not verified by this module; restrict directory ACLs externally."
                if not _POSIX_PERMISSION_ENFORCEMENT
                else "POSIX owner-only permissions (0700 dir / 0600 files) are enforced.",
            ),
        )

        if self._meta_path.exists():
            self._load_existing_provider(pass_bytes, requested_provider_id=provider_id)
        else:
            if require_existing:
                raise KeyProviderError("provider_not_found", f"no local KMS provider found at {self.directory}")
            self._create_new_provider(pass_bytes, requested_provider_id=provider_id, n=scrypt_n, r=scrypt_r, p=scrypt_p)
        # Drop the raw passphrase bytes as soon as the KEK is derived/verified.
        if isinstance(pass_bytes, bytearray):
            pass_bytes[:] = b"\x00" * len(pass_bytes)

    # -- initialization ----------------------------------------------------

    @staticmethod
    def _validate_kdf_params(n: int, r: int, p: int) -> None:
        if type(n) is not int or n < 1024 or n > 2 ** 20 or (n & (n - 1)) != 0:
            raise KeyProviderError("invalid_kdf_parameters", "scrypt n must be a power of two in 1024..1048576")
        if type(r) is not int or not (1 <= r <= 32):
            raise KeyProviderError("invalid_kdf_parameters", "scrypt r must be in 1..32")
        if type(p) is not int or not (1 <= p <= 16):
            raise KeyProviderError("invalid_kdf_parameters", "scrypt p must be in 1..16")

    @staticmethod
    def _derive_kek(pass_bytes: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
        kdf = Scrypt(salt=salt, length=KEK_LENGTH, n=n, r=r, p=p)
        return kdf.derive(pass_bytes)

    @staticmethod
    def _verifier(kek: bytes) -> str:
        return hmac.new(kek, PASSPHRASE_VERIFIER_CONTEXT, hashlib.sha256).hexdigest()

    def _read_meta(self) -> dict[str, Any]:
        _check_private_file(self._meta_path)
        try:
            raw = self._meta_path.read_bytes()
        except OSError as exc:
            raise KeyProviderError("provider_metadata_unreadable", f"cannot read provider metadata: {exc}") from exc
        try:
            meta = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KeyProviderError("provider_metadata_corrupted", "provider metadata is not valid JSON") from exc
        if not isinstance(meta, dict) or meta.get("format") != PROVIDER_META_FORMAT:
            raise KeyProviderError("provider_metadata_corrupted", "provider metadata has an unsupported format")
        if meta.get("provider_type") != self._provider_type or meta.get("security_level") != self._security_level:
            raise KeyProviderError("provider_metadata_corrupted", "provider metadata type/security level is invalid")
        provider_id = meta.get("provider_id")
        if not isinstance(provider_id, str) or not PROVIDER_ID_RE.fullmatch(provider_id):
            raise KeyProviderError("provider_metadata_corrupted", "provider_id is malformed")
        kdf = meta.get("kdf")
        if not isinstance(kdf, dict) or kdf.get("name") != KDF_NAME:
            raise KeyProviderError("provider_metadata_corrupted", "provider KDF metadata is invalid")
        n, r, p = kdf.get("n"), kdf.get("r"), kdf.get("p")
        if type(n) is not int or type(r) is not int or type(p) is not int:
            raise KeyProviderError("provider_metadata_corrupted", "provider KDF parameters are invalid")
        self._validate_kdf_params(n, r, p)
        salt = _b64d(kdf.get("salt"), field="kdf.salt")
        if len(salt) != SALT_BYTES:
            raise KeyProviderError("provider_metadata_corrupted", "provider KDF salt has the wrong length")
        cipher = meta.get("cipher")
        if not isinstance(cipher, dict) or cipher.get("name") != CIPHER_NAME:
            raise KeyProviderError("provider_metadata_corrupted", "provider cipher metadata is invalid")
        verifier = meta.get("passphrase_verifier")
        if not isinstance(verifier, str) or len(verifier) != 64:
            raise KeyProviderError("provider_metadata_corrupted", "passphrase verifier is malformed")
        return meta

    def _load_existing_provider(self, pass_bytes: bytes, *, requested_provider_id: str | None) -> None:
        meta = self._read_meta()
        if requested_provider_id is not None and requested_provider_id != meta["provider_id"]:
            raise KeyProviderError("provider_id_mismatch", "requested provider_id does not match the existing key store")
        kdf = meta["kdf"]
        salt = _b64d(kdf["salt"], field="kdf.salt")
        kek = self._derive_kek(pass_bytes, salt, kdf["n"], kdf["r"], kdf["p"])
        if not hmac.compare_digest(self._verifier(kek), meta["passphrase_verifier"]):
            raise KeyProviderError("authentication_failed", "KMS passphrase is incorrect or provider metadata is corrupted")
        self._kek = kek
        self._provider_id = meta["provider_id"]
        self._capabilities = ProviderCapabilities(
            provider_type=self._provider_type,
            security_level=self._security_level,
            algorithms=(ALGORITHM_ED25519,),
            supports_generate=True,
            supports_sign=True,
            supports_delete=True,
            supports_export_public_key=True,
            encrypted_at_rest=True,
            hardware_backed=False,
            os_permission_enforcement=_POSIX_PERMISSION_ENFORCEMENT,
            kdf=f"{KDF_NAME}(n={kdf['n']},r={kdf['r']},p={kdf['p']})",
            cipher=CIPHER_NAME,
            description=(
                "Local software key provider: Ed25519 keys encrypted at rest with scrypt-derived KEK and "
                "AES-256-GCM in owner-only files outside SQLite. Software-only; NOT an HSM."
            ),
            warnings=(
                "NOT an HSM and not hardware-backed; no hardware isolation or attestation.",
                "Decrypted key material and KEK exist in process memory during signing.",
                "Windows ACLs are not verified by this module; restrict directory ACLs externally."
                if not _POSIX_PERMISSION_ENFORCEMENT
                else "POSIX owner-only permissions (0700 dir / 0600 files) are enforced.",
            ),
        )
        _ensure_private_directory(self._keys_dir)

    def _create_new_provider(self, pass_bytes: bytes, *, requested_provider_id: str | None, n: int, r: int, p: int) -> None:
        if requested_provider_id is not None and not PROVIDER_ID_RE.fullmatch(requested_provider_id):
            raise KeyProviderError("invalid_provider_id", "provider_id is malformed")
        _ensure_private_directory(self.directory)
        _ensure_private_directory(self._keys_dir)
        provider_id = requested_provider_id or f"local_{uuid.uuid4().hex[:16]}"
        salt = secrets.token_bytes(SALT_BYTES)
        kek = self._derive_kek(pass_bytes, salt, n, r, p)
        meta = {
            "format": PROVIDER_META_FORMAT,
            "provider_id": provider_id,
            "provider_type": self._provider_type,
            "security_level": self._security_level,
            "kdf": {"name": KDF_NAME, "n": n, "r": r, "p": p, "salt": _b64e(salt), "length": KEK_LENGTH},
            "cipher": {"name": CIPHER_NAME},
            "passphrase_verifier": self._verifier(kek),
            "created_at": _now(),
        }
        try:
            _atomic_create(self._meta_path, (_canonical_json(meta) + "\n").encode("utf-8"))
        except KeyProviderError as exc:
            if exc.code == "key_already_exists":
                # Lost a creation race: load the winner's metadata and verify the passphrase.
                self._load_existing_provider(pass_bytes, requested_provider_id=requested_provider_id)
                return
            raise
        self._kek = kek
        self._provider_id = provider_id

    # -- internal helpers --------------------------------------------------

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def _require_kek(self) -> bytes:
        if self._kek is None:
            raise KeyProviderError("provider_locked", "key provider is locked; re-open it with the passphrase")
        return self._kek

    def _resolve_key_id(self, key: KeyHandle | str) -> str:
        if isinstance(key, KeyHandle):
            if key.provider_id != self._provider_id:
                raise KeyProviderError("invalid_key_handle", "key handle belongs to a different provider")
            if key.algorithm != ALGORITHM_ED25519:
                raise KeyProviderError("invalid_key_handle", "key handle algorithm is not supported")
            key_id = key.key_id
        elif isinstance(key, str):
            key_id = key
        else:
            raise KeyProviderError("invalid_key_handle", "key handle must be a KeyHandle or key_id string")
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyProviderError("invalid_key_handle", "key_id is malformed")
        return key_id

    def _key_path(self, key_id: str) -> Path:
        return self._keys_dir / f"{key_id}.key.json"

    def _aad(self, header: Mapping[str, Any]) -> bytes:
        return _canonical_json(
            {
                "format": header["format"],
                "provider_id": header["provider_id"],
                "key_id": header["key_id"],
                "algorithm": header["algorithm"],
                "public_key": header["public_key"],
                "created_at": header["created_at"],
            }
        ).encode("utf-8")

    def _read_envelope(self, key_id: str) -> dict[str, Any]:
        path = self._key_path(key_id)
        if not path.exists():
            raise KeyProviderError("key_not_found", f"key material not found: {key_id}")
        _check_private_file(path)
        if path.is_dir():
            raise KeyProviderError("key_file_corrupted", f"key path is a directory: {key_id}")
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise KeyProviderError("key_file_unreadable", f"cannot read key file for {key_id}: {exc}") from exc
        if len(raw) == 0:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} is empty")
        if len(raw) > 64 * 1024:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} is unexpectedly large")
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} is not valid JSON") from exc
        if not isinstance(envelope, dict) or envelope.get("format") != KEY_FILE_FORMAT:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an unsupported format")
        if envelope.get("provider_id") != self._provider_id:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} belongs to another provider")
        if envelope.get("key_id") != key_id:
            raise KeyProviderError("key_file_corrupted", f"key file identity does not match {key_id}")
        if envelope.get("algorithm") != ALGORITHM_ED25519:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} uses an unsupported algorithm")
        if type(envelope.get("created_at")) is not int or envelope["created_at"] < 0:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an invalid timestamp")
        public_raw = _b64url_decode(envelope.get("public_key"), field="public_key")
        if len(public_raw) != 32:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an invalid public key")
        try:
            Ed25519PublicKey.from_public_bytes(public_raw)
        except ValueError as exc:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an invalid public key") from exc
        cipher = envelope.get("cipher")
        if not isinstance(cipher, dict) or cipher.get("name") != CIPHER_NAME:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an unsupported cipher")
        nonce = _b64d(cipher.get("nonce"), field="cipher.nonce")
        if len(nonce) != NONCE_BYTES:
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an invalid nonce")
        ciphertext = _b64d(cipher.get("ciphertext"), field="cipher.ciphertext")
        if len(ciphertext) != 32 + 16:  # Ed25519 seed + GCM tag
            raise KeyProviderError("key_file_corrupted", f"key file for {key_id} has an invalid ciphertext length")
        return envelope

    # -- KeyProvider interface --------------------------------------------

    def get_capabilities(self) -> ProviderCapabilities:
        return self._capabilities

    def generate_key(
        self,
        key_id: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> KeyHandle:
        # ``context`` is accepted for interface compatibility with external providers;
        # application metadata is stored in KeyStore, never in the provider envelope.
        if context is not None and not isinstance(context, Mapping):
            raise KeyProviderError("invalid_key_context", "key context must be a mapping or None")
        self._capabilities.require("supports_generate")
        kek = self._require_kek()
        identifier = f"key_{uuid.uuid4().hex}" if key_id is None else key_id
        if not isinstance(identifier, str) or not KEY_ID_RE.fullmatch(identifier):
            raise KeyProviderError("invalid_key_handle", "key_id is malformed")
        path = self._key_path(identifier)
        if path.exists():
            raise KeyProviderError("key_already_exists", f"key already exists: {identifier}")
        private = Ed25519PrivateKey.generate()
        raw_private = bytearray(private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        try:
            raw_public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            header = {
                "format": KEY_FILE_FORMAT,
                "provider_id": self._provider_id,
                "key_id": identifier,
                "algorithm": ALGORITHM_ED25519,
                "public_key": _b64url_encode(raw_public),
                "created_at": _now(),
            }
            nonce = secrets.token_bytes(NONCE_BYTES)
            ciphertext = AESGCM(kek).encrypt(nonce, bytes(raw_private), self._aad(header))
            envelope = dict(header)
            envelope["cipher"] = {
                "name": CIPHER_NAME,
                "nonce": _b64e(nonce),
                "ciphertext": _b64e(ciphertext),
            }
            _atomic_create(path, (_canonical_json(envelope) + "\n").encode("utf-8"), mode=0o600)
        finally:
            for index in range(len(raw_private)):
                raw_private[index] = 0
        return KeyHandle(
            key_id=identifier,
            provider_id=self._provider_id,
            provider_type=self._provider_type,
            security_level=self._security_level,
            algorithm=ALGORITHM_ED25519,
        )

    def get_public_key(self, key: KeyHandle | str) -> PublicKey:
        self._capabilities.require("supports_export_public_key")
        key_id = self._resolve_key_id(key)
        envelope = self._read_envelope(key_id)
        return PublicKey(
            key_id=key_id,
            provider_id=self._provider_id,
            algorithm=ALGORITHM_ED25519,
            public_key_b64=envelope["public_key"],
        )

    def _decrypt_private(self, key_id: str, expected_public_b64: str | None = None) -> tuple[bytearray, str]:
        kek = self._require_kek()
        envelope = self._read_envelope(key_id)
        if expected_public_b64 is not None and envelope["public_key"] != expected_public_b64:
            raise KeyProviderError("key_file_corrupted", f"stored public key does not match registry public key for {key_id}")
        cipher = envelope["cipher"]
        nonce = _b64d(cipher["nonce"], field="cipher.nonce")
        ciphertext = _b64d(cipher["ciphertext"], field="cipher.ciphertext")
        try:
            plaintext = AESGCM(kek).decrypt(nonce, ciphertext, self._aad(envelope))
        except (InvalidTag, ValueError) as exc:
            raise KeyProviderError("key_file_corrupted", f"encrypted key authentication failed for {key_id}") from exc
        raw_private = bytearray(plaintext)
        try:
            derived_public = Ed25519PrivateKey.from_private_bytes(bytes(raw_private)).public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        except Exception as exc:
            for index in range(len(raw_private)):
                raw_private[index] = 0
            raise KeyProviderError("key_file_corrupted", f"decrypted key material is invalid for {key_id}") from exc
        if _b64url_encode(derived_public) != envelope["public_key"]:
            for index in range(len(raw_private)):
                raw_private[index] = 0
            raise KeyProviderError("key_file_corrupted", f"public key consistency check failed for {key_id}")
        return raw_private, envelope["public_key"]

    def sign(self, key: KeyHandle | str, message: bytes) -> Signature:
        self._capabilities.require("supports_sign")
        key_id = self._resolve_key_id(key)
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise KeyProviderError("invalid_message", "message to sign must be bytes-like")
        message_bytes = bytes(message)
        if len(message_bytes) > MAX_SIGN_MESSAGE_BYTES:
            raise KeyProviderError("message_too_large", f"message exceeds {MAX_SIGN_MESSAGE_BYTES} bytes")
        raw_private, _ = self._decrypt_private(key_id)
        try:
            private = Ed25519PrivateKey.from_private_bytes(bytes(raw_private))
            signature = private.sign(message_bytes)
        finally:
            for index in range(len(raw_private)):
                raw_private[index] = 0
        return Signature(
            key_id=key_id,
            provider_id=self._provider_id,
            algorithm=ALGORITHM_ED25519,
            signature=signature,
        )

    def get_key_status(self, key: KeyHandle | str) -> KeyStatus:
        key_id = self._resolve_key_id(key)
        path = self._key_path(key_id)
        if not path.exists():
            return KeyStatus(key_id=key_id, provider_id=self._provider_id, status=PROVIDER_STATUS_MISSING, material_present=False, detail="key file not found")
        try:
            self._read_envelope(key_id)
        except KeyProviderError as exc:
            if exc.code == "key_not_found":
                return KeyStatus(key_id=key_id, provider_id=self._provider_id, status=PROVIDER_STATUS_MISSING, material_present=False, detail="key file not found")
            return KeyStatus(key_id=key_id, provider_id=self._provider_id, status=PROVIDER_STATUS_CORRUPTED, material_present=True, detail=exc.code)
        return KeyStatus(key_id=key_id, provider_id=self._provider_id, status=PROVIDER_STATUS_AVAILABLE, material_present=True)

    def delete_key(self, key: KeyHandle | str, *, confirm: bool = False) -> bool:
        self._capabilities.require("supports_delete")
        if confirm is not True:
            raise KeyProviderError("confirmation_required", "key material deletion requires explicit confirmation")
        key_id = self._resolve_key_id(key)
        path = self._key_path(key_id)
        if not path.exists():
            return False
        _check_private_file(path)
        try:
            path.unlink()
        except OSError as exc:
            raise KeyProviderError("file_delete_error", f"cannot delete key material for {key_id}: {exc}") from exc
        return True

    def list_key_ids(self) -> tuple[str, ...]:
        if not self._keys_dir.exists():
            return ()
        ids = []
        for path in sorted(self._keys_dir.glob("*.key.json")):
            name = path.name[: -len(".key.json")]
            if KEY_ID_RE.fullmatch(name):
                ids.append(name)
        return tuple(ids)

    def lock(self) -> None:
        """Forget the derived KEK (subsequent operations require re-opening with the passphrase)."""
        self._kek = None

    def close(self) -> None:
        self.lock()
