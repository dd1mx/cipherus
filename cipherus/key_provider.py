"""Key provider abstraction for CIPHERUS Key Management (Milestone 006).

Application components interact with key handles, public keys and signing
interfaces; the generic provider interface never returns private key bytes.
External KMS/HSM providers can implement :class:`KeyProvider` without changing
approval, policy or payment logic.

Security levels are explicit and must never be conflated:

* ``software_encrypted_local`` — local software provider with encrypted key
  files (this repository's :class:`~cipherus.local_key_provider.LocalKeyProvider`);
  **not** hardware-backed and not an HSM.
* ``external_kms`` / ``hsm`` — reserved for real future providers; no fake
  implementations are shipped.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping

ALGORITHM_ED25519 = "Ed25519"

PROVIDER_TYPE_LOCAL_SOFTWARE = "local_software"
PROVIDER_TYPE_EXTERNAL_KMS = "external_kms"
PROVIDER_TYPE_HSM = "hsm"

SECURITY_LEVEL_SOFTWARE_ENCRYPTED_LOCAL = "software_encrypted_local"
SECURITY_LEVEL_EXTERNAL_KMS = "external_kms"
SECURITY_LEVEL_HSM = "hsm"

KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")
PROVIDER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
MAX_SIGN_MESSAGE_BYTES = 1024 * 1024

# Organizational roles.
ROLE_TREASURY = "treasury"
ROLE_COMPLIANCE = "compliance"
ROLE_RISK = "risk"
ROLE_ISSUER = "issuer"
ROLE_ADMINISTRATOR = "administrator"
ROLE_AUDITOR = "auditor"
ORGANIZATIONAL_ROLES: tuple[str, ...] = (
    ROLE_TREASURY,
    ROLE_COMPLIANCE,
    ROLE_RISK,
    ROLE_ISSUER,
    ROLE_ADMINISTRATOR,
    ROLE_AUDITOR,
)
APPROVAL_ROLES = frozenset({ROLE_TREASURY, ROLE_COMPLIANCE, ROLE_RISK})

# Key lifecycle states (registry-owned).
STATUS_PENDING = "PENDING"
STATUS_ACTIVE = "ACTIVE"
STATUS_SUSPENDED = "SUSPENDED"
STATUS_REVOKED = "REVOKED"
STATUS_EXPIRED = "EXPIRED"
STATUS_RETIRED = "RETIRED"
KEY_STATUSES = (
    STATUS_PENDING,
    STATUS_ACTIVE,
    STATUS_SUSPENDED,
    STATUS_REVOKED,
    STATUS_EXPIRED,
    STATUS_RETIRED,
)

# Rotation state machine.
ROTATION_PENDING = "PENDING"
ROTATION_AUTHORIZED = "AUTHORIZED"
ROTATION_ACTIVE = "ACTIVE"
ROTATION_RETIRED = "RETIRED"
ROTATION_FAILED = "FAILED"
ROTATION_STATUSES = (
    ROTATION_PENDING,
    ROTATION_AUTHORIZED,
    ROTATION_ACTIVE,
    ROTATION_RETIRED,
    ROTATION_FAILED,
)

# Provider-level material availability status (distinct from registry lifecycle).
PROVIDER_STATUS_AVAILABLE = "AVAILABLE"
PROVIDER_STATUS_MISSING = "MISSING"
PROVIDER_STATUS_CORRUPTED = "CORRUPTED"

IDENTITY_STATUS_ACTIVE = "ACTIVE"
IDENTITY_STATUS_SUSPENDED = "SUSPENDED"
IDENTITY_STATUS_REVOKED = "REVOKED"
IDENTITY_STATUSES = (IDENTITY_STATUS_ACTIVE, IDENTITY_STATUS_SUSPENDED, IDENTITY_STATUS_REVOKED)

DEFAULT_KEY_PURPOSE = "approval"


class KeyManagementError(ValueError):
    """Structured key-management failure with a stable code (never contains secrets)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class KeyProviderError(KeyManagementError):
    """Explicit provider failure (missing key, auth failure, IO/permission error...)."""


class KeyStoreError(KeyManagementError):
    """Explicit metadata/registry/audit persistence failure."""


class UnsupportedCapabilityError(KeyProviderError):
    """Raised when a provider does not support a requested capability."""


@dataclass(frozen=True)
class ProviderCapabilities:
    provider_type: str
    security_level: str
    algorithms: tuple[str, ...] = (ALGORITHM_ED25519,)
    supports_generate: bool = True
    supports_sign: bool = True
    supports_delete: bool = True
    supports_export_public_key: bool = True
    encrypted_at_rest: bool = True
    hardware_backed: bool = False
    os_permission_enforcement: bool = False
    kdf: str | None = None
    cipher: str | None = None
    description: str = ""
    warnings: tuple[str, ...] = ()

    def require(self, capability: str) -> None:
        flag = getattr(self, capability, None)
        if flag is not True:
            raise UnsupportedCapabilityError(
                "unsupported_capability", f"provider does not support capability {capability!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_type": self.provider_type,
            "security_level": self.security_level,
            "algorithms": list(self.algorithms),
            "supports_generate": self.supports_generate,
            "supports_sign": self.supports_sign,
            "supports_delete": self.supports_delete,
            "supports_export_public_key": self.supports_export_public_key,
            "encrypted_at_rest": self.encrypted_at_rest,
            "hardware_backed": self.hardware_backed,
            "os_permission_enforcement": self.os_permission_enforcement,
            "kdf": self.kdf,
            "cipher": self.cipher,
            "description": self.description,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class KeyHandle:
    """Opaque reference to a key held by a specific provider (no key material)."""

    key_id: str
    provider_id: str
    provider_type: str
    security_level: str
    algorithm: str = ALGORITHM_ED25519

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not KEY_ID_RE.fullmatch(self.key_id):
            raise KeyProviderError("invalid_key_handle", "key_id in handle is malformed")
        if not isinstance(self.provider_id, str) or not PROVIDER_ID_RE.fullmatch(self.provider_id):
            raise KeyProviderError("invalid_key_handle", "provider_id in handle is malformed")

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "provider_id": self.provider_id,
            "provider_type": self.provider_type,
            "security_level": self.security_level,
            "algorithm": self.algorithm,
        }


@dataclass(frozen=True)
class PublicKey:
    """Public key export (public material only)."""

    key_id: str
    provider_id: str
    algorithm: str
    public_key_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "provider_id": self.provider_id,
            "algorithm": self.algorithm,
            "public_key_b64": self.public_key_b64,
        }


@dataclass(frozen=True)
class Signature:
    """Detached signature returned by a provider (never contains private keys)."""

    key_id: str
    provider_id: str
    algorithm: str
    signature: bytes = field(repr=False)
    signature_b64: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.signature, (bytes, bytearray)):
            raise KeyProviderError("invalid_signature", "signature must be bytes")
        if not self.signature_b64:
            import base64

            value = base64.urlsafe_b64encode(bytes(self.signature)).rstrip(b"=").decode("ascii")
            object.__setattr__(self, "signature", bytes(self.signature))
            object.__setattr__(self, "signature_b64", value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "provider_id": self.provider_id,
            "algorithm": self.algorithm,
            "signature_b64": self.signature_b64,
        }


@dataclass(frozen=True)
class KeyStatus:
    """Provider-reported availability of key material.

    This is distinct from the registry lifecycle state in ``key_store``: an
    external HSM provider might report material AVAILABLE while the registry has
    suspended or revoked the key. Authorization always uses the registry and
    also requires provider material availability.
    """

    key_id: str
    provider_id: str
    status: str  # AVAILABLE | MISSING | CORRUPTED
    material_present: bool
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "provider_id": self.provider_id,
            "status": self.status,
            "material_present": self.material_present,
            "detail": self.detail,
        }


class KeyProvider(ABC):
    """Abstract key provider. Private key material is never returned."""

    @property
    @abstractmethod
    def provider_id(self) -> str:  # pragma: no cover - interface
        ...

    @abstractmethod
    def get_capabilities(self) -> ProviderCapabilities:  # pragma: no cover - interface
        ...

    @abstractmethod
    def generate_key(
        self,
        key_id: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> KeyHandle:  # pragma: no cover - interface
        ...

    @abstractmethod
    def get_public_key(self, key: KeyHandle | str) -> PublicKey:  # pragma: no cover - interface
        ...

    @abstractmethod
    def sign(self, key: KeyHandle | str, message: bytes) -> Signature:  # pragma: no cover - interface
        ...

    @abstractmethod
    def get_key_status(self, key: KeyHandle | str) -> KeyStatus:  # pragma: no cover - interface
        ...

    @abstractmethod
    def delete_key(self, key: KeyHandle | str, *, confirm: bool = False) -> bool:  # pragma: no cover
        ...

    def close(self) -> None:  # pragma: no cover - optional hook
        return None

    def __enter__(self) -> "KeyProvider":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
