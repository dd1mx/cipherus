# CIPHERUS M010 — Hardware-Backed Key Management Feasibility Assessment

## 1. Bottom line

**No hardware-backed key provider is implemented or claimed in M010.** Existing KMS remains the encrypted local software provider (`local_software`, security level `software_encrypted_local`, `hardware_backed=false`). No fake HSM/TPM abstraction was added. The existing `KeyProvider` interface (`cipherus/key_provider.py`) is preserved and software KMS compatibility is unchanged.

Evidence and code: `cipherus/key_provider.py`, `cipherus/local_key_provider.py`, `cipherus/deployment_profile.py` (`validate_kms_config` rejects `hardware_backed=true`/`hsm`/`external_kms` claims because no such provider exists), `docs/SECURITY_AUDIT_M009.md`, `SECURITY.md`.

## 2. Options evaluated for this environment (Windows 11 + Python 3.10 + local WSL2)

| Option | Key generation | Non-exportability | Ed25519 signing | Access control | Rotation/audit | Recovery | Cost/platform | M010 assessment |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Windows TPM 2.0 via CNG Platform Crypto Provider / TBS | TPM-backed key generation possible via CNG (`NCryptCreatePersistedKey` with Microsoft Platform Crypto Provider) | Keys can be marked non-exportable; private operations stay in TPM for supported algorithms | **Main blocker:** Windows CNG/TBS generally does not expose Ed25519 signing (RSA/ECDSA/P-256 etc. are typical). CIPHERUS approvals/checkpoints/recovery use Ed25519. Using TPM would require an algorithm migration/dual-signature design and additional key-management changes, not a drop-in provider | Windows user/machine keys, TPM owner/auth, DPAPI/ACL-dependent | Rotation implementable; TPM event/CNG audit limited vs HSM | Recovery depends on backup/escrow design; non-exportable keys may be unrecoverable if TPM/hardware lost unless duplicate/escrow key is provisioned | Built into Windows, no per-key cost; implementation requires ctypes/CNG bindings and hardware test coverage | **Not implemented.** Feasible for RSA/ECDSA but not directly for existing Ed25519 `KeyProvider` without algorithm changes. No TPM-backed Ed25519 claim. |
| Windows DPAPI (`CryptProtectData`) | Generates/encrypts arbitrary key blobs protected to user/machine | Secret is decryptable by the same Windows user/machine context (not hardware non-exportable unless backed by TPM) | Ed25519 software signing after unprotect in process memory | Windows logon/user profile/ACL dependent; malware in same user context may decrypt | No native key-version/audit workflow; app-level rotation/audit needed | Recoverable with DPAPI master keys/roaming profile; machine-bound by default | Built into Windows, free | **Not implemented / not hardware-backed.** DPAPI improves at-rest protection over plain files perhaps, but does not provide hardware non-exportability, HSM access control or Ed25519 hardware signing; cannot be claimed as HSM. |
| PKCS#11 HSM (USB/network/appliance) | CKA_GENERATE_KEY_PAIR on token | CKA_EXTRACTABLE=false / CKA_SENSITIVE=true when token supports Ed25519 | Many HSMs support Ed25519 via `CKM_EDDSA`; depends on vendor/token | Token PIN, per-key CKA attributes, partition ACLs | Key lifecycle/audit depends on device; app-level registry stays | Requires backup device/key-wrap/escrow or threshold; loss of token can lose keys | Hardware cost; no PKCS#11 library/HSM present in this environment; Python bindings (e.g. python-pkcs11) not installed | **Feasible future path, not available/tested here.** No fake software PKCS#11 stub will be labelled hardware. |
| Remote signing service / remote HSM | Service-generated keys | Key material stays in remote service | Ed25519 if service supports; otherwise algorithm change | mTLS/token/IAM, per-key policy/quorum, audit logs | Service-side rotation/audit plus CIPHERUS registry | Service backup/escrow/threshold | Recurring cost; network dependency; needs credentials/service. None available | **Not implemented/deployed.** `HttpTrustAnchorProvider` accepts a signer object boundary; production should integrate a controlled remote signer, but M010 uses a local seed file for test/controlled deployment only. |
| Cloud KMS (AWS KMS, Azure Key Vault, GCP KMS) | Managed key generation | Non-exportable managed keys (HSM-backed tiers depending on provider) | Ed25519 support varies by provider/region/tier; often requires asymmetric key spec support/verification (e.g. AWS KMS Ed25519 support depends on current regional availability; Azure/GCP Ed25519 support varies). Must be verified, not assumed | IAM/policy, key policies, grants, audit logs | Managed rotation/versioning/audit | Provider-managed durability/backup; multi-region depends on tier | Paid + credentials/account; none available and no spend authorized | **Not implemented/deployed.** Requires provider account, verified Ed25519 capability, network/credential handling, and real integration tests. |

Additional candidate not specific to signing: using a smart card/Windows Hello/TPM-backed certificate for Ed25519 is not a standard supported CNG path; no claim is made.

## 3. Why no hardware provider was implemented in M010

1. No PKCS#11 HSM/device, remote signing service, cloud KMS account/credentials, or TPM-backed Ed25519 signing path was available and verified in this environment.
2. The existing CIPHERUS key scheme is Ed25519; Windows CNG/DPAPI do not directly provide a hardware-backed Ed25519 `KeyProvider` without changing algorithms or writing complex native bindings and hardware tests.
3. Implementing a software wrapper and calling it "TPM/HSM/hardware-backed" would be a false security claim. The task explicitly forbids fake HSM abstractions.
4. Cost/authorization: cloud KMS/HSM infrastructure is paid and not authorized.
5. M010 deployment validation therefore fails closed on hardware-backed claims: `kms.hardware_backed: true`, `provider_type: hsm` or `security_level: hsm` raise `hardware_kms_not_implemented`. Deployment reports show `kms_security_level: software_encrypted_local` and `hardware_backed: false`.

## 4. Provider interface requirements for a real future implementation

A real provider must implement `cipherus.key_provider.KeyProvider` without changing approval/payment logic:

- `provider_id` and `ProviderCapabilities` with explicit `provider_type` (`hsm`, `external_kms`, etc.), `security_level`, algorithm support (currently Ed25519), `hardware_backed=true` only when genuinely enforced, `encrypted_at_rest`, `os_permission_enforcement`, warnings/notes.
- `generate_key(key_id, context)` → `KeyHandle` (opaque; no private key bytes); enforce non-exportable/sensitive attributes on the device/service where supported.
- `get_public_key(handle_or_id)` → `PublicKey` with base64url raw Ed25519 public key.
- `sign(handle_or_id, message)` → `Signature` (raw Ed25519, ≤1 MiB message limit); private key never leaves the hardware/service; device/service errors mapped to `KeyProviderError`/`UnsupportedCapabilityError` with structured codes and no secrets.
- `get_key_status(handle_or_id)` → `KeyStatus` (material present/available/corrupted/missing); must distinguish provider material availability from registry lifecycle.
- `delete_key(handle, confirm=True)` → bool; honour device policies; registry revocation/suspension remains authoritative in CIPHERUS KMS registry.
- Optional `close()`, context-manager support.
- Integration points to verify with the existing `KeyManagementService`: registry provider metadata (`ensure_provider`), `KeyStore` integrity journaling, audit chain, managed approval signing, rotation/revocation/suspension/expiry, recovery administrator signing (if authorized), checkpoint anchor signing (separate signer boundary), and backup/restore (key material excluded from ordinary DB backups; protected key backup/escrow procedure must be explicit).
- Tests required before any hardware claim: real device/service integration (not mocks) with generation, non-exportability check, signing verification, access denial, rotation, revocation/suspension, loss/recovery drill, audit verification, concurrent access, timeout/outage behavior, and explicit marking of credential-gated tests skipped only when infrastructure is genuinely unavailable.

## 5. Current practical recommendation

- Keep local software KMS explicitly labelled `software_encrypted_local`, `hardware_backed=false`, with encrypted key files and owner-only file permissions; do not call it an HSM.
- For a next hardware step on this Windows host, the most realistic options are:
  1. **Remote signing service or cloud KMS with verified Ed25519 support** (paid/credentials required) behind `KeyProvider` + separate signer for the trust anchor; or
  2. **PKCS#11 USB/network HSM with Ed25519 support** (hardware purchase + vendor library), implemented with real-device integration tests; or
  3. If staying inside Windows CNG/TPM, evaluate a migration to a TPM-supported algorithm (e.g. ECDSA P-256) across approvals/checkpoints/recovery and implement CNG Platform Crypto Provider with hardware-backed tests. This is a significant cryptographic/protocol change and must be designed/tested explicitly, not faked behind the current Ed25519 interface.
- No production-ready or hardware-backed security claim is made for M010.
