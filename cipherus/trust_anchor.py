"""External trust-anchor evaluation and local state collection (Milestone 008).

Compares local CIPHERUS security state (KMS audit chain, active treasury policy,
record-integrity journal heads) with the latest signed checkpoint from a
``TrustAnchorProvider``. Outcomes are explicit and fail closed:

* ``TRUSTED`` — local state is consistent with the trusted checkpoint (it may
  contain additional not-yet-checkpointed events; a new checkpoint is advised).
* ``STALE_LOCAL_STATE`` — only financial record journals are behind the
  checkpoint while audit/policy high-water marks match.
* ``ROLLBACK_DETECTED`` — audit chain and/or treasury policy high-water mark is
  older than the trusted checkpoint.
* ``CHECKPOINT_MISMATCH`` — local history diverges at/after the checkpoint
  (audit head/history mismatch, policy hash mismatch, journal head/history
  mismatch, wrong application/network or unanchored local journal store).
* ``ANCHOR_UNAVAILABLE`` — no checkpoint can be obtained from the configured
  provider.
* ``VERIFICATION_FAILED`` — the checkpoint itself failed format/hash/signature
  verification or the provider state is corrupted.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .record_integrity import ZERO_HASH, journal_hash_at_seq, journal_head
from .trust_anchor_provider import TrustAnchorError, TrustAnchorProvider
from .trust_checkpoint import checkpoint_summary

OUTCOME_TRUSTED = "TRUSTED"
OUTCOME_STALE_LOCAL_STATE = "STALE_LOCAL_STATE"
OUTCOME_CHECKPOINT_MISMATCH = "CHECKPOINT_MISMATCH"
OUTCOME_ROLLBACK_DETECTED = "ROLLBACK_DETECTED"
OUTCOME_ANCHOR_UNAVAILABLE = "ANCHOR_UNAVAILABLE"
OUTCOME_VERIFICATION_FAILED = "VERIFICATION_FAILED"

OUTCOMES = (
    OUTCOME_TRUSTED,
    OUTCOME_STALE_LOCAL_STATE,
    OUTCOME_CHECKPOINT_MISMATCH,
    OUTCOME_ROLLBACK_DETECTED,
    OUTCOME_ANCHOR_UNAVAILABLE,
    OUTCOME_VERIFICATION_FAILED,
)


@dataclass(frozen=True)
class TrustEvaluation:
    outcome: str
    valid: bool
    message: str
    errors: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    checkpoint_id: str | None = None
    checkpoint_sequence: int | None = None
    checkpoint_hash: str | None = None
    checkpoint: dict[str, Any] | None = None
    local_state: dict[str, Any] = field(default_factory=dict)
    uncheckpointed: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, include_checkpoint: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "outcome": self.outcome,
            "valid": self.valid,
            "message": self.message,
            "errors": [dict(error) for error in self.errors],
            "checkpoint_id": self.checkpoint_id,
            "checkpoint_sequence": self.checkpoint_sequence,
            "checkpoint_hash": self.checkpoint_hash,
            "local_state": dict(self.local_state),
            "uncheckpointed": dict(self.uncheckpointed),
        }
        if include_checkpoint and self.checkpoint is not None:
            data["checkpoint"] = checkpoint_summary(self.checkpoint)
        return data


@dataclass
class LocalPrefixResolver:
    """Reads historical prefix hashes from local stores for checkpoint comparison."""

    store_paths: Mapping[str, Path]
    key_db_path: Path | None = None

    def _connect(self, path: Path) -> sqlite3.Connection | None:
        if not path.exists():
            return None
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10.0)
            conn.row_factory = sqlite3.Row
            return conn
        except sqlite3.Error:
            return None

    def audit_hash_at(self, count: int) -> str | None:
        if count == 0:
            return ZERO_HASH
        if self.key_db_path is None:
            return None
        conn = self._connect(self.key_db_path)
        if conn is None:
            return None
        try:
            row = conn.execute("SELECT event_hash FROM key_audit_events WHERE seq = ?", (count,)).fetchone()
            return str(row[0]) if row is not None else None
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def journal_hash_at(self, store: str, seq: int) -> str | None:
        if seq == 0:
            return ZERO_HASH
        path = self.store_paths.get(store)
        if path is None:
            return None
        conn = self._connect(Path(path))
        if conn is None:
            return None
        try:
            return journal_hash_at_seq(conn, seq)
        finally:
            conn.close()


@dataclass(frozen=True)
class LocalStateSnapshot:
    audit_event_count: int
    audit_head_hash: str
    treasury_policy_id: str | None
    treasury_policy_version: int | None
    treasury_policy_hash: str | None
    journal_heads: dict[str, dict[str, Any]]
    resolver: LocalPrefixResolver | None = field(default=None, compare=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_event_count": self.audit_event_count,
            "audit_head_hash": self.audit_head_hash,
            "treasury_policy_id": self.treasury_policy_id,
            "treasury_policy_version": self.treasury_policy_version,
            "treasury_policy_hash": self.treasury_policy_hash,
            "journal_heads": {key: dict(value) for key, value in sorted(self.journal_heads.items())},
        }


def _normalize_store_paths(store_paths: Mapping[str, str | Path] | None) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for name, path in (store_paths or {}).items():
        if not isinstance(name, str) or not name:
            raise ValueError("store names must be non-empty strings")
        result[name] = Path(path)
    return result


def collect_local_state(
    *,
    policy_db: str | Path | None = None,
    key_db: str | Path | None = None,
    store_paths: Mapping[str, str | Path] | None = None,
    policy_id: str = "cipherus-treasury",
) -> LocalStateSnapshot:
    """Collect local high-water marks and journal heads.

    Missing files/tables are represented as zero counts, which will be detected
    as rollback/staleness when compared with a trusted checkpoint. Corruption
    raises an exception so callers fail closed.
    """
    from .key_store import KeyStore
    from .policy_store import PolicyStore

    paths = _normalize_store_paths(store_paths)
    key_path = Path(key_db) if key_db is not None else None
    if policy_db is not None:
        policy_path = Path(policy_db)
        # Merge policy DB under the conventional "policy" key unless explicitly provided.
        paths.setdefault("policy", policy_path)
        if "policy" in paths and paths["policy"] != policy_path:
            # Explicit store mapping wins; policy_db is still used for active policy metadata.
            pass
    else:
        policy_path = paths.get("policy")

    from .security_runtime import internal_trusted_context

    audit_count = 0
    audit_head = ZERO_HASH
    if key_path is not None and key_path.exists():
        with internal_trusted_context():
            key_store = KeyStore(key_path)
        checkpoint = key_store.audit_checkpoint()
        audit_count = int(checkpoint["event_count"])
        audit_head = str(checkpoint["head_hash"])

    policy_id_value: str | None = None
    policy_version_value: int | None = None
    policy_hash_value: str | None = None
    if policy_path is not None and policy_path.exists():
        with internal_trusted_context():
            policy_store = PolicyStore(policy_path)
        try:
            active = policy_store.get_active_policy(policy_id)
        except Exception as exc:  # PolicyError("policy_not_found") means no policy yet
            if getattr(exc, "code", None) != "policy_not_found":
                raise
        else:
            policy_id_value = active.policy_id
            policy_version_value = active.version
            policy_hash_value = active.policy_hash

    heads: dict[str, dict[str, Any]] = {}
    for store_name, path in sorted(paths.items()):
        if not path.exists():
            heads[store_name] = {"count": 0, "head_hash": ZERO_HASH}
            continue
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10.0)
        try:
            heads[store_name] = journal_head(conn)
        finally:
            conn.close()
    resolver = LocalPrefixResolver(store_paths=paths, key_db_path=key_path)
    snapshot = LocalStateSnapshot(
        audit_event_count=audit_count,
        audit_head_hash=audit_head,
        treasury_policy_id=policy_id_value,
        treasury_policy_version=policy_version_value,
        treasury_policy_hash=policy_hash_value,
        journal_heads=heads,
        resolver=resolver,
    )
    # Light structural validation of the collected values.
    if type(audit_count) is not int or audit_count < 0:
        raise ValueError("audit event count is invalid")
    if len(audit_head) != 64:
        raise ValueError("audit head hash is invalid")
    return snapshot


def checkpoint_fields_from_state(snapshot: LocalStateSnapshot, *, created_at: int, application_id: str, network: str) -> dict[str, Any]:
    return {
        "application_id": application_id,
        "network": network,
        "created_at": created_at,
        "audit_event_count": snapshot.audit_event_count,
        "audit_head_hash": snapshot.audit_head_hash,
        "treasury_policy_id": snapshot.treasury_policy_id,
        "treasury_policy_version": snapshot.treasury_policy_version,
        "treasury_policy_hash": snapshot.treasury_policy_hash,
        "journal_heads": {key: {"count": int(value["count"]), "head_hash": str(value["head_hash"])} for key, value in snapshot.journal_heads.items()},
    }


def evaluate_trust(
    snapshot: LocalStateSnapshot,
    provider: TrustAnchorProvider | None,
    *,
    expected_application_id: str = "cipherus",
    expected_network: str = "zcash-testnet",
    public_key_b64: str | None = None,
    last_seen_checkpoint_id: str | None = None,
    last_seen_checkpoint_sequence: int | None = None,
) -> TrustEvaluation:
    """Compare local state to the latest trusted checkpoint from ``provider``.

    ``last_seen_checkpoint_id``/``last_seen_checkpoint_sequence`` are optional
    locally remembered high-water marks (for example from the recovery state
    store). They detect a latest pointer that was replaced with an older
    checkpoint when the latest sequence goes backwards or the checkpoint at
    the same sequence was replaced by a different one.
    """
    local = snapshot.to_dict()
    if provider is None:
        return TrustEvaluation(
            OUTCOME_ANCHOR_UNAVAILABLE, False, "no trust anchor provider is configured", local_state=local
        )
    try:
        checkpoint = provider.get_latest_checkpoint()
    except TrustAnchorError as exc:
        outcome = OUTCOME_VERIFICATION_FAILED if exc.code in ("anchor_corrupted",) else OUTCOME_ANCHOR_UNAVAILABLE
        return TrustEvaluation(outcome, False, f"trust anchor unavailable: {exc.code}: {exc.message}", errors=({"code": exc.code, "message": exc.message},), local_state=local)
    except Exception as exc:  # noqa: BLE001 - anchor failures must fail closed
        return TrustEvaluation(OUTCOME_ANCHOR_UNAVAILABLE, False, f"trust anchor unavailable: {type(exc).__name__}", errors=({"code": "anchor_unavailable", "message": type(exc).__name__},), local_state=local)
    if checkpoint is None:
        return TrustEvaluation(OUTCOME_ANCHOR_UNAVAILABLE, False, "no trusted checkpoint exists yet", local_state=local)
    verification = provider.verify_checkpoint(
        checkpoint,
        public_key_b64=public_key_b64,
        expected_application_id=expected_application_id,
        expected_network=expected_network,
    )
    if not verification.valid:
        outcome = (
            OUTCOME_CHECKPOINT_MISMATCH
            if verification.code in ("wrong_application_id", "wrong_network")
            else OUTCOME_VERIFICATION_FAILED
        )
        return TrustEvaluation(
            outcome, False, f"checkpoint verification failed: {verification.code}: {verification.message}",
            errors=verification.errors or ({"code": verification.code, "message": verification.message},),
            checkpoint_id=verification.checkpoint_id, checkpoint=dict(checkpoint), local_state=local,
        )
    errors: list[dict[str, Any]] = []
    mismatch = False
    rollback = False
    stale = False
    cp_id = checkpoint["checkpoint_id"]
    cp_seq = checkpoint["sequence"]
    cp_hash = checkpoint["checkpoint_hash"]

    # 0. Compare against the locally remembered latest checkpoint, if any.
    if last_seen_checkpoint_sequence is not None:
        if type(last_seen_checkpoint_sequence) is not int or last_seen_checkpoint_sequence < 1:
            return TrustEvaluation(
                OUTCOME_VERIFICATION_FAILED, False, "last_seen_checkpoint_sequence is invalid", local_state=local
            )
        if cp_seq < last_seen_checkpoint_sequence:
            rollback = True
            errors.append({"code": "checkpoint_regression", "message": f"presented checkpoint sequence {cp_seq} is older than the last trusted sequence {last_seen_checkpoint_sequence}"})
        elif cp_seq == last_seen_checkpoint_sequence and last_seen_checkpoint_id is not None and cp_id != last_seen_checkpoint_id:
            mismatch = True
            errors.append({"code": "checkpoint_replaced", "message": "checkpoint at the last trusted sequence was replaced by a different checkpoint id"})

    # 1. KMS audit chain high-water mark and prefix history.
    cp_audit_count = checkpoint["audit_event_count"]
    cp_audit_head = checkpoint["audit_head_hash"]
    if snapshot.audit_event_count < cp_audit_count:
        rollback = True
        errors.append({"code": "audit_rollback", "message": f"local audit has {snapshot.audit_event_count} events, checkpoint has {cp_audit_count}"})
    elif cp_audit_count > 0:
        if snapshot.audit_event_count == cp_audit_count:
            if snapshot.audit_head_hash != cp_audit_head:
                mismatch = True
                errors.append({"code": "audit_head_mismatch", "message": "local audit head differs from checkpoint at the same event count"})
        else:
            prefix = snapshot.resolver.audit_hash_at(cp_audit_count) if snapshot.resolver is not None else None
            if prefix is None or prefix != cp_audit_head:
                mismatch = True
                errors.append({"code": "audit_history_mismatch", "message": "local audit history at the checkpointed count does not match the trusted checkpoint"})

    # 2. Treasury policy high-water mark.
    cp_policy_version = checkpoint.get("treasury_policy_version")
    cp_policy_id = checkpoint.get("treasury_policy_id")
    cp_policy_hash = checkpoint.get("treasury_policy_hash")
    if cp_policy_version is not None:
        if snapshot.treasury_policy_id != cp_policy_id:
            mismatch = True
            errors.append({"code": "policy_id_mismatch", "message": "local active treasury policy id differs from checkpoint"})
        elif snapshot.treasury_policy_version is None or snapshot.treasury_policy_version < cp_policy_version:
            rollback = True
            errors.append({"code": "policy_rollback", "message": f"local policy version {snapshot.treasury_policy_version} is older than checkpoint version {cp_policy_version}"})
        elif snapshot.treasury_policy_version == cp_policy_version and snapshot.treasury_policy_hash != cp_policy_hash:
            mismatch = True
            errors.append({"code": "policy_hash_mismatch", "message": "local active policy hash differs from checkpoint at the same version"})

    # 3. Record integrity journal heads per store.
    uncheckpointed: dict[str, Any] = {}
    cp_heads = checkpoint.get("journal_heads", {})
    for store_name, cp_head in sorted(cp_heads.items()):
        local_head = snapshot.journal_heads.get(store_name)
        if local_head is None:
            local_count, local_hash = 0, ZERO_HASH
        else:
            local_count, local_hash = int(local_head.get("count", 0)), str(local_head.get("head_hash", ZERO_HASH))
        cp_count = int(cp_head["count"])
        cp_hash_head = cp_head["head_hash"]
        if local_count < cp_count:
            stale = True
            errors.append({"code": "journal_stale", "store": store_name, "message": f"local {store_name} journal has {local_count} entries, checkpoint has {cp_count}"})
        elif local_count == cp_count:
            if local_hash != cp_hash_head:
                mismatch = True
                errors.append({"code": "journal_head_mismatch", "store": store_name, "message": f"local {store_name} journal head differs from checkpoint at the same count"})
        else:
            prefix = snapshot.resolver.journal_hash_at(store_name, cp_count) if snapshot.resolver is not None else None
            if prefix is None or prefix != cp_hash_head:
                mismatch = True
                errors.append({"code": "journal_history_mismatch", "store": store_name, "message": f"local {store_name} journal history at the checkpointed count does not match the checkpoint"})
            else:
                uncheckpointed[store_name] = {"count": local_count - cp_count, "head_hash": local_hash}
    for store_name, local_head in sorted(snapshot.journal_heads.items()):
        if store_name in cp_heads:
            continue
        if int(local_head.get("count", 0)) > 0:
            mismatch = True
            errors.append({"code": "unanchored_journal_store", "store": store_name, "message": f"local journal store {store_name!r} has entries not covered by the trusted checkpoint"})
    if snapshot.audit_event_count > cp_audit_count:
        uncheckpointed["audit_events"] = snapshot.audit_event_count - cp_audit_count
    if cp_policy_version is not None and snapshot.treasury_policy_version is not None and snapshot.treasury_policy_version > cp_policy_version:
        uncheckpointed["policy_versions"] = snapshot.treasury_policy_version - cp_policy_version

    # 4. Live record integrity against their integrity journals. A business row modified
    # in place (even without changing journal heads) must fail closed here.
    if snapshot.resolver is not None:
        existing_paths = {name: path for name, path in snapshot.resolver.store_paths.items() if Path(path).exists()}
        key_path = snapshot.resolver.key_db_path
        key_exists = key_path is not None and Path(key_path).exists()
        if existing_paths or key_exists:
            try:
                record_report = verify_local_records(existing_paths, key_db=key_path if key_exists else None)
            except Exception as exc:  # noqa: BLE001 - integrity failure must fail closed
                mismatch = True
                errors.append({"code": "record_integrity_failure", "message": f"local record verification failed: {type(exc).__name__}"})
            else:
                if not record_report["valid"]:
                    mismatch = True
                    first = record_report["errors"][0] if record_report["errors"] else {"code": "record_integrity_failure"}
                    errors.append({
                        "code": "record_integrity_failure",
                        "message": "local financial record integrity verification failed",
                        "detail": first.get("code"),
                        "store": first.get("store"),
                    })

    if mismatch:
        outcome, message = OUTCOME_CHECKPOINT_MISMATCH, "local security state diverges from the trusted checkpoint"
    elif rollback:
        outcome, message = OUTCOME_ROLLBACK_DETECTED, "local security state is older than the trusted checkpoint (rollback detected)"
    elif stale:
        outcome, message = OUTCOME_STALE_LOCAL_STATE, "local financial record journals are behind the trusted checkpoint"
    else:
        outcome = OUTCOME_TRUSTED
        message = "local state is consistent with the latest trusted checkpoint"
        if uncheckpointed:
            message += " (new local events are not yet checkpointed; create a new checkpoint)"
    return TrustEvaluation(
        outcome=outcome,
        valid=outcome == OUTCOME_TRUSTED,
        message=message,
        errors=tuple(errors),
        checkpoint_id=cp_id,
        checkpoint_sequence=cp_seq,
        checkpoint_hash=cp_hash,
        checkpoint=dict(checkpoint),
        local_state=local,
        uncheckpointed=uncheckpointed,
    )


def create_checkpoint_from_local_state(
    provider: TrustAnchorProvider,
    snapshot: LocalStateSnapshot,
    *,
    created_at: int,
    application_id: str = "cipherus",
    network: str = "zcash-testnet",
) -> dict[str, Any]:
    """Publish the next checkpoint for the current local state via ``provider``."""
    fields = checkpoint_fields_from_state(snapshot, created_at=created_at, application_id=application_id, network=network)
    return provider.publish_checkpoint(fields)


def verify_local_records(store_paths: Mapping[str, str | Path], *, key_db: str | Path | None = None) -> dict[str, Any]:
    """Verify record integrity journals for all configured stores (+ KMS audit/schema if supplied)."""
    from .fraud_store import FraudStore
    from .invoice_store import InvoiceStore
    from .key_store import KeyStore
    from .payments import PaymentStore
    from .policy_store import PolicyStore

    reports: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    valid = True
    for store_name, raw_path in sorted(store_paths.items()):
        path = Path(raw_path)
        if not path.exists():
            valid = False
            errors.append({"code": "missing_store", "store": store_name, "message": f"{store_name} database does not exist"})
            reports[store_name] = {"valid": False, "errors": [{"code": "missing_store"}]}
            continue
        try:
            from .security_runtime import internal_trusted_context as _itc
            if store_name == "policy" or store_name.startswith("policy"):
                with _itc():
                    report = PolicyStore(path).verify_integrity().to_dict()
            elif store_name == "payments":
                with _itc():
                    report = PaymentStore(path).verify_integrity().to_dict()
            elif store_name == "invoice":
                with _itc():
                    report = InvoiceStore(path).verify_integrity().to_dict()
            elif store_name == "fraud":
                with _itc():
                    report = FraudStore(path).verify_integrity().to_dict()
            elif store_name == "keys":
                with _itc():
                    report = KeyStore(path).verify_integrity().to_dict()
            else:
                raise ValueError(f"unknown store kind {store_name!r}")
        except Exception as exc:  # noqa: BLE001 - verification failures are reported, never silently repaired
            valid = False
            code = getattr(exc, "code", type(exc).__name__)
            message = getattr(exc, "message", str(exc))
            reports[store_name] = {"valid": False, "errors": [{"code": code, "message": message}]}
            errors.append({"code": code, "store": store_name, "message": message})
            continue
        reports[store_name] = report
        if not report.get("valid"):
            valid = False
            for err in report.get("errors", []):
                errors.append({"store": store_name, **dict(err)})
    if key_db is not None:
        key_path = Path(key_db)
        if not key_path.exists():
            valid = False
            errors.append({"code": "missing_store", "store": "keys", "message": "key database does not exist"})
            reports["keys"] = {"valid": False, "errors": [{"code": "missing_store"}]}
        else:
            try:
                from .security_runtime import internal_trusted_context as _itc
                with _itc():
                    key_store = KeyStore(key_path)
                key_store.verify_schema()
                verification = key_store.verify_audit_chain()
                registry_report = key_store.verify_integrity().to_dict()
                registry_errors = [dict(e) for e in registry_report.get("errors", [])]
                audit_errors = [dict(e) for e in verification.errors]
                key_report = {
                    "valid": bool(verification.valid and registry_report.get("valid")),
                    "event_count": verification.event_count,
                    "head_hash": verification.head_hash,
                    "registry_integrity": registry_report,
                    "errors": audit_errors + registry_errors,
                }
            except Exception as exc:  # noqa: BLE001
                code = getattr(exc, "code", type(exc).__name__)
                message = getattr(exc, "message", str(exc))
                key_report = {"valid": False, "errors": [{"code": code, "message": message}]}
            reports["keys"] = key_report
            if not key_report["valid"]:
                valid = False
                for err in key_report["errors"]:
                    errors.append({"store": "keys", **dict(err)})
    return {"valid": valid, "stores": reports, "errors": errors}
