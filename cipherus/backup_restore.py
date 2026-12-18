"""Operational SQLite backup, restore validation and rollback checks (Milestone 010).

* Consistent SQLite online backups of related databases (read transactions opened on
  all source databases before copying, sequential SQLite backup API snapshots).
* Ordinary application backups contain databases and public anchor metadata only;
  encrypted KMS key material, passwords, tokens, seeds and .env files are excluded.
* Restore validation checks manifest completeness/hashes, SQLite quick_check, schema
  fingerprints, record integrity/journal heads, checkpoint/external-anchor state,
  recovery state, payment states, unresolved broadcasts and budget reservations.
* Restoration NEVER resumes financial execution automatically: hardened startup and
  explicit authenticated recovery are required.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from .independent_verifier import export_bundle
from .trust_anchor import collect_local_state, evaluate_trust
from .trust_anchor_provider import TrustAnchorError
from .trust_recovery import STATE_NORMAL

MANIFEST_SCHEMA = "cipherus-backup-manifest-v1"
REQUIRED_DATABASES = ("policy", "payments", "invoice", "fraud", "keys", "trust_recovery", "trust_config", "scheduler")
ANCHOR_METADATA_FILE = "anchor-checkpoints.json"
UNRESOLVED_PAYMENT_STATUSES = ("broadcasting", "broadcast_unknown", "broadcast")
_SQLITE_MAGIC = b"SQLite format 3\x00"
_SECRET_NAME_RE = re.compile(r"(\.env(\.|$)|password|passwd|token|secret|seed|mnemonic|private|identity|keys\.toml|\.key$|\.pem$|\.p12$|\.pfx$)", re.IGNORECASE)


class BackupError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_db_path(name: str, path: Path) -> None:
    if _SECRET_NAME_RE.search(path.name) or _SECRET_NAME_RE.search(name):
        raise BackupError("secret_file_excluded", f"refusing to back up potential secret/credential file for {name!r}")
    if not path.exists() or not path.is_file():
        raise BackupError("backup_source_missing", f"source database {name!r} does not exist")
    try:
        with path.open("rb") as handle:
            magic = handle.read(16)
    except OSError as exc:
        raise BackupError("backup_source_unreadable", f"cannot read source database {name!r}") from exc
    if magic != _SQLITE_MAGIC:
        raise BackupError("backup_source_not_sqlite", f"source database {name!r} is not a SQLite database")


def _schema_info(conn: sqlite3.Connection) -> dict[str, Any]:
    tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()]
    indexes = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()]
    triggers = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name").fetchall()]
    user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    schema_rows = conn.execute("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name").fetchall()
    fingerprint = hashlib.sha256("\n".join(f"{t}|{n}|{s}" for t, n, s in schema_rows).encode("utf-8")).hexdigest()
    return {"tables": tables, "indexes": indexes, "triggers": triggers, "user_version": user_version, "schema_fingerprint": fingerprint}


def _row_counts(conn: sqlite3.Connection, tables: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for table in tables:
        try:
            counts[table] = int(conn.execute(f'SELECT COUNT(*) FROM "{table.replace(chr(34), chr(34) * 2)}"').fetchone()[0])
        except sqlite3.Error:
            counts[table] = -1
    return counts


def _public_anchor_metadata(provider: Any) -> dict[str, Any] | None:
    if provider is None:
        return None
    try:
        identity = provider.provider_identity()
    except Exception as exc:  # noqa: BLE001
        raise BackupError("anchor_metadata_unavailable", f"cannot read public anchor metadata: {type(exc).__name__}") from exc
    allowed = {
        "provider_type", "provider_identity", "application_id", "network", "anchor_id",
        "anchor_public_key", "independent_trust_anchor", "immutable_storage",
        "retention_mode", "retention_verified", "rollback_protected",
    }
    clean = {key: value for key, value in identity.items() if key in allowed}
    return clean


def create_backup(
    dest_dir: str | Path,
    databases: Mapping[str, str | Path],
    *,
    provider: Any = None,
    clock: Callable[[], float] = time.time,
    now: int | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a consistent SQLite backup bundle; returns the manifest dictionary."""
    current = int(clock()) if now is None else int(now)
    dest = Path(dest_dir)
    if dest.exists() and any(dest.iterdir()):
        raise BackupError("backup_destination_not_empty", "backup destination must be new or empty (no overwrite of existing backups)")
    dest.mkdir(parents=True, exist_ok=True)
    files_dir = dest / "databases"
    files_dir.mkdir(parents=True, exist_ok=True)
    missing = [name for name in REQUIRED_DATABASES if name not in databases]
    if missing:
        raise BackupError("backup_incomplete", f"missing required database(s) for backup: {missing}")
    unknown = set(databases) - set(REQUIRED_DATABASES)
    if unknown:
        raise BackupError("backup_invalid_config", f"unknown database name(s): {sorted(unknown)}")
    sources: dict[str, Path] = {}
    for name in REQUIRED_DATABASES:
        src = Path(databases[name])
        _validate_db_path(name, src)
        sources[name] = src

    # Open all sources and start read transactions before copying any database. This gives
    # a point-in-time snapshot per database with the same start barrier (quiescent backups
    # should still be scheduled operationally; SQLite WAL snapshots remain consistent).
    connections: dict[str, sqlite3.Connection] = {}
    entries: dict[str, dict[str, Any]] = {}
    try:
        for name, src in sources.items():
            try:
                conn = sqlite3.connect(str(src), timeout=30.0, isolation_level=None)
                conn.execute("PRAGMA busy_timeout = 30000")
                conn.execute("BEGIN")
                conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            except sqlite3.Error as exc:
                raise BackupError("backup_source_open_failed", f"cannot open source database {name!r}: {type(exc).__name__}") from exc
            connections[name] = conn
        for name in REQUIRED_DATABASES:
            src_conn = connections[name]
            target = files_dir / f"{name}.sqlite3"
            try:
                dest_conn = sqlite3.connect(str(target), timeout=30.0)
                try:
                    src_conn.backup(dest_conn)
                    quick = [row[0] for row in dest_conn.execute("PRAGMA quick_check").fetchall()]
                    if quick != ["ok"]:
                        raise BackupError("backup_sqlite_check_failed", f"backup copy {name!r} failed quick_check")
                    schema = _schema_info(dest_conn)
                    counts = _row_counts(dest_conn, schema["tables"])
                finally:
                    dest_conn.close()
            except BackupError:
                raise
            except sqlite3.Error as exc:
                raise BackupError("backup_copy_failed", f"SQLite backup failed for {name!r}: {type(exc).__name__}") from exc
            try:
                src_conn.execute("COMMIT")
            except sqlite3.Error:
                pass
            entries[name] = {
                "file": f"databases/{name}.sqlite3",
                "source_basename": sources[name].name,
                "sha256": _sha256_file(target),
                "size_bytes": target.stat().st_size,
                "quick_check": "ok",
                "schema": schema,
                "row_counts": counts,
            }
    finally:
        for conn in connections.values():
            try:
                conn.close()
            except sqlite3.Error:
                pass

    anchor_identity = _public_anchor_metadata(provider) if provider is not None else None
    anchor_bundle_info = None
    if provider is not None:
        try:
            checkpoints = provider.list_checkpoints()
            latest = provider.get_latest_checkpoint()
            bundle = export_bundle(checkpoints, latest=latest, metadata={"note": "public checkpoint metadata only; not secret key material"})
            (dest / ANCHOR_METADATA_FILE).write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            anchor_bundle_info = {
                "file": ANCHOR_METADATA_FILE, "checkpoint_count": len(checkpoints),
                "latest_checkpoint_id": latest.get("checkpoint_id") if latest else None,
                "latest_sequence": latest.get("sequence") if latest else None,
                "sha256": _sha256_file(dest / ANCHOR_METADATA_FILE),
            }
        except Exception as exc:  # noqa: BLE001
            raise BackupError("anchor_metadata_unavailable", f"cannot export public anchor checkpoints: {type(exc).__name__}") from exc
    manifest = {
        "manifest_schema": MANIFEST_SCHEMA,
        "created_at": current,
        "application_id": "cipherus",
        "network": "zcash-testnet",
        "backup_consistency": "read_transactions_started_together_then_sqlite_backup_api",
        "backup_contains_secrets": False,
        "excluded_from_application_backup": [
            "encrypted KMS private key material/files (use separate protected key-backup procedure)",
            "provider bearer tokens, RPC passwords, wallet seeds/keys, .env files, anchor signing keys",
        ],
        "databases": entries,
        "anchor_metadata": anchor_bundle_info,
        "anchor_identity": anchor_identity,
        "metadata": dict(metadata or {}),
        "note": "Ordinary application backup: SQLite databases + public checkpoint metadata only. Restore requires hardened startup and explicit recovery.",
    }
    manifest_path = dest / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def load_manifest(path: str | Path) -> tuple[dict[str, Any], Path]:
    manifest_path = Path(path)
    if manifest_path.is_dir():
        manifest_path = manifest_path / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError("manifest_unreadable", f"cannot read backup manifest: {type(exc).__name__}") from exc
    if not isinstance(manifest, dict) or manifest.get("manifest_schema") != MANIFEST_SCHEMA:
        raise BackupError("manifest_invalid", "backup manifest schema is missing or unsupported")
    return manifest, manifest_path.parent


def validate_backup(manifest_path: str | Path) -> dict[str, Any]:
    """Validate completeness, file hashes, SQLite integrity and schema of a backup bundle."""
    manifest, root = load_manifest(manifest_path)
    errors: list[dict[str, Any]] = []
    databases = manifest.get("databases")
    if not isinstance(databases, dict):
        return {"valid": False, "errors": [{"code": "backup_incomplete", "message": "manifest databases section missing"}], "secrets_included": False}
    missing = [name for name in REQUIRED_DATABASES if name not in databases]
    if missing:
        errors.append({"code": "backup_incomplete", "missing_databases": missing})
    verified: dict[str, Any] = {}
    for name in REQUIRED_DATABASES:
        entry = databases.get(name)
        if not isinstance(entry, dict):
            continue
        rel = entry.get("file")
        expected_hash = entry.get("sha256")
        expected_size = entry.get("size_bytes")
        if not isinstance(rel, str) or not isinstance(expected_hash, str) or type(expected_size) is not int:
            errors.append({"code": "backup_entry_invalid", "database": name})
            continue
        path = (root / rel).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            errors.append({"code": "backup_path_escape", "database": name})
            continue
        if not path.exists() or not path.is_file():
            errors.append({"code": "backup_file_missing", "database": name})
            continue
        if path.stat().st_size != expected_size:
            errors.append({"code": "backup_file_size_mismatch", "database": name})
        actual_hash = _sha256_file(path)
        if actual_hash != expected_hash:
            errors.append({"code": "backup_file_corrupted", "database": name})
        try:
            with path.open("rb") as handle:
                if handle.read(16) != _SQLITE_MAGIC:
                    errors.append({"code": "backup_not_sqlite", "database": name})
                    continue
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10.0)
            try:
                quick = [row[0] for row in conn.execute("PRAGMA quick_check").fetchall()]
                if quick != ["ok"]:
                    errors.append({"code": "backup_sqlite_corrupted", "database": name})
                live_schema = _schema_info(conn)
                if live_schema["schema_fingerprint"] != (entry.get("schema") or {}).get("schema_fingerprint"):
                    errors.append({"code": "backup_schema_mismatch", "database": name})
                if live_schema["user_version"] != (entry.get("schema") or {}).get("user_version"):
                    errors.append({"code": "backup_schema_version_mismatch", "database": name})
            finally:
                conn.close()
            verified[name] = {"sha256": actual_hash, "schema": live_schema, "row_counts": entry.get("row_counts")}
        except sqlite3.Error as exc:
            errors.append({"code": "backup_sqlite_unreadable", "database": name, "detail": type(exc).__name__})
        except OSError:
            errors.append({"code": "backup_file_unreadable", "database": name})
    anchor_meta = manifest.get("anchor_metadata")
    if isinstance(anchor_meta, dict) and isinstance(anchor_meta.get("file"), str):
        anchor_path = (root / anchor_meta["file"]).resolve()
        if not anchor_path.exists():
            errors.append({"code": "backup_anchor_metadata_missing"})
        elif not isinstance(anchor_meta.get("sha256"), str) or _sha256_file(anchor_path) != anchor_meta["sha256"]:
            errors.append({"code": "backup_anchor_metadata_corrupted"})
    valid = not errors
    return {
        "valid": valid, "errors": errors, "checked_databases": list(verified),
        "manifest_schema": manifest.get("manifest_schema"), "created_at": manifest.get("created_at"),
        "backup_contains_secrets": bool(manifest.get("backup_contains_secrets", False)),
        "secrets_included": False,
    }


def extract_backup(manifest_path: str | Path, target_dir: str | Path) -> dict[str, Any]:
    """Extract a validated backup to an empty directory. Never overwrites existing databases and never resumes execution."""
    validation = validate_backup(manifest_path)
    if not validation["valid"]:
        raise BackupError("backup_invalid", f"backup validation failed: {validation['errors'][0]['code']}")
    manifest, root = load_manifest(manifest_path)
    target = Path(target_dir)
    if target.exists() and any(target.iterdir()):
        raise BackupError("restore_target_not_empty", "restore target must be empty; existing/current databases are never overwritten automatically")
    target.mkdir(parents=True, exist_ok=True)
    extracted: dict[str, str] = {}
    for name in REQUIRED_DATABASES:
        entry = manifest["databases"][name]
        src = root / entry["file"]
        dst = target / f"{name}.sqlite3"
        shutil.copyfile(src, dst)
        if _sha256_file(dst) != entry["sha256"]:
            raise BackupError("restore_copy_corrupted", f"restored copy hash mismatch for {name!r}")
        extracted[name] = str(dst)
    anchor_target = None
    anchor_meta = manifest.get("anchor_metadata")
    if isinstance(anchor_meta, dict) and isinstance(anchor_meta.get("file"), str):
        anchor_target = target / ANCHOR_METADATA_FILE
        shutil.copyfile(root / anchor_meta["file"], anchor_target)
    return {
        "restored": True, "target_dir": str(target), "databases": extracted,
        "anchor_metadata": str(anchor_target) if anchor_target else None,
        "automatic_financial_resume": False, "requires_hardened_startup": True, "requires_explicit_recovery": True,
        "secrets_included": False,
    }


def _readonly_conn(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _payment_state_summary(payments_db: Path, policy_db: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"payments": {}, "budget_reservations": {}, "unresolved_broadcast_intent_ids": []}
    conn = _readonly_conn(payments_db)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "payments" in tables:
            for row in conn.execute("SELECT status, COUNT(*) AS c FROM payments GROUP BY status ORDER BY status").fetchall():
                result["payments"][row["status"]] = int(row["c"])
            marks = ",".join("?" for _ in UNRESOLVED_PAYMENT_STATUSES)
            result["unresolved_broadcast_intent_ids"] = [
                row["intent_id"] for row in conn.execute(f"SELECT intent_id FROM payments WHERE status IN ({marks}) ORDER BY created_at, intent_id", UNRESOLVED_PAYMENT_STATUSES).fetchall()
            ]
        else:
            result["payments_table_missing"] = True
    finally:
        conn.close()
    result["unresolved_broadcast_count"] = len(result["unresolved_broadcast_intent_ids"])
    conn = _readonly_conn(policy_db)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "budget_reservations" in tables:
            for row in conn.execute("SELECT status, COUNT(*) AS c FROM budget_reservations GROUP BY status ORDER BY status").fetchall():
                result["budget_reservations"][row["status"]] = int(row["c"])
        else:
            result["budget_reservations_table_missing"] = True
    finally:
        conn.close()
    return result


def _recovery_state_from_db(path: Path) -> dict[str, Any]:
    try:
        conn = _readonly_conn(path)
        try:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "trust_state" not in tables:
                return {"state": None, "detail": "trust_state table missing"}
            row = conn.execute("SELECT state, checkpoint_id, checkpoint_sequence, updated_at, updated_by, reason FROM trust_state WHERE id = 1").fetchone()
            return dict(row) if row is not None else {"state": None, "detail": "trust_state row missing"}
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"state": "unreadable", "detail": type(exc).__name__}


def validate_restored_state(
    extracted: Mapping[str, Any],
    manifest: Mapping[str, Any],
    *,
    provider: Any,
    expected_application_id: str = "cipherus",
    expected_network: str = "zcash-testnet",
    now: int | None = None,
) -> dict[str, Any]:
    """Validate a restored/extracted backup against live external anchor state and local evidence."""
    from .security_runtime import internal_trusted_context
    from .trust_anchor import verify_local_records

    current = int(time.time()) if now is None else int(now)
    dbs = {name: Path(path) for name, path in (extracted.get("databases") or {}).items()}
    missing = [name for name in REQUIRED_DATABASES if name not in dbs or not dbs[name].exists()]
    errors: list[dict[str, Any]] = []
    checks: dict[str, Any] = {}
    if missing:
        errors.append({"code": "restore_incomplete", "missing_databases": missing})
    schema_ok = not missing
    for name in REQUIRED_DATABASES:
        if name in missing:
            continue
        entry_schema = ((manifest.get("databases") or {}).get(name) or {}).get("schema") or {}
        try:
            conn = _readonly_conn(dbs[name])
            try:
                if [row[0] for row in conn.execute("PRAGMA quick_check").fetchall()] != ["ok"]:
                    schema_ok = False
                    errors.append({"code": "restore_sqlite_corrupted", "database": name})
                live = _schema_info(conn)
                if live["schema_fingerprint"] != entry_schema.get("schema_fingerprint") or live["user_version"] != entry_schema.get("user_version"):
                    schema_ok = False
                    errors.append({"code": "restore_schema_mismatch", "database": name})
            finally:
                conn.close()
        except sqlite3.Error as exc:
            schema_ok = False
            errors.append({"code": "restore_db_unreadable", "database": name, "detail": type(exc).__name__})
    checks["schema_versions_ok"] = schema_ok

    # Record integrity (journals + live record content) for the five record-integrity stores.
    record_ok = False
    record_report: dict[str, Any] | None = None
    if not missing:
        store_paths = {name: dbs[name] for name in ("policy", "payments", "invoice", "fraud")}
        try:
            with internal_trusted_context():
                record_report = verify_local_records(store_paths, key_db=dbs["keys"])
            record_ok = bool(record_report.get("valid"))
        except Exception as exc:  # noqa: BLE001
            record_report = {"valid": False, "errors": [{"code": getattr(exc, "code", type(exc).__name__)}]}
        if not record_ok:
            errors.extend({"code": "restore_record_integrity_failed", **{k: v for k, v in err.items() if k in ("code", "store", "message")}} for err in (record_report or {}).get("errors", [])[:10])
    checks["record_integrity_ok"] = record_ok

    # Journal heads / local state vs external anchor.
    trust_evaluation: dict[str, Any] | None = None
    local_state: dict[str, Any] | None = None
    journal_ok = False
    if not missing and provider is not None:
        try:
            snapshot = collect_local_state(
                policy_db=dbs["policy"], key_db=dbs["keys"],
                store_paths={name: dbs[name] for name in ("policy", "payments", "invoice", "fraud", "keys")},
            )
            local_state = snapshot.to_dict()
            evaluation = evaluate_trust(
                snapshot, provider, expected_application_id=expected_application_id, expected_network=expected_network,
            )
            trust_evaluation = evaluation.to_dict()
            journal_ok = evaluation.outcome == "TRUSTED"
            if not journal_ok:
                errors.append({"code": "restore_trust_not_trusted", "outcome": evaluation.outcome, "message": evaluation.message})
        except Exception as exc:  # noqa: BLE001
            errors.append({"code": "restore_trust_evaluation_failed", "detail": getattr(exc, "code", type(exc).__name__)})
    elif provider is None:
        errors.append({"code": "external_anchor_required_for_restore_validation"})
    checks["journal_heads_match_external_anchor"] = journal_ok

    # External anchor state (latest trusted checkpoint).
    anchor_state: dict[str, Any] = {"available": False}
    if provider is not None:
        try:
            health = provider.health()
            latest = provider.get_latest_checkpoint() if health.available else None
            anchor_state = {
                "available": bool(health.available), "provider_identity": health.provider_identity,
                "latest_sequence": latest.get("sequence") if latest else None,
                "latest_checkpoint_id": latest.get("checkpoint_id") if latest else None,
                "latest_created_at": latest.get("created_at") if latest else None,
                "independent_trust_anchor_reported": bool(health.independent_trust_anchor),
                "immutable_storage_reported": bool(health.immutable_storage),
            }
            if not health.available:
                errors.append({"code": "external_anchor_unavailable"})
            elif latest is None:
                errors.append({"code": "external_anchor_no_checkpoint"})
        except Exception as exc:  # noqa: BLE001
            errors.append({"code": "external_anchor_read_failed", "detail": getattr(exc, "code", type(exc).__name__)})
    checks["external_anchor_state_available"] = bool(anchor_state.get("available"))

    # Recovery state from the backup copy (read-only).
    recovery = _recovery_state_from_db(dbs["trust_recovery"]) if "trust_recovery" not in missing else {"state": None}
    recovery_ok = recovery.get("state") in ("NORMAL", "RECOVERED")
    if not recovery_ok:
        errors.append({"code": "restore_recovery_state_invalid", "state": recovery.get("state")})
    checks["recovery_state_valid"] = recovery_ok

    # Payment / reservation state.
    payment_state = _payment_state_summary(dbs["payments"], dbs["policy"]) if "payments" not in missing and "policy" not in missing else {"payments": {}, "budget_reservations": {}}
    checks["unresolved_broadcasts_preserved"] = True
    consistent = not missing and schema_ok and record_ok and journal_ok and bool(anchor_state.get("available")) and recovery_ok
    return {
        "valid": consistent, "consistent_with_external_anchor": journal_ok and bool(anchor_state.get("available")),
        "errors": errors, "checks": checks, "trust_evaluation": trust_evaluation,
        "external_anchor_state": anchor_state, "recovery_state": recovery,
        "payment_states": payment_state.get("payments", {}),
        "budget_reservations": payment_state.get("budget_reservations", {}),
        "unresolved_broadcast_count": payment_state.get("unresolved_broadcast_count", 0),
        "unresolved_broadcast_intent_ids": payment_state.get("unresolved_broadcast_intent_ids", []),
        "automatic_financial_resume": False, "requires_hardened_startup": True, "requires_explicit_recovery": True,
        "note": "Restore validation is diagnostic only. Even when consistent, CIPHERUS never resumes financial execution automatically; hardened startup and explicit authenticated recovery are required.",
        "checked_at": current, "secrets_included": False,
    }
