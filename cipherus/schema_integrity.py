"""Startup verification of security-critical SQLite schema objects.

Stores create their tables/triggers/indexes with ``CREATE ... IF NOT EXISTS``.
That self-heals objects that were simply dropped, but if an attacker with write
access to the database file replaces a trigger or unique index with a
same-named weaker definition, ``IF NOT EXISTS`` leaves the malicious object in
place. :func:`verify_schema_objects` compares the normalized SQL of every
TRIGGER and UNIQUE INDEX declared in a store's schema script against
``sqlite_master`` and fails closed with a structured ``schema_integrity_error``
when an object is missing, has a different type or has an altered definition.

This detects replaced protections at store startup; it does not protect
against an attacker who can rewrite both the database and the running process.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

_TRIGGER_RE = re.compile(
    r"CREATE\s+TRIGGER\s+IF\s+NOT\s+EXISTS\s+([A-Za-z_][A-Za-z0-9_]*).*?END\s*;",
    re.IGNORECASE | re.DOTALL,
)
_UNIQUE_INDEX_RE = re.compile(
    r"CREATE\s+UNIQUE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+([A-Za-z_][A-Za-z0-9_]*).*?;",
    re.IGNORECASE | re.DOTALL,
)
_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\)\s*;",
    re.IGNORECASE | re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")
_TABLE_CONSTRAINT_PREFIXES = ("constraint ", "primary key", "unique ", "foreign key", "check ")


def expected_table_columns(schema_sql: str) -> dict[str, tuple[str, ...]]:
    """Return ``{table_name: (column, ...)}`` parsed from CREATE TABLE statements."""
    tables: dict[str, tuple[str, ...]] = {}
    for match in _TABLE_RE.finditer(schema_sql):
        body = match.group(2)
        columns: list[str] = []
        depth = 0
        current: list[str] = []
        parts: list[str] = []
        for char in body:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            if char == "," and depth == 0:
                parts.append("".join(current))
                current = []
            else:
                current.append(char)
        parts.append("".join(current))
        for part in parts:
            stripped = part.strip()
            if not stripped:
                continue
            lowered = stripped.lower()
            if lowered.startswith(_TABLE_CONSTRAINT_PREFIXES):
                continue
            name = stripped.split()[0].strip('"`[]')
            columns.append(name)
        tables[match.group(1)] = tuple(columns)
    return tables


_IF_NOT_EXISTS_RE = re.compile(
    r"^(create\s+(?:unique\s+)?(?:trigger|index))\s+if\s+not\s+exists\s+", re.IGNORECASE
)


def _normalize_sql(sql: str) -> str:
    normalized = _WHITESPACE_RE.sub(" ", sql.strip().rstrip(";")).strip().lower()
    # SQLite stores the trigger/index definition in sqlite_master without "IF NOT EXISTS".
    return _IF_NOT_EXISTS_RE.sub(r"\1 ", normalized)


def expected_security_objects(schema_sql: str) -> dict[str, tuple[str, str]]:
    """Return ``{name: (kind, normalized_sql)}`` for triggers and unique indexes."""
    expected: dict[str, tuple[str, str]] = {}
    for match in _TRIGGER_RE.finditer(schema_sql):
        expected[match.group(1)] = ("trigger", _normalize_sql(match.group(0)))
    for match in _UNIQUE_INDEX_RE.finditer(schema_sql):
        expected[match.group(1)] = ("unique_index", _normalize_sql(match.group(0)))
    return expected


def verify_schema_objects(conn: sqlite3.Connection, schema_sql: str, error_cls: Any) -> None:
    """Fail closed if a declared trigger/unique index is missing or altered.

    ``error_cls`` is a store error class accepting ``(code, message)``.
    """
    expected = expected_security_objects(schema_sql)
    expected_tables = expected_table_columns(schema_sql)
    problems: list[str] = []
    # Verify table columns first (detects partial migrations / downgraded schemas that
    # CREATE TABLE IF NOT EXISTS would otherwise leave in place).
    for table in sorted(expected_tables):
        existing = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        if existing is None:
            problems.append(f"table {table!r} is missing")
            continue
        actual_columns = tuple(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))
        if actual_columns != expected_tables[table]:
            problems.append(
                f"table {table!r} columns differ from the expected schema "
                f"(expected {list(expected_tables[table])}, found {list(actual_columns)})"
            )
    if problems:
        raise error_cls(
            "schema_integrity_error",
            "security-critical SQLite schema failed verification: " + "; ".join(problems),
        )
    if not expected:
        return
    rows = conn.execute(
        "SELECT name, type, sql FROM sqlite_master WHERE type IN ('trigger', 'index')"
    ).fetchall()
    actual: dict[str, tuple[str, str | None]] = {}
    for row in rows:
        # sqlite3.Row supports mapping access; plain tuples are also accepted.
        try:
            name, obj_type, sql = row["name"], row["type"], row["sql"]
        except (TypeError, IndexError):
            name, obj_type, sql = row[0], row[1], row[2]
        actual[str(name)] = (str(obj_type), sql if isinstance(sql, str) else None)
    for name in sorted(expected):
        kind, normalized_expected = expected[name]
        if name not in actual:
            problems.append(f"{kind} {name!r} is missing")
            continue
        obj_type, sql = actual[name]
        expected_sqlite_type = "trigger" if kind == "trigger" else "index"
        if obj_type != expected_sqlite_type:
            problems.append(f"{kind} {name!r} has type {obj_type!r}")
            continue
        if sql is None or _normalize_sql(sql) != normalized_expected:
            problems.append(f"{kind} {name!r} definition differs from the expected protection")
    if problems:
        raise error_cls(
            "schema_integrity_error",
            "security-critical SQLite schema objects failed verification: " + "; ".join(problems),
        )
