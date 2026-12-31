"""Backend-neutral connection primitives for the Trust Gateway.

PostgreSQL is selected only when GATEWAY_DATABASE_URL is configured. The
PostgreSQL schema must be provisioned by the reviewed migration before startup.
SQLite remains the default development/legacy backend during staged cutover.

This module maps SQLite's BEGIN IMMEDIATE compatibility marker to a normal
PostgreSQL transaction. PostgreSQL workflows must acquire explicit row locks
or rely on conditional writes and unique constraints; there is no global lock.
"""
from __future__ import annotations

import os
import re
import sqlite3
from typing import Any

import psycopg
from psycopg.rows import tuple_row

_DOLLAR_QUOTE = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$")


class GatewayDatabaseError(sqlite3.DatabaseError):
    """Backend-neutral database failure exposed to gateway domain modules."""


class GatewayIntegrityError(sqlite3.IntegrityError):
    """Backend-neutral integrity/constraint failure."""


class GatewayOperationalError(sqlite3.OperationalError):
    """Backend-neutral connection or availability failure."""


DATABASE_ERRORS = (sqlite3.Error, psycopg.Error, GatewayDatabaseError)
INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError, GatewayIntegrityError)


def translate_qmark_placeholders(statement: str) -> str:
    """Translate DB-API qmark placeholders without altering SQL literals/comments."""
    output = []
    index = 0
    length = len(statement)
    block_comment_depth = 0
    dollar_delimiter = None

    while index < length:
        if dollar_delimiter is not None:
            if statement.startswith(dollar_delimiter, index):
                output.append(dollar_delimiter)
                index += len(dollar_delimiter)
                dollar_delimiter = None
            else:
                output.append(statement[index])
                index += 1
            continue

        if block_comment_depth:
            if statement.startswith("/*", index):
                output.append("/*")
                index += 2
                block_comment_depth += 1
            elif statement.startswith("*/", index):
                output.append("*/")
                index += 2
                block_comment_depth -= 1
            else:
                output.append(statement[index])
                index += 1
            continue

        char = statement[index]
        if char == "'":
            output.append(char)
            index += 1
            while index < length:
                current = statement[index]
                output.append(current)
                index += 1
                if current == "'" and index < length and statement[index] == "'":
                    output.append(statement[index])
                    index += 1
                elif current == "'":
                    break
            continue

        if char == '"':
            output.append(char)
            index += 1
            while index < length:
                current = statement[index]
                output.append(current)
                index += 1
                if current == '"' and index < length and statement[index] == '"':
                    output.append(statement[index])
                    index += 1
                elif current == '"':
                    break
            continue

        if statement.startswith("--", index):
            end = statement.find("\n", index)
            if end == -1:
                output.append(statement[index:])
                break
            output.append(statement[index:end + 1])
            index = end + 1
            continue

        if statement.startswith("/*", index):
            output.append("/*")
            index += 2
            block_comment_depth = 1
            continue

        if char == "$":
            match = _DOLLAR_QUOTE.match(statement, index)
            if match:
                dollar_delimiter = match.group(0)
                output.append(dollar_delimiter)
                index = match.end()
                continue

        if char == "?":
            output.append("%s")
        else:
            output.append(char)
        index += 1

    if block_comment_depth:
        raise ValueError("Unterminated SQL block comment")
    if dollar_delimiter is not None:
        raise ValueError("Unterminated PostgreSQL dollar-quoted string")
    return "".join(output)


class HybridRow:
    """A row addressable by both column name and positional index."""

    def __init__(self, names: tuple[str, ...], values: tuple[Any, ...]):
        self._names = names
        self._values = values
        self._mapping = dict(zip(names, values))

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return self._mapping[key]

    def keys(self):
        return self._names

    def __iter__(self):
        return iter(self._names)

    def __len__(self):
        return len(self._names)


class PostgresCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.rowcount = cursor.rowcount
        self.description = cursor.description

    def _row(self, value):
        if value is None:
            return None
        names = tuple(column.name for column in self._cursor.description or ())
        return HybridRow(names, tuple(value))

    def fetchone(self):
        return self._row(self._cursor.fetchone())

    def fetchall(self):
        return [self._row(row) for row in self._cursor.fetchall()]

    def __iter__(self):
        for row in self._cursor:
            yield self._row(row)


class PostgresConnection:
    """Small compatibility surface for the gateway's existing DB call sites."""

    def __init__(self, connection):
        self._connection = connection

    def execute(self, statement: str, parameters=()):
        sql = statement.strip()
        if sql.upper() in {"BEGIN IMMEDIATE", "BEGIN"}:
            # SQLite callers use BEGIN IMMEDIATE to reserve the writer slot.
            # PostgreSQL concurrency is controlled by workflow-specific
            # SELECT ... FOR UPDATE, conditional UPDATEs and unique constraints.
            cursor = self._connection.execute("SELECT 1")
            return PostgresCursor(cursor)
        translated = translate_qmark_placeholders(sql)
        try:
            cursor = self._connection.execute(translated, tuple(parameters or ()))
            return PostgresCursor(cursor)
        except psycopg.IntegrityError as exc:
            raise GatewayIntegrityError(str(exc)) from exc
        except psycopg.Error as exc:
            raise GatewayDatabaseError(str(exc)) from exc

    def executemany(self, statement: str, parameter_rows):
        translated = translate_qmark_placeholders(statement)
        try:
            cursor = self._connection.cursor()
            cursor.executemany(translated, parameter_rows)
            return PostgresCursor(cursor)
        except psycopg.IntegrityError as exc:
            raise GatewayIntegrityError(str(exc)) from exc
        except psycopg.Error as exc:
            raise GatewayDatabaseError(str(exc)) from exc

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()

    def __enter__(self):
        self._connection.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._connection.__exit__(exc_type, exc, tb)


def postgres_enabled() -> bool:
    return bool(os.getenv("GATEWAY_DATABASE_URL", "").strip())


def _postgres_isolation_level() -> str:
    """Return a validated PostgreSQL default isolation level."""
    raw_value = os.getenv(
        "GATEWAY_DB_TRANSACTION_ISOLATION", "READ COMMITTED"
    ).strip().upper()
    allowed = {"READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"}
    if raw_value not in allowed:
        raise RuntimeError(
            "GATEWAY_DB_TRANSACTION_ISOLATION must be READ COMMITTED, "
            "REPEATABLE READ, or SERIALIZABLE"
        )
    return raw_value


def _postgres_session_options() -> str:
    """Build safe, bounded PostgreSQL session timeouts from integer settings."""
    settings = (
        ("GATEWAY_DB_LOCK_TIMEOUT_MS", "lock_timeout", 5000),
        ("GATEWAY_DB_STATEMENT_TIMEOUT_MS", "statement_timeout", 30000),
        (
            "GATEWAY_DB_IDLE_TX_TIMEOUT_MS",
            "idle_in_transaction_session_timeout",
            30000,
        ),
    )
    options = []
    for env_name, postgres_name, default_ms in settings:
        raw_value = os.getenv(env_name, str(default_ms)).strip()
        try:
            timeout_ms = int(raw_value)
        except ValueError as exc:
            raise RuntimeError(f"{env_name} must be an integer number of milliseconds") from exc
        if timeout_ms < 0 or timeout_ms > 3600000:
            raise RuntimeError(f"{env_name} must be between 0 and 3600000 milliseconds")
        if timeout_ms:
            options.extend(("-c", f"{postgres_name}={timeout_ms}ms"))
    return " ".join(options)


def connect_gateway_db(path: str | None = None, timeout: float = 10):
    """Return a gateway DB connection using the configured backend."""
    database_url = os.getenv("GATEWAY_DATABASE_URL", "").strip()
    if database_url:
        if not database_url.startswith(("postgresql://", "postgres://")):
            raise RuntimeError("GATEWAY_DATABASE_URL must be a PostgreSQL URL")
        isolation_level = _postgres_isolation_level()
        try:
            session_options = _postgres_session_options()
            connection = psycopg.connect(
                database_url,
                connect_timeout=max(1, int(timeout)),
                row_factory=tuple_row,
                application_name="sovereign-trust-gateway",
                **({"options": session_options} if session_options else {}),
            )
            connection.execute(
                "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL "
                + isolation_level
            )
            connection.commit()
        except psycopg.Error as exc:
            raise GatewayOperationalError("PostgreSQL gateway database unavailable") from exc
        return PostgresConnection(connection)

    database_path = path or os.getenv(
        "APPROVAL_DB_PATH", "/var/lib/trust/approvals.db"
    )
    from pathlib import Path
    target = Path(database_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(target), timeout=timeout)
    connection.row_factory = sqlite3.Row
    return connection


POSTGRES_REQUIRED_COLUMNS = {
    "control_plane_org_links": {"organization_id", "tenant_id", "created_at"},
    "tenants": {"tenant_id", "display_name", "status", "created_at"},
    "tenant_api_keys": {"key_id", "tenant_id", "key_hash", "status", "created_at", "revoked_at"},
    "tenant_approver_keys": {"key_id", "tenant_id", "approver_id", "key_hash", "status", "created_at", "revoked_at"},
    "action_permissions": {"permission_id", "tenant_id", "agent_id", "action", "resource", "allow_high_risk", "status", "created_at", "updated_at"},
    "agent_identities": {"identity_id", "tenant_id", "agent_id", "display_name", "description", "credential_hash", "status", "created_at", "updated_at"},
    "agent_identity_events": {"event_id", "tenant_id", "agent_id", "event_type", "timestamp"},
    "approvals": {"approval_id", "tenant_id", "agent_id", "action", "resource_hash", "jurisdiction", "risk_level", "status", "reasons_json", "policy_version", "created_at", "decided_at", "decided_by"},
    "approval_events": {"event_id", "approval_id", "tenant_id", "event_type", "actor_id", "decision", "timestamp"},
    "action_authorizations": {"authorization_id", "tenant_id", "agent_id", "action", "resource", "resource_hash", "jurisdiction", "risk_level", "decision", "approval_id", "policy_version", "created_at", "expires_at"},
    "action_executions": {"execution_id", "authorization_id", "tenant_id", "idempotency_key", "status", "result_json", "created_at", "completed_at"},
    "execution_events": {"event_id", "execution_id", "authorization_id", "tenant_id", "event_type", "timestamp", "details_json"},
    "audit_events": {"event_seq", "timestamp", "event_type", "tenant_id", "actor_id", "payload_json", "previous_hash", "event_hash"},
    "audit_chain_state": {"singleton_id", "last_seq", "head_hash"},
    "audit_anchor_receipts": {"anchor_id", "sequence_number", "checkpoint_hash", "receipt_json", "anchored_at", "key_id"},
    "agent_registration_guard": {"guard_id"},
}


def postgres_schema_gaps(db):
    """Return missing required PostgreSQL tables/columns without mutating schema."""
    rows = db.execute(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema = 'public'"
    ).fetchall()
    actual = {}
    for row in rows:
        actual.setdefault(row["table_name"], set()).add(row["column_name"])
    gaps = {}
    for table, required_columns in POSTGRES_REQUIRED_COLUMNS.items():
        missing = sorted(required_columns - actual.get(table, set()))
        if missing:
            gaps[table] = missing
    return gaps


def check_gateway_database() -> dict:
    """Backend-aware liveness and schema readiness check."""
    db = connect_gateway_db(timeout=3)
    try:
        if postgres_enabled():
            row = db.execute("SELECT current_database(), current_user").fetchone()
            gaps = postgres_schema_gaps(db)
            guard = db.execute(
                "SELECT guard_id FROM agent_registration_guard WHERE guard_id = 1"
            ).fetchone() if "agent_registration_guard" not in gaps else None
            if guard is None:
                gaps.setdefault("agent_registration_guard", []).append("seed_row_1")
            return {
                "backend": "postgresql",
                "reachable": row is not None,
                "schema_ready": not gaps,
                "schema_gaps": gaps,
            }
        row = db.execute("PRAGMA quick_check").fetchone()
        return {"backend": "sqlite", "reachable": bool(row and row[0] == "ok")}
    finally:
        db.close()
