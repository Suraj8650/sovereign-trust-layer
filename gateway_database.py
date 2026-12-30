"""Backend-neutral connection primitives for the Trust Gateway.

PostgreSQL is selected only when GATEWAY_DATABASE_URL is configured. The
PostgreSQL schema must be provisioned by the reviewed migration before startup.
SQLite remains the default development/legacy backend during staged cutover.

This module deliberately serializes legacy BEGIN IMMEDIATE critical sections
with a PostgreSQL transaction-scoped advisory lock. It is a correctness-first
bridge, not a claim of high-throughput concurrency; later phases replace the
global lock with row-level locking after each workflow has dedicated tests.
"""
from __future__ import annotations

import os
import re
import sqlite3
from typing import Any

import psycopg
from psycopg.rows import tuple_row

_POSTGRES_WRITE_LOCK = 0x53544C4757540001
_DOLLAR_QUOTE = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$")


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
        if sql.upper() == "BEGIN IMMEDIATE":
            cursor = self._connection.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (_POSTGRES_WRITE_LOCK,),
            )
            return PostgresCursor(cursor)
        if sql.upper() == "BEGIN":
            cursor = self._connection.execute("SELECT 1")
            return PostgresCursor(cursor)
        translated = translate_qmark_placeholders(sql)
        try:
            cursor = self._connection.execute(translated, tuple(parameters or ()))
            return PostgresCursor(cursor)
        except psycopg.IntegrityError as exc:
            raise sqlite3.IntegrityError(str(exc)) from exc
        except psycopg.Error as exc:
            raise sqlite3.DatabaseError(str(exc)) from exc

    def executemany(self, statement: str, parameter_rows):
        translated = translate_qmark_placeholders(statement)
        try:
            cursor = self._connection.cursor()
            cursor.executemany(translated, parameter_rows)
            return PostgresCursor(cursor)
        except psycopg.IntegrityError as exc:
            raise sqlite3.IntegrityError(str(exc)) from exc
        except psycopg.Error as exc:
            raise sqlite3.DatabaseError(str(exc)) from exc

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


def connect_gateway_db(path: str | None = None, timeout: float = 10):
    """Return a gateway DB connection using the configured backend."""
    database_url = os.getenv("GATEWAY_DATABASE_URL", "").strip()
    if database_url:
        if not database_url.startswith(("postgresql://", "postgres://")):
            raise RuntimeError("GATEWAY_DATABASE_URL must be a PostgreSQL URL")
        try:
            connection = psycopg.connect(
                database_url,
                connect_timeout=max(1, int(timeout)),
                row_factory=tuple_row,
                application_name="sovereign-trust-gateway",
            )
        except psycopg.Error as exc:
            raise sqlite3.OperationalError("PostgreSQL gateway database unavailable") from exc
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


def check_gateway_database() -> dict:
    """Backend-neutral liveness check; never reports schema integrity as verified."""
    db = connect_gateway_db(timeout=3)
    try:
        if postgres_enabled():
            row = db.execute("SELECT current_database(), current_user").fetchone()
            return {"backend": "postgresql", "reachable": row is not None}
        row = db.execute("PRAGMA quick_check").fetchone()
        return {"backend": "sqlite", "reachable": bool(row and row[0] == "ok")}
    finally:
        db.close()
