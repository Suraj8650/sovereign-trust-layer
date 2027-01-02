"""Apply the additive, idempotent PostgreSQL migrations required by staging.

This runner is copied only into the dedicated staging image. It refuses to run
unless the image explicitly marks itself as staging and never prints the DB URL.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import psycopg

MIGRATIONS = (
    Path("/app/migrations/postgresql/007_execution_outbox_provider_credentials.sql"),
    Path("/app/migrations/postgresql/005_purpose_bound_authorization.sql"),
    Path("/app/migrations/postgresql/006_delegated_authority.sql"),
)


def main() -> int:
    if os.getenv("STL_STAGING") != "1":
        raise RuntimeError("Refusing to run staging migrations outside the staging image.")

    database_url = os.getenv("GATEWAY_DATABASE_URL", "").strip()
    if not database_url:
        print("Staging migration runner: PostgreSQL is not configured; SQLite mode needs no SQL migrations.")
        return 0
    if not database_url.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("GATEWAY_DATABASE_URL must be a PostgreSQL URL.")

    for attempt in range(1, 7):
        try:
            with psycopg.connect(database_url, connect_timeout=8) as connection:
                for migration in MIGRATIONS:
                    if not migration.is_file():
                        raise RuntimeError(f"Required migration file is missing: {migration.name}")
                    sql = migration.read_text(encoding="utf-8")
                    # These reviewed migrations contain only additive, idempotent DDL.
                    # prepare=False uses PostgreSQL's simple-query protocol for the
                    # multi-statement SQL file while preserving one transaction/file.
                    with connection.transaction():
                        connection.execute("SET lock_timeout = '5s'")
                        connection.execute(sql, prepare=False)
                    print(f"Staging migration applied/verified: {migration.name}")
            return 0
        except psycopg.OperationalError:
            if attempt == 6:
                raise RuntimeError("Staging PostgreSQL was not reachable; gateway startup is blocked.")
            delay = min(2 ** attempt, 20)
            print(f"Staging PostgreSQL is waking; retry {attempt}/6 in {delay}s.")
            time.sleep(delay)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
