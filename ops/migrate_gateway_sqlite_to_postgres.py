#!/usr/bin/env python3
"""One-time, verified SQLite-to-PostgreSQL migration for gateway state.

This utility never deletes or modifies the SQLite source. The PostgreSQL target
must be a dedicated empty database. Stop gateway writes before cutover even
though the SQLite online-backup API provides a transactionally consistent copy.
"""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psycopg

from audit_integrity import verify_audit_chain

TABLES = {
    "control_plane_org_links": ("organization_id", "tenant_id", "created_at"),
    "tenants": ("tenant_id", "display_name", "status", "created_at"),
    "tenant_api_keys": ("key_id", "tenant_id", "key_hash", "status", "created_at", "revoked_at"),
    "tenant_approver_keys": ("key_id", "tenant_id", "approver_id", "key_hash", "status", "created_at", "revoked_at"),
    "action_permissions": ("permission_id", "tenant_id", "agent_id", "action", "resource", "allow_high_risk", "status", "created_at", "updated_at"),
    "agent_identities": ("identity_id", "tenant_id", "agent_id", "display_name", "description", "credential_hash", "status", "created_at", "updated_at"),
    "agent_identity_events": ("event_id", "tenant_id", "agent_id", "event_type", "timestamp"),
    "approvals": ("approval_id", "tenant_id", "agent_id", "action", "resource_hash", "jurisdiction", "risk_level", "status", "reasons_json", "policy_version", "created_at", "decided_at", "decided_by"),
    "approval_events": ("event_id", "approval_id", "tenant_id", "event_type", "actor_id", "decision", "timestamp"),
    "action_authorizations": ("authorization_id", "tenant_id", "agent_id", "action", "resource", "resource_hash", "jurisdiction", "risk_level", "decision", "approval_id", "policy_version", "created_at", "expires_at"),
    "action_executions": ("execution_id", "authorization_id", "tenant_id", "idempotency_key", "status", "result_json", "created_at", "completed_at"),
    "execution_events": ("event_id", "execution_id", "authorization_id", "tenant_id", "event_type", "timestamp", "details_json"),
    "audit_events": ("event_seq", "timestamp", "event_type", "tenant_id", "actor_id", "payload_json", "previous_hash", "event_hash"),
    "audit_chain_state": ("singleton_id", "last_seq", "head_hash"),
    "audit_anchor_receipts": ("anchor_id", "sequence_number", "checkpoint_hash", "receipt_json", "anchored_at", "key_id"),
}
IDENTITY_SEQUENCES = {
    "agent_identities": "identity_id",
    "agent_identity_events": "event_id",
    "approval_events": "event_id",
    "execution_events": "event_id",
}


class MigrationError(RuntimeError):
    pass


def snapshot_sqlite(source_path):
    source_path = Path(source_path)
    if source_path.is_symlink() or not source_path.is_file():
        raise MigrationError("SQLite source must be an existing regular file.")
    handle = tempfile.NamedTemporaryFile(prefix="gateway-migration-", suffix=".sqlite3", delete=False)
    snapshot = Path(handle.name)
    handle.close()
    try:
        with sqlite3.connect(source_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30) as source:
            with sqlite3.connect(snapshot) as destination:
                source.backup(destination)
                destination.execute("PRAGMA journal_mode=DELETE")
        os.chmod(snapshot, 0o600)
        return snapshot
    except Exception:
        snapshot.unlink(missing_ok=True)
        raise


def validate_sqlite_snapshot(snapshot):
    with sqlite3.connect(snapshot) as db:
        db.row_factory = sqlite3.Row
        check = db.execute("PRAGMA quick_check").fetchone()
        if not check or check[0] != "ok":
            raise MigrationError("SQLite quick_check failed; migration stopped.")
        present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = sorted(set(TABLES) - present)
        if missing:
            raise MigrationError("SQLite source is missing required tables: " + ", ".join(missing))
        for table, columns in TABLES.items():
            actual = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
            absent = sorted(set(columns) - actual)
            if absent:
                raise MigrationError(f"SQLite table {table} is missing columns: {', '.join(absent)}")
        audit = verify_audit_chain(db)
        if not audit.get("valid"):
            raise MigrationError("SQLite audit chain is invalid: " + str(audit.get("reason")))
        counts = {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES}
    return counts, audit


def migrate(source_path, database_url, schema_path=None):
    if not database_url or not database_url.startswith(("postgresql://", "postgres://")):
        raise MigrationError("Target must be a PostgreSQL URL; SQLite URLs are not accepted.")
    schema_file = Path(schema_path) if schema_path else Path(__file__).resolve().parents[1] / "migrations" / "postgresql" / "001_gateway_schema.sql"
    if not schema_file.is_file():
        raise MigrationError("PostgreSQL schema migration file is missing.")

    snapshot = snapshot_sqlite(source_path)
    try:
        expected_counts, source_audit = validate_sqlite_snapshot(snapshot)
        migration_dir = Path(__file__).resolve().parents[1] / "migrations" / "postgresql"
        follow_up_migrations = [
            migration_dir / "002_audit_append_only.sql",
            migration_dir / "003_agent_registration_guard.sql",
        ]
        missing_migrations = [str(path.name) for path in follow_up_migrations if not path.is_file()]
        if missing_migrations:
            raise MigrationError("Required PostgreSQL follow-up migrations are missing: " + ", ".join(missing_migrations))
        schema_sql = schema_file.read_text(encoding="utf-8")
        follow_up_sql = [path.read_text(encoding="utf-8") for path in follow_up_migrations]
        with psycopg.connect(database_url) as pg:
            with pg.cursor() as cursor:
                cursor.execute("SELECT current_database()")
                target_name = cursor.fetchone()[0]
                # Refuse to merge with pre-existing application state.
                cursor.execute("SELECT to_regclass(%s)", ("public.tenants",))
                if cursor.fetchone()[0] is not None:
                    cursor.execute("SELECT COUNT(*) FROM tenants")
                    if cursor.fetchone()[0] != 0:
                        raise MigrationError("PostgreSQL target is not empty (tenants table contains rows).")
                cursor.execute(schema_sql)
                for migration_sql in follow_up_sql:
                    cursor.execute(migration_sql)

                for table, columns in TABLES.items():
                    cursor.execute(f"SELECT COUNT(*) FROM {table}")
                    if cursor.fetchone()[0] != 0:
                        raise MigrationError(f"PostgreSQL target table {table} is not empty.")
                with sqlite3.connect(snapshot) as source:
                    source.row_factory = sqlite3.Row
                    for table, columns in TABLES.items():
                        quoted_columns = ", ".join(f'"{column}"' for column in columns)
                        rows = source.execute(
                            f"SELECT {quoted_columns} FROM {table} ORDER BY 1"
                        ).fetchall()
                        if rows:
                            placeholders = ", ".join(["%s"] * len(columns))
                            cursor.executemany(
                                f"INSERT INTO {table} ({quoted_columns}) VALUES ({placeholders})",
                                [tuple(row[column] for column in columns) for row in rows],
                            )
                for table, column in IDENTITY_SEQUENCES.items():
                    cursor.execute(
                        f"SELECT setval(pg_get_serial_sequence(%s, %s), "
                        f"GREATEST(COALESCE(MAX({column}), 1), 1), "
                        f"MAX({column}) IS NOT NULL) FROM {table}",
                        (table, column),
                    )

                actual_counts = {}
                for table in TABLES:
                    cursor.execute(f"SELECT COUNT(*) FROM {table}")
                    actual_counts[table] = cursor.fetchone()[0]
                if actual_counts != expected_counts:
                    raise MigrationError("PostgreSQL row counts differ from the verified SQLite snapshot.")

                cursor.execute("SELECT event_seq, timestamp, event_type, tenant_id, actor_id, payload_json, previous_hash, event_hash FROM audit_events ORDER BY event_seq")
                rows = cursor.fetchall()
                previous = "0" * 64
                import hashlib
                from audit_integrity import canonical_json
                for expected_seq, row in enumerate(rows, start=1):
                    event_seq, timestamp, event_type, tenant_id, actor_id, payload_json, previous_hash, event_hash = row
                    core = {
                        "event_seq": event_seq,
                        "timestamp": timestamp,
                        "event_type": event_type,
                        "tenant_id": tenant_id,
                        "actor_id": actor_id,
                        "payload_json": payload_json,
                        "previous_hash": previous_hash,
                    }
                    expected_hash = hashlib.sha256(
                        (previous + "\n" + canonical_json(core)).encode("utf-8")
                    ).hexdigest()
                    if event_seq != expected_seq or previous_hash != previous or event_hash != expected_hash:
                        raise MigrationError("PostgreSQL audit-chain verification failed after import.")
                    previous = event_hash
                cursor.execute("SELECT last_seq, head_hash FROM audit_chain_state WHERE singleton_id = 1")
                state = cursor.fetchone()
                if state is None or state[0] != len(rows) or state[1] != previous:
                    raise MigrationError("PostgreSQL audit-chain head does not match imported events.")

            # psycopg commits on successful context exit; exceptions roll back.
        return {
            "status": "migrated_and_verified",
            "target_database": target_name,
            "table_counts": actual_counts,
            "audit_event_count": source_audit["event_count"],
            "audit_head_hash": source_audit["head_hash"],
            "source_modified": False,
        }
    finally:
        snapshot.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Path to the gateway SQLite database")
    parser.add_argument("--database-url", default=os.getenv("GATEWAY_DATABASE_URL"), help="PostgreSQL URL (or GATEWAY_DATABASE_URL)")
    parser.add_argument("--schema", help="Optional path to 001_gateway_schema.sql")
    args = parser.parse_args()
    try:
        print(json.dumps(migrate(args.source, args.database_url, args.schema), indent=2, sort_keys=True))
    except (MigrationError, OSError, sqlite3.Error, psycopg.Error, ValueError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}), file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
