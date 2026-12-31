"""Append-only, hash-chained audit ledger backed by SQLite.

The ledger detects edits, reordering, and truncation when the chain head state
is intact. It is not a defense against an attacker who can rewrite both the
ledger and its state; production deployments must export signed checkpoints
to independently controlled immutable storage.
"""
import hashlib
import json
import os
from datetime import datetime, timezone
from gateway_database import DATABASE_ERRORS, GatewayDatabaseError, connect_gateway_db, postgres_enabled

AUDIT_DB_PATH = os.getenv(
    "AUDIT_DB_PATH",
    os.getenv("APPROVAL_DB_PATH", "/var/lib/trust/approvals.db"),
)
GENESIS_HASH = "0" * 64


def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def connect_audit_db():
    db = connect_gateway_db(path=AUDIT_DB_PATH, timeout=10)
    if not postgres_enabled():
        db.execute("PRAGMA busy_timeout = 10000")
    return db


def initialize_audit_schema(db):
    if postgres_enabled():
        from postgres_audit_integrity import initialize_postgres_audit_schema
        initialize_postgres_audit_schema(db)
        return
    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_events (
            event_seq INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            tenant_id TEXT,
            actor_id TEXT,
            payload_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_chain_state (
            singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
            last_seq INTEGER NOT NULL,
            head_hash TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_anchor_receipts (
            anchor_id TEXT PRIMARY KEY,
            sequence_number INTEGER NOT NULL,
            checkpoint_hash TEXT NOT NULL,
            receipt_json TEXT NOT NULL,
            anchored_at TEXT NOT NULL,
            key_id TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_anchor_sequence_unique
        ON audit_anchor_receipts (sequence_number)
    """)
    db.execute("""
        INSERT OR IGNORE INTO audit_chain_state
            (singleton_id, last_seq, head_hash)
        VALUES (1, 0, ?)
    """, (GENESIS_HASH,))
    db.execute("""
        CREATE TRIGGER IF NOT EXISTS audit_events_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit ledger is append-only');
        END
    """)
    db.execute("""
        CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit ledger is append-only');
        END
    """)


def append_audit_event(
    db, event_type, tenant_id=None, actor_id=None, payload=None,
    timestamp=None,
):
    """Append one event using the caller's transaction."""
    if postgres_enabled():
        from postgres_audit_integrity import append_postgres_audit_event
        return append_postgres_audit_event(
            db, event_type, tenant_id, actor_id, payload, timestamp
        )
    initialize_audit_schema(db)
    state = db.execute("""
        SELECT last_seq, head_hash
        FROM audit_chain_state
        WHERE singleton_id = 1
    """).fetchone()
    if state is None:
        raise GatewayDatabaseError("Audit chain state is missing")

    event_seq = int(state["last_seq"]) + 1
    previous_hash = state["head_hash"]
    event_timestamp = timestamp or datetime.now(timezone.utc).isoformat()
    payload_json = canonical_json(payload or {})
    core = {
        "event_seq": event_seq,
        "timestamp": event_timestamp,
        "event_type": event_type,
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "payload_json": payload_json,
        "previous_hash": previous_hash,
    }
    event_hash = hashlib.sha256(
        (previous_hash + "\n" + canonical_json(core)).encode("utf-8")
    ).hexdigest()

    db.execute("""
        INSERT INTO audit_events (
            event_seq, timestamp, event_type, tenant_id, actor_id,
            payload_json, previous_hash, event_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event_seq, event_timestamp, event_type, tenant_id, actor_id,
        payload_json, previous_hash, event_hash,
    ))
    db.execute("""
        UPDATE audit_chain_state
        SET last_seq = ?, head_hash = ?
        WHERE singleton_id = 1
    """, (event_seq, event_hash))
    return {"event_seq": event_seq, "event_hash": event_hash}


def record_audit_event(
    event_type, tenant_id=None, actor_id=None, payload=None, timestamp=None,
):
    """Append an event in its own serialized write transaction."""
    if postgres_enabled():
        from postgres_audit_integrity import record_postgres_audit_event
        return record_postgres_audit_event(
            event_type, tenant_id, actor_id, payload, timestamp
        )
    db = connect_audit_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        result = append_audit_event(
            db, event_type, tenant_id, actor_id, payload, timestamp
        )
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def verify_audit_chain(db=None):
    """Verify sequence, previous-hash links, event hashes, and stored head."""
    if postgres_enabled():
        from postgres_audit_integrity import verify_postgres_audit_chain
        return verify_postgres_audit_chain(db)
    owns_connection = db is None
    if owns_connection:
        db = None
    try:
        if owns_connection:
            db = connect_audit_db()
        tables = {
            row["name"] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if not {"audit_events", "audit_chain_state"}.issubset(tables):
            return {
                "valid": False, "event_count": 0,
                "head_hash": None, "reason": "audit_schema_missing",
            }

        rows = db.execute(
            "SELECT * FROM audit_events ORDER BY event_seq"
        ).fetchall()
        previous_hash = GENESIS_HASH
        expected_seq = 1

        for row in rows:
            if row["event_seq"] != expected_seq:
                return {
                    "valid": False, "event_count": len(rows),
                    "head_hash": previous_hash,
                    "reason": "event_sequence_mismatch",
                }
            if row["previous_hash"] != previous_hash:
                return {
                    "valid": False, "event_count": len(rows),
                    "head_hash": previous_hash,
                    "reason": "previous_hash_mismatch",
                }

            core = {
                "event_seq": row["event_seq"],
                "timestamp": row["timestamp"],
                "event_type": row["event_type"],
                "tenant_id": row["tenant_id"],
                "actor_id": row["actor_id"],
                "payload_json": row["payload_json"],
                "previous_hash": row["previous_hash"],
            }
            expected_hash = hashlib.sha256(
                (previous_hash + "\n" + canonical_json(core)).encode("utf-8")
            ).hexdigest()
            if expected_hash != row["event_hash"]:
                return {
                    "valid": False, "event_count": len(rows),
                    "head_hash": previous_hash,
                    "reason": "event_hash_mismatch",
                }
            previous_hash = row["event_hash"]
            expected_seq += 1

        state = db.execute("""
            SELECT last_seq, head_hash
            FROM audit_chain_state
            WHERE singleton_id = 1
        """).fetchone()
        if state is None:
            reason = "audit_chain_state_missing"
        elif state["last_seq"] != len(rows):
            reason = "chain_length_mismatch"
        elif state["head_hash"] != previous_hash:
            reason = "chain_head_mismatch"
        else:
            reason = "ok"

        return {
            "valid": reason == "ok",
            "event_count": len(rows),
            "head_hash": previous_hash,
            "reason": reason,
        }
    except DATABASE_ERRORS:
        return {
            "valid": False, "event_count": 0,
            "head_hash": None, "reason": "audit_storage_unavailable",
        }
    finally:
        if owns_connection and db is not None:
            db.close()


def initialize_audit_store():
    if postgres_enabled():
        from postgres_audit_integrity import initialize_postgres_audit_store
        return initialize_postgres_audit_store()
    db = connect_audit_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        initialize_audit_schema(db)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
