"""PostgreSQL implementation of the Trust Gateway hash-chained audit ledger.

This module is deliberately separate from the SQLite implementation until all
gateway write paths have been migrated to one shared PostgreSQL transaction.
Do not mix append_audit_event() calls from SQLite transactions with this ledger.
The schema is provisioned by migrations/postgresql/001_gateway_schema.sql.
"""
import hashlib
import json
from datetime import datetime, timezone

from gateway_database import connect_gateway_db

GENESIS_HASH = "0" * 64


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _required_schema_present(db):
    rows = db.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name IN "
        "('audit_events', 'audit_chain_state', 'audit_anchor_receipts')"
    ).fetchall()
    return {row["table_name"] for row in rows} == {
        "audit_events", "audit_chain_state", "audit_anchor_receipts"
    }


def initialize_postgres_audit_schema(db):
    """Validate migrated tables and initialize the singleton chain head."""
    if not _required_schema_present(db):
        raise RuntimeError("PostgreSQL audit schema is missing; apply reviewed migrations")
    db.execute(
        "INSERT INTO audit_chain_state (singleton_id, last_seq, head_hash) "
        "VALUES (1, 0, ?) ON CONFLICT (singleton_id) DO NOTHING",
        (GENESIS_HASH,),
    )


def append_postgres_audit_event(
    db, event_type, tenant_id=None, actor_id=None, payload=None, timestamp=None
):
    """Append one event inside the caller's transaction."""
    initialize_postgres_audit_schema(db)
    state = db.execute(
        "SELECT last_seq, head_hash FROM audit_chain_state "
        "WHERE singleton_id = 1 FOR UPDATE"
    ).fetchone()
    if state is None:
        raise RuntimeError("PostgreSQL audit chain state is missing")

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

    db.execute(
        "INSERT INTO audit_events "
        "(event_seq, timestamp, event_type, tenant_id, actor_id, payload_json, "
        "previous_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (event_seq, event_timestamp, event_type, tenant_id, actor_id,
         payload_json, previous_hash, event_hash),
    )
    db.execute(
        "UPDATE audit_chain_state SET last_seq = ?, head_hash = ? "
        "WHERE singleton_id = 1",
        (event_seq, event_hash),
    )
    return {"event_seq": event_seq, "event_hash": event_hash}


def record_postgres_audit_event(
    event_type, tenant_id=None, actor_id=None, payload=None, timestamp=None
):
    """Append an event using a serialized PostgreSQL transaction."""
    db = connect_gateway_db(timeout=10)
    try:
        db.execute("BEGIN IMMEDIATE")
        result = append_postgres_audit_event(
            db, event_type, tenant_id, actor_id, payload, timestamp
        )
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def verify_postgres_audit_chain(db=None):
    """Verify sequence, links, event hashes, and the stored chain head."""
    owns_connection = db is None
    if owns_connection:
        db = connect_gateway_db(timeout=10)
    try:
        if not _required_schema_present(db):
            return {
                "valid": False, "event_count": 0,
                "head_hash": None, "reason": "audit_schema_missing",
            }
        rows = db.execute("SELECT * FROM audit_events ORDER BY event_seq").fetchall()
        previous_hash = GENESIS_HASH
        expected_seq = 1
        for row in rows:
            if int(row["event_seq"]) != expected_seq:
                return {
                    "valid": False, "event_count": len(rows),
                    "head_hash": previous_hash, "reason": "event_sequence_mismatch",
                }
            if row["previous_hash"] != previous_hash:
                return {
                    "valid": False, "event_count": len(rows),
                    "head_hash": previous_hash, "reason": "previous_hash_mismatch",
                }
            core = {
                "event_seq": int(row["event_seq"]),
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
                    "head_hash": previous_hash, "reason": "event_hash_mismatch",
                }
            previous_hash = row["event_hash"]
            expected_seq += 1

        state = db.execute(
            "SELECT last_seq, head_hash FROM audit_chain_state WHERE singleton_id = 1"
        ).fetchone()
        if state is None:
            reason = "audit_chain_state_missing"
        elif int(state["last_seq"]) != len(rows):
            reason = "chain_length_mismatch"
        elif state["head_hash"] != previous_hash:
            reason = "chain_head_mismatch"
        else:
            reason = "ok"
        return {
            "valid": reason == "ok", "event_count": len(rows),
            "head_hash": previous_hash, "reason": reason,
        }
    except Exception:
        return {
            "valid": False, "event_count": 0,
            "head_hash": None, "reason": "audit_storage_unavailable",
        }
    finally:
        if owns_connection:
            db.close()


def initialize_postgres_audit_store():
    db = connect_gateway_db(timeout=5)
    try:
        # The migrated schema already exists. The singleton row is initialized
        # idempotently with ON CONFLICT DO NOTHING, so startup needs no global
        # audit-write advisory lock.
        initialize_postgres_audit_schema(db)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
