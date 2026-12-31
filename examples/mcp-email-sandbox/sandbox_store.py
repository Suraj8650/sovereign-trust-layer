"""Durable, idempotent local email sink for the Sovereign MCP demo.

This is a synthetic mailbox, not SMTP. It never sends messages to real people.
"""
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = os.getenv("SANDBOX_DB_PATH", "sandbox-mailbox.db")


def _connect(db_path: str = DEFAULT_DB):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path), timeout=10)
    db.row_factory = sqlite3.Row
    return db


def initialize_store(db_path: str = DEFAULT_DB):
    with _connect(db_path) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS sandbox_emails (
                idempotency_key TEXT PRIMARY KEY,
                payload_hash TEXT NOT NULL,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS pending_emails (
                authorization_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def _payload_hash(recipient: str, subject: str, body: str) -> str:
    payload = json.dumps(
        {"recipient": recipient, "subject": subject, "body": body},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def save_pending_email(
    authorization_id: str,
    idempotency_key: str,
    recipient: str,
    subject: str,
    body: str,
    db_path: str = DEFAULT_DB,
):
    payload = json.dumps(
        {"recipient": recipient, "subject": subject, "body": body},
        sort_keys=True,
    )
    with _connect(db_path) as db:
        db.execute("""
            INSERT INTO pending_emails (
                authorization_id, idempotency_key, payload_json, created_at
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(authorization_id) DO NOTHING
        """, (
            authorization_id,
            idempotency_key,
            payload,
            datetime.now(timezone.utc).isoformat(),
        ))
        row = db.execute("""
            SELECT idempotency_key, payload_json
            FROM pending_emails WHERE authorization_id = ?
        """, (authorization_id,)).fetchone()
        if row is None or row["idempotency_key"] != idempotency_key:
            raise ValueError("Authorization is already bound to another action")
        if json.loads(row["payload_json"]) != json.loads(payload):
            raise ValueError("Authorization payload cannot be changed")
        return json.loads(row["payload_json"])


def get_pending_email(authorization_id: str, db_path: str = DEFAULT_DB):
    with _connect(db_path) as db:
        row = db.execute("""
            SELECT * FROM pending_emails WHERE authorization_id = ?
        """, (authorization_id,)).fetchone()
    if row is None:
        return None
    return {
        "authorization_id": row["authorization_id"],
        "idempotency_key": row["idempotency_key"],
        **json.loads(row["payload_json"]),
    }


def deliver_email(
    idempotency_key: str,
    recipient: str,
    subject: str,
    body: str,
    db_path: str = DEFAULT_DB,
):
    digest = _payload_hash(recipient, subject, body)
    with _connect(db_path) as db:
        db.execute("""
            INSERT INTO sandbox_emails (
                idempotency_key, payload_hash, recipient,
                subject, body, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(idempotency_key) DO NOTHING
        """, (
            idempotency_key,
            digest,
            recipient,
            subject,
            body,
            datetime.now(timezone.utc).isoformat(),
        ))
        row = db.execute("""
            SELECT * FROM sandbox_emails WHERE idempotency_key = ?
        """, (idempotency_key,)).fetchone()
        if row["payload_hash"] != digest:
            raise ValueError("Idempotency key reused with a different email")
        return {
            "idempotency_key": row["idempotency_key"],
            "recipient": row["recipient"],
            "subject": row["subject"],
            "body": row["body"],
            "created_at": row["created_at"],
        }


def list_emails(db_path: str = DEFAULT_DB):
    with _connect(db_path) as db:
        rows = db.execute("""
            SELECT idempotency_key, recipient, subject, body, created_at
            FROM sandbox_emails ORDER BY created_at, idempotency_key
        """).fetchall()
    return [dict(row) for row in rows]
