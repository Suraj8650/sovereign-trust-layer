"""External audit checkpoint anchoring.

The gateway has no private signing key. It sends a verified chain checkpoint to
an independently operated HTTPS anchor service, which must store it
immutably and return an Ed25519-signed receipt. The gateway verifies that
receipt against a separately provisioned public key.
"""
import base64
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gateway_database import postgres_enabled

from audit_integrity import (
    canonical_json,
    connect_audit_db,
    verify_audit_chain,
)

ANCHOR_URL = os.getenv("AUDIT_ANCHOR_URL", "").rstrip("/")
ANCHOR_TOKEN = os.getenv("AUDIT_ANCHOR_TOKEN", "")
ANCHOR_PUBLIC_KEY_FILE = os.getenv("AUDIT_ANCHOR_PUBLIC_KEY_FILE", "")
LEDGER_ID = os.getenv("AUDIT_LEDGER_ID", "sovereign-trust-ledger")


class AnchorConfigurationError(RuntimeError):
    pass


class AnchorVerificationError(RuntimeError):
    pass


def _require_anchor_config():
    if not ANCHOR_URL or not ANCHOR_TOKEN or not ANCHOR_PUBLIC_KEY_FILE:
        raise AnchorConfigurationError("External audit anchor is not configured")
    parsed = urlparse(ANCHOR_URL)
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise AnchorConfigurationError("External audit anchor must use HTTPS")
    if not Path(ANCHOR_PUBLIC_KEY_FILE).is_file():
        raise AnchorConfigurationError("Anchor public key file is unavailable")


def _load_public_key():
    _require_anchor_config()
    try:
        key = serialization.load_pem_public_key(
            Path(ANCHOR_PUBLIC_KEY_FILE).read_bytes()
        )
    except (ValueError, TypeError) as exc:
        raise AnchorConfigurationError("Invalid anchor public key PEM") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise AnchorConfigurationError("Anchor public key must be Ed25519")
    return key


def _receipt_message(receipt):
    signed = {
        "checkpoint": receipt["checkpoint"],
        "anchor_id": receipt["anchor_id"],
        "anchored_at": receipt["anchored_at"],
        "key_id": receipt["key_id"],
    }
    return canonical_json(signed).encode("utf-8")


def verify_signed_receipt(receipt, public_key=None):
    required = {"checkpoint", "anchor_id", "anchored_at", "key_id", "signature"}
    if not isinstance(receipt, dict) or not required.issubset(receipt):
        raise AnchorVerificationError("Anchor receipt is incomplete")
    if public_key is None:
        public_key = _load_public_key()
    try:
        signature = base64.b64decode(receipt["signature"], validate=True)
        public_key.verify(signature, _receipt_message(receipt))
    except (ValueError, InvalidSignature, TypeError) as exc:
        raise AnchorVerificationError("Anchor receipt signature is invalid") from exc
    return True


def build_checkpoint():
    db = connect_audit_db()
    try:
        db.execute("BEGIN")
        verified = verify_audit_chain(db)
        if not verified["valid"]:
            raise AnchorVerificationError(
                "Local audit chain is not valid: " + verified["reason"]
            )
        previous = db.execute("""
            SELECT anchor_id, checkpoint_hash, sequence_number
            FROM audit_anchor_receipts
            ORDER BY sequence_number DESC
            LIMIT 1
        """).fetchone()
        if previous and verified["event_count"] <= previous["sequence_number"]:
            raise AnchorVerificationError(
                "No new audit events exist since the latest external checkpoint"
            )
        checkpoint = {
            "format": "sovereign-audit-checkpoint-v1",
            "ledger_id": LEDGER_ID,
            "sequence_number": verified["event_count"],
            "head_hash": verified["head_hash"],
            "previous_anchor_id": previous["anchor_id"] if previous else None,
            "previous_checkpoint_hash": (
                previous["checkpoint_hash"] if previous else None
            ),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return checkpoint
    finally:
        db.rollback()
        db.close()


def _save_receipt(receipt):
    checkpoint_hash = hashlib.sha256(
        canonical_json(receipt["checkpoint"]).encode("utf-8")
    ).hexdigest()
    db = connect_audit_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        if postgres_enabled():
            table = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_name = 'audit_anchor_receipts'"
            ).fetchone()
            if table is None:
                raise RuntimeError("PostgreSQL audit anchor schema is missing; apply reviewed migrations")
        else:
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
        cursor = db.execute("""
            INSERT INTO audit_anchor_receipts (
                anchor_id, sequence_number, checkpoint_hash,
                receipt_json, anchored_at, key_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (sequence_number) DO NOTHING
        """, (
            receipt["anchor_id"],
            receipt["checkpoint"]["sequence_number"],
            checkpoint_hash,
            canonical_json(receipt),
            receipt["anchored_at"],
            receipt["key_id"],
        ))
        if cursor.rowcount == 0:
            existing = db.execute("""
                SELECT anchor_id, sequence_number, checkpoint_hash,
                       anchored_at, key_id
                FROM audit_anchor_receipts
                WHERE sequence_number = ?
            """, (receipt["checkpoint"]["sequence_number"],)).fetchone()
            if existing is None or existing["checkpoint_hash"] != checkpoint_hash:
                raise AnchorVerificationError(
                    "A different checkpoint is already recorded for this audit sequence"
                )
            saved = dict(existing)
        else:
            saved = {
                "anchor_id": receipt["anchor_id"],
                "sequence_number": receipt["checkpoint"]["sequence_number"],
                "checkpoint_hash": checkpoint_hash,
                "anchored_at": receipt["anchored_at"],
                "key_id": receipt["key_id"],
            }
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return saved


def anchor_current_checkpoint(client=None, public_key=None):
    _require_anchor_config()
    checkpoint = build_checkpoint()
    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=15.0, follow_redirects=False)
    try:
        # Exclude created_at so concurrent attempts for the same chain head
        # converge on one external anchor receipt and one unique DB row.
        checkpoint_identity = {
            "ledger_id": checkpoint["ledger_id"],
            "sequence_number": checkpoint["sequence_number"],
            "head_hash": checkpoint["head_hash"],
            "previous_anchor_id": checkpoint["previous_anchor_id"],
            "previous_checkpoint_hash": checkpoint["previous_checkpoint_hash"],
        }
        checkpoint_idempotency_key = hashlib.sha256(
            canonical_json(checkpoint_identity).encode("utf-8")
        ).hexdigest()
        response = client.post(
            ANCHOR_URL + "/v1/checkpoints",
            json={"checkpoint": checkpoint},
            headers={
                "Authorization": "Bearer " + ANCHOR_TOKEN,
                "Content-Type": "application/json",
                "Idempotency-Key": checkpoint_idempotency_key,
            },
        )
        response.raise_for_status()
        receipt = response.json()
        if receipt.get("checkpoint") != checkpoint:
            raise AnchorVerificationError(
                "Anchor service receipt does not match submitted checkpoint"
            )
        verify_signed_receipt(receipt, public_key)
        return _save_receipt(receipt)
    finally:
        if owns_client:
            client.close()


def verify_remote_anchor(anchor_id, client=None, public_key=None):
    _require_anchor_config()
    if not anchor_id or "/" in anchor_id or ".." in anchor_id:
        raise AnchorVerificationError("Invalid anchor identifier")
    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=15.0, follow_redirects=False)
    try:
        response = client.get(
            ANCHOR_URL + "/v1/checkpoints/" + anchor_id,
            headers={"Authorization": "Bearer " + ANCHOR_TOKEN},
        )
        response.raise_for_status()
        receipt = response.json()
        if receipt.get("anchor_id") != anchor_id:
            raise AnchorVerificationError("Remote anchor identifier mismatch")
        verify_signed_receipt(receipt, public_key)
        checkpoint = receipt["checkpoint"]
        return {
            "valid": True,
            "anchor_id": anchor_id,
            "ledger_id": checkpoint["ledger_id"],
            "sequence_number": checkpoint["sequence_number"],
            "head_hash": checkpoint["head_hash"],
            "anchored_at": receipt["anchored_at"],
            "key_id": receipt["key_id"],
        }
    finally:
        if owns_client:
            client.close()
