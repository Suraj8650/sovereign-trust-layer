import hashlib
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter()

DB_PATH = os.getenv("APPROVAL_DB_PATH", "/var/lib/trust/approvals.db")

try:
    TENANT_API_KEYS = json.loads(os.getenv("TENANT_API_KEYS", "{}"))
except json.JSONDecodeError as exc:
    raise RuntimeError("TENANT_API_KEYS must contain valid JSON") from exc

if not isinstance(TENANT_API_KEYS, dict) or not all(
    isinstance(key, str) and key and isinstance(value, str) and value
    for key, value in TENANT_API_KEYS.items()
):
    raise RuntimeError("TENANT_API_KEYS must map non-empty keys to tenant IDs")


class AgentRegistration(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    agent_id: str = Field(min_length=2, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    display_name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def db_connect():
    path = Path(DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_agent_tables():
    with db_connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS agent_identities (
                identity_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                description TEXT,
                credential_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                revoked_at TEXT,
                UNIQUE(tenant_id, agent_id)
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_identities_tenant_status
            ON agent_identities (tenant_id, status)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS agent_identity_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_identity_events_tenant
            ON agent_identity_events (tenant_id, event_id)
        """)


initialize_agent_tables()


def authenticate_tenant(api_key):
    if not api_key:
        raise HTTPException(status_code=401, detail="Tenant API key required")
    for stored_key, tenant_id in TENANT_API_KEYS.items():
        if secrets.compare_digest(api_key, stored_key):
            return tenant_id
    raise HTTPException(status_code=401, detail="Invalid tenant API key")


def credential_digest(secret_value):
    return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()


def record_event(db, row, event_type, tenant_id, details=None):
    db.execute("""
        INSERT INTO agent_identity_events (
            identity_id, tenant_id, agent_id, event_type,
            actor, timestamp, details_json
        )
        VALUES (?, ?, ?, ?, 'tenant_admin', ?, ?)
    """, (
        row["identity_id"], tenant_id, row["agent_id"],
        event_type, utc_now(), json.dumps(details or {})
    ))


def public_identity(row):
    return {
        "identity_id": row["identity_id"],
        "tenant_id": row["tenant_id"],
        "agent_id": row["agent_id"],
        "display_name": row["display_name"],
        "description": row["description"],
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "revoked_at": row["revoked_at"],
    }


@router.post("/v1/agents", status_code=201)
async def register_agent(
    request: AgentRegistration,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    identity_id = str(uuid.uuid4())
    agent_secret = "agt_" + secrets.token_urlsafe(32)
    now = utc_now()

    try:
        with db_connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                INSERT INTO agent_identities (
                    identity_id, tenant_id, agent_id, display_name,
                    description, credential_hash, status,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)
            """, (
                identity_id, tenant_id, request.agent_id,
                request.display_name, request.description,
                credential_digest(agent_secret), now, now
            ))
            row = db.execute("""
                SELECT * FROM agent_identities
                WHERE identity_id = ? AND tenant_id = ?
            """, (identity_id, tenant_id)).fetchone()
            record_event(db, row, "registered", tenant_id)
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="This agent_id is already registered for this tenant.",
        )
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Agent identity storage unavailable.",
        )

    # The plaintext credential is returned only at creation time.
    return {
        "identity": public_identity(row),
        "agent_credential": agent_secret,
        "credential_warning": "Copy this credential now. It cannot be retrieved later.",
    }


@router.get("/v1/agents")
async def list_agents(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    try:
        with db_connect() as db:
            rows = db.execute("""
                SELECT * FROM agent_identities
                WHERE tenant_id = ?
                ORDER BY created_at DESC
            """, (tenant_id,)).fetchall()
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Agent identity storage unavailable.",
        )

    return {
        "tenant_id": tenant_id,
        "agents": [public_identity(row) for row in rows],
        "count": len(rows),
    }


@router.post("/v1/agents/{agent_id}/revoke")
async def revoke_agent(
    agent_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    now = utc_now()

    try:
        with db_connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT * FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (tenant_id, agent_id)).fetchone()

            if row is None:
                raise HTTPException(status_code=404, detail="Agent not found.")

            if row["status"] == "revoked":
                raise HTTPException(status_code=409, detail="Agent is already revoked.")

            db.execute("""
                UPDATE agent_identities
                SET status = 'revoked', credential_hash = ?, updated_at = ?,
                    revoked_at = ?
                WHERE identity_id = ? AND tenant_id = ?
            """, (
                credential_digest(secrets.token_urlsafe(48)),
                now, now, row["identity_id"], tenant_id
            ))
            updated = db.execute("""
                SELECT * FROM agent_identities
                WHERE identity_id = ? AND tenant_id = ?
            """, (row["identity_id"], tenant_id)).fetchone()
            record_event(db, updated, "revoked", tenant_id)
    except HTTPException:
        raise
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Agent identity storage unavailable.",
        )

    return {
        "identity": public_identity(updated),
        "credential_revoked": True,
    }


@router.post("/v1/agents/{agent_id}/rotate")
async def rotate_agent_credential(
    agent_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    new_secret = "agt_" + secrets.token_urlsafe(32)
    now = utc_now()

    try:
        with db_connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT * FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (tenant_id, agent_id)).fetchone()

            if row is None:
                raise HTTPException(status_code=404, detail="Agent not found.")
            if row["status"] != "active":
                raise HTTPException(
                    status_code=409,
                    detail="A revoked agent cannot rotate credentials. Register a new identity.",
                )

            db.execute("""
                UPDATE agent_identities
                SET credential_hash = ?, updated_at = ?
                WHERE identity_id = ? AND tenant_id = ?
            """, (
                credential_digest(new_secret), now,
                row["identity_id"], tenant_id
            ))
            updated = db.execute("""
                SELECT * FROM agent_identities
                WHERE identity_id = ? AND tenant_id = ?
            """, (row["identity_id"], tenant_id)).fetchone()
            record_event(db, updated, "credential_rotated", tenant_id)
    except HTTPException:
        raise
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Agent identity storage unavailable.",
        )

    return {
        "identity": public_identity(updated),
        "agent_credential": new_secret,
        "credential_warning": "The previous credential is now invalid. Copy this one now.",
    }
