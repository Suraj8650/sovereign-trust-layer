
import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from tenant_control_plane import authenticate_tenant as authenticate_managed_tenant

router = APIRouter()

DB_PATH = os.getenv(
    "APPROVAL_DB_PATH",
    "/var/lib/trust/approvals.db",
)

try:
    TENANT_API_KEYS = json.loads(
        os.getenv("TENANT_API_KEYS", "{}")
    )
except json.JSONDecodeError as exc:
    raise RuntimeError("TENANT_API_KEYS must be valid JSON") from exc

if not isinstance(TENANT_API_KEYS, dict):
    raise RuntimeError("TENANT_API_KEYS must be a JSON object")


class AgentRegistration(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    agent_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def get_db():
    path = Path(DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)

    db = sqlite3.connect(str(path), timeout=10)
    db.row_factory = sqlite3.Row
    return db


def initialize_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS agent_identities (
                identity_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                description TEXT,
                credential_hash TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(tenant_id, agent_id)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS agent_identity_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_identity_tenant
            ON agent_identities (tenant_id, status)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_identity_events
            ON agent_identity_events (tenant_id, agent_id, event_id)
        """)


initialize_db()


def authenticate_tenant(api_key):
    """
    Authenticate database-managed tenant credentials first.
    Legacy environment keys remain temporarily supported for CI migration.
    """
    try:
        return authenticate_managed_tenant(api_key)
    except HTTPException as managed_error:
        if managed_error.status_code != 401 or not api_key:
            raise

    for stored_key, tenant_id in TENANT_API_KEYS.items():
        if secrets.compare_digest(api_key, stored_key):
            return tenant_id

    raise HTTPException(
        status_code=401,
        detail="Invalid or inactive tenant API key",
    )


def credential_hash(credential):
    return hashlib.sha256(
        credential.encode("utf-8")
    ).hexdigest()


def create_credential():
    return "agt_" + secrets.token_urlsafe(32)


def verify_agent_credential(tenant_id, agent_id, credential):
    """
    Verify that an agent credential is valid, active,
    and belongs to the authenticated tenant.
    """

    if not tenant_id or not agent_id or not credential:
        raise HTTPException(
            status_code=401,
            detail="Agent credentials required",
        )

    try:
        with get_db() as db:
            row = db.execute("""
                SELECT credential_hash, status
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                agent_id,
            )).fetchone()

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Identity storage unavailable",
        ) from exc

    if row is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid agent credentials",
        )

    if row["status"] != "active":
        raise HTTPException(
            status_code=401,
            detail="Agent identity is not active",
        )

    supplied_hash = credential_hash(credential)

    if not secrets.compare_digest(
        supplied_hash,
        row["credential_hash"],
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid agent credentials",
        )

    return True


def record_event(db, tenant_id, agent_id, event_type):
    db.execute("""
        INSERT INTO agent_identity_events (
            tenant_id,
            agent_id,
            event_type,
            timestamp
        )
        VALUES (?, ?, ?, ?)
    """, (
        tenant_id,
        agent_id,
        event_type,
        now_utc(),
    ))


def identity_response(row):
    return {
        "agent_id": row["agent_id"],
        "tenant_id": row["tenant_id"],
        "display_name": row["display_name"],
        "description": row["description"],
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


@router.post("/v1/agents", status_code=status.HTTP_201_CREATED)
def register_agent(
    request: AgentRegistration,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)
    credential = create_credential()
    timestamp = now_utc()

    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")

            existing = db.execute("""
                SELECT agent_id
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                request.agent_id,
            )).fetchone()

            if existing:
                raise HTTPException(
                    status_code=409,
                    detail="Agent identity already exists",
                )

            db.execute("""
                INSERT INTO agent_identities (
                    tenant_id,
                    agent_id,
                    display_name,
                    description,
                    credential_hash,
                    status,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'active', ?, ?)
            """, (
                tenant_id,
                request.agent_id,
                request.display_name,
                request.description,
                credential_hash(credential),
                timestamp,
                timestamp,
            ))

            record_event(
                db,
                tenant_id,
                request.agent_id,
                "registered",
            )

            row = db.execute("""
                SELECT *
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                request.agent_id,
            )).fetchone()

    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Identity storage unavailable",
        ) from exc

    return {
        "identity": identity_response(row),
        "agent_credential": credential,
        "credential_notice": (
            "Store this credential securely. "
            "It is only returned during registration "
            "and credential rotation."
        ),
    }


@router.get("/v1/agents")
def list_agents(
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)

    try:
        with get_db() as db:
            rows = db.execute("""
                SELECT *
                FROM agent_identities
                WHERE tenant_id = ?
                ORDER BY identity_id
            """, (tenant_id,)).fetchall()

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Identity storage unavailable",
        ) from exc

    return {
        "agents": [
            identity_response(row)
            for row in rows
        ]
    }


@router.post("/v1/agents/{agent_id}/rotate")
def rotate_credential(
    agent_id: str,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)
    credential = create_credential()
    timestamp = now_utc()

    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")

            row = db.execute("""
                SELECT *
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                agent_id,
            )).fetchone()

            if row is None:
                raise HTTPException(
                    status_code=404,
                    detail="Agent identity not found",
                )

            if row["status"] != "active":
                raise HTTPException(
                    status_code=409,
                    detail="Cannot rotate a revoked identity",
                )

            db.execute("""
                UPDATE agent_identities
                SET credential_hash = ?, updated_at = ?
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                credential_hash(credential),
                timestamp,
                tenant_id,
                agent_id,
            ))

            record_event(
                db,
                tenant_id,
                agent_id,
                "credential_rotated",
            )

            updated = db.execute("""
                SELECT *
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                agent_id,
            )).fetchone()

    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Identity storage unavailable",
        ) from exc

    return {
        "identity": identity_response(updated),
        "agent_credential": credential,
        "credential_notice": (
            "The previous credential has been replaced."
        ),
    }


@router.post("/v1/agents/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)
    timestamp = now_utc()

    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")

            row = db.execute("""
                SELECT *
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                agent_id,
            )).fetchone()

            if row is None:
                raise HTTPException(
                    status_code=404,
                    detail="Agent identity not found",
                )

            if row["status"] == "revoked":
                raise HTTPException(
                    status_code=409,
                    detail="Agent identity already revoked",
                )

            db.execute("""
                UPDATE agent_identities
                SET status = 'revoked',
                    credential_hash = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                credential_hash(secrets.token_urlsafe(64)),
                timestamp,
                tenant_id,
                agent_id,
            ))

            record_event(
                db,
                tenant_id,
                agent_id,
                "revoked",
            )

            updated = db.execute("""
                SELECT *
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (
                tenant_id,
                agent_id,
            )).fetchone()

    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Identity storage unavailable",
        ) from exc

    return {
        "identity": identity_response(updated),
        "credential_revoked": True,
    }
