"""Bounded, non-transitive agent-to-agent authority delegation.

Delegations are created by the tenant control plane, not by an agent. A grant
can only reference an existing direct permission and an active delegate identity.
"""
import os
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from gateway_database import connect_gateway_db, postgres_enabled
from identity_auth import authenticate_tenant
from audit_integrity import append_audit_event
from postgres_audit_integrity import append_postgres_audit_event

router = APIRouter()
DB_PATH = os.getenv("APPROVAL_DB_PATH", "/var/lib/trust/approvals.db")
MAX_DELEGATION_HOURS = 24


def get_db():
    return connect_gateway_db(path=DB_PATH, timeout=10)


def now_utc():
    return datetime.now(timezone.utc)


def append_event(db, tenant_id, actor_id, event_type, payload, timestamp):
    fn = append_postgres_audit_event if postgres_enabled() else append_audit_event
    fn(db, event_type, tenant_id, actor_id, payload, timestamp)


def initialize_db():
    if postgres_enabled():
        with get_db() as db:
            rows = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_name = 'agent_delegations'"
            ).fetchall()
            if not rows:
                raise RuntimeError(
                    "PostgreSQL delegation schema is missing; apply migration 006"
                )
        return
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS agent_delegations (
                delegation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                source_permission_id TEXT NOT NULL,
                delegator_agent_id TEXT NOT NULL,
                delegate_agent_id TEXT NOT NULL,
                created_by TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked', 'expired')),
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_delegations_delegate
            ON agent_delegations(tenant_id, delegate_agent_id, status, expires_at)
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_delegations_source
            ON agent_delegations(tenant_id, source_permission_id, status)
        """)


initialize_db()


class DelegationCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    source_permission_id: str = Field(min_length=1, max_length=128)
    delegate_agent_id: str = Field(min_length=1, max_length=128)
    expires_at: datetime


def get_delegated_action_permissions(tenant_id, delegate_agent_id):
    """Return only live grants derived from active direct permissions.

    A delegation never becomes a source permission, so delegation chains are
    impossible. Revoking the source permission or either identity removes the
    derived grant immediately at the next authorization check.
    """
    now = now_utc().isoformat()
    try:
        with get_db() as db:
            rows = db.execute("""
                SELECT p.tenant_id, d.delegate_agent_id AS agent_id,
                       p.action, p.resource, p.purpose, p.allow_high_risk
                FROM agent_delegations d
                JOIN action_permissions p
                  ON p.permission_id = d.source_permission_id
                 AND p.tenant_id = d.tenant_id
                JOIN agent_identities parent
                  ON parent.tenant_id = d.tenant_id
                 AND parent.agent_id = d.delegator_agent_id
                JOIN agent_identities child
                  ON child.tenant_id = d.tenant_id
                 AND child.agent_id = d.delegate_agent_id
                WHERE d.tenant_id = ?
                  AND d.delegate_agent_id = ?
                  AND d.status = 'active'
                  AND d.expires_at > ?
                  AND p.status = 'active'
                  AND parent.status = 'active'
                  AND child.status = 'active'
            """, (tenant_id, delegate_agent_id, now)).fetchall()
        return [
            {
                "tenant_id": row["tenant_id"],
                "agent_id": row["agent_id"],
                "action": row["action"],
                "resource": row["resource"],
                "purpose": row["purpose"],
                "allow_high_risk": bool(row["allow_high_risk"]),
            }
            for row in rows
        ]
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Delegation storage unavailable. Action blocked.",
        ) from exc


@router.post("/v1/control/delegations", status_code=status.HTTP_201_CREATED)
def create_delegation(
    request: DelegationCreateRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    expiry = request.expires_at
    if expiry.tzinfo is None or expiry.utcoffset() is None:
        raise HTTPException(status_code=422, detail="expires_at must include a timezone.")
    expiry = expiry.astimezone(timezone.utc)
    now = now_utc()
    if expiry <= now or expiry > now + timedelta(hours=MAX_DELEGATION_HOURS):
        raise HTTPException(
            status_code=422,
            detail="Delegation expiry must be in the next 24 hours.",
        )

    delegation_id = str(uuid.uuid4())
    timestamp = now.isoformat()
    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            source = db.execute("""
                SELECT permission_id, agent_id, action, resource, purpose, allow_high_risk
                FROM action_permissions
                WHERE permission_id = ? AND tenant_id = ? AND status = 'active'
            """, (request.source_permission_id, tenant_id)).fetchone()
            if source is None:
                raise HTTPException(status_code=404, detail="Active source permission not found.")
            if source["agent_id"] == request.delegate_agent_id:
                raise HTTPException(status_code=422, detail="An agent cannot delegate to itself.")
            parent = db.execute("""
                SELECT status FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (tenant_id, source["agent_id"])).fetchone()
            child = db.execute("""
                SELECT status FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (tenant_id, request.delegate_agent_id)).fetchone()
            if parent is None or parent["status"] != "active":
                raise HTTPException(status_code=409, detail="Delegating agent identity is not active.")
            if child is None or child["status"] != "active":
                raise HTTPException(status_code=404, detail="Delegate agent identity is not active.")
            db.execute("""
                INSERT INTO agent_delegations (
                    delegation_id, tenant_id, source_permission_id,
                    delegator_agent_id, delegate_agent_id, created_by,
                    expires_at, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)
            """, (
                delegation_id, tenant_id, source["permission_id"],
                source["agent_id"], request.delegate_agent_id, tenant_id,
                expiry.isoformat(), timestamp,
            ))
            append_event(
                db, tenant_id, tenant_id, "agent_delegation.created",
                {
                    "delegation_id": delegation_id,
                    "source_permission_id": source["permission_id"],
                    "delegator_agent_id": source["agent_id"],
                    "delegate_agent_id": request.delegate_agent_id,
                    "action": source["action"],
                    "resource": source["resource"],
                    "purpose": source["purpose"],
                    "expires_at": expiry.isoformat(),
                },
                timestamp,
            )
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Delegation storage unavailable.") from exc

    return {
        "delegation_id": delegation_id,
        "delegator_agent_id": source["agent_id"],
        "delegate_agent_id": request.delegate_agent_id,
        "action": source["action"],
        "resource": source["resource"],
        "purpose": source["purpose"],
        "expires_at": expiry.isoformat(),
        "status": "active",
        "delegation_is_transitive": False,
    }


@router.get("/v1/control/delegations")
def list_delegations(x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    tenant_id = authenticate_tenant(x_api_key)
    now = now_utc().isoformat()
    try:
        with get_db() as db:
            rows = db.execute("""
                SELECT delegation_id, source_permission_id, delegator_agent_id,
                       delegate_agent_id, expires_at, status, created_at, revoked_at
                FROM agent_delegations
                WHERE tenant_id = ?
                ORDER BY created_at DESC
            """, (tenant_id,)).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            if item["status"] == "active" and item["expires_at"] <= now:
                item["status"] = "expired"
            items.append(item)
        return {"delegations": items}
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Delegation storage unavailable.") from exc


@router.delete("/v1/control/delegations/{delegation_id}")
def revoke_delegation(
    delegation_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    timestamp = now_utc().isoformat()
    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT delegator_agent_id, delegate_agent_id, source_permission_id, status
                FROM agent_delegations
                WHERE delegation_id = ? AND tenant_id = ?
            """, (delegation_id, tenant_id)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Delegation not found.")
            if row["status"] != "active":
                raise HTTPException(status_code=409, detail="Delegation is not active.")
            db.execute("""
                UPDATE agent_delegations
                SET status = 'revoked', revoked_at = ?
                WHERE delegation_id = ? AND tenant_id = ? AND status = 'active'
            """, (timestamp, delegation_id, tenant_id))
            append_event(
                db, tenant_id, tenant_id, "agent_delegation.revoked",
                {
                    "delegation_id": delegation_id,
                    "source_permission_id": row["source_permission_id"],
                    "delegator_agent_id": row["delegator_agent_id"],
                    "delegate_agent_id": row["delegate_agent_id"],
                },
                timestamp,
            )
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Delegation storage unavailable.") from exc
    return {"delegation_id": delegation_id, "status": "revoked"}
