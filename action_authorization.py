

import hashlib
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import httpx
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field


router = APIRouter()

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")
APPROVAL_DB_PATH = os.getenv(
    "APPROVAL_DB_PATH",
    "/var/lib/trust/approvals.db"
)

try:
    TENANT_API_KEYS = json.loads(os.getenv("TENANT_API_KEYS", "{}"))
    ACTION_PERMISSIONS = json.loads(os.getenv("ACTION_PERMISSIONS", "[]"))
    APPROVER_API_KEYS = json.loads(os.getenv("APPROVER_API_KEYS", "{}"))
except json.JSONDecodeError:
    raise RuntimeError("Trust Layer configuration contains invalid JSON")

if not isinstance(TENANT_API_KEYS, dict):
    raise RuntimeError("TENANT_API_KEYS must be a JSON object")

if not isinstance(ACTION_PERMISSIONS, list):
    raise RuntimeError("ACTION_PERMISSIONS must be a JSON array")

if not isinstance(APPROVER_API_KEYS, dict):
    raise RuntimeError("APPROVER_API_KEYS must be a JSON object")

if not all(
    isinstance(key, str) and key
    and isinstance(value, str) and value
    for key, value in TENANT_API_KEYS.items()
):
    raise RuntimeError("Invalid TENANT_API_KEYS configuration")

if not all(
    isinstance(key, str) and key
    and isinstance(value, str) and value
    for key, value in APPROVER_API_KEYS.items()
):
    raise RuntimeError("Invalid APPROVER_API_KEYS configuration")

if not set(APPROVER_API_KEYS.values()).issubset(
    set(TENANT_API_KEYS.values())
):
    raise RuntimeError("Approver tenant must exist in TENANT_API_KEYS")


class ActionRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid"
    )

    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=512)
    jurisdiction: str = Field(min_length=1, max_length=32)
    risk_level: str
    context: str | None = Field(default=None, max_length=1000)

    def validate_risk(self):
        if self.risk_level not in {
            "low", "medium", "high", "critical"
        }:
            raise HTTPException(
                status_code=422,
                detail="Invalid risk_level"
            )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_database():
    path = Path(APPROVAL_DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(path),
        timeout=10
    )
    connection.row_factory = sqlite3.Row
    return connection


def initialize_approval_database():
    with get_database() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                resource_hash TEXT NOT NULL,
                jurisdiction TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('pending', 'approved', 'rejected')),
                reasons_json TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                created_at TEXT NOT NULL,
                decided_at TEXT,
                decided_by TEXT
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status
            ON approvals (tenant_id, status)
        """)


initialize_approval_database()


def authenticate_action_tenant(api_key):
    if not api_key:
        raise HTTPException(status_code=401, detail="API key required")

    for stored_key, tenant_id in TENANT_API_KEYS.items():
        if secrets.compare_digest(api_key, stored_key):
            return tenant_id

    raise HTTPException(status_code=401, detail="Invalid API key")


def authenticate_approver(api_key):
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="Approver API key required"
        )

    for stored_key, tenant_id in APPROVER_API_KEYS.items():
        if secrets.compare_digest(api_key, stored_key):
            return tenant_id

    raise HTTPException(
        status_code=401,
        detail="Invalid approver API key"
    )


def write_action_audit(
    tenant_id, request, decision, reasons, policy_version
):
    resource_hash = hashlib.sha256(
        request.resource.encode("utf-8")
    ).hexdigest()

    record = {
        "timestamp": utc_now(),
        "event": "action_authorization",
        "tenant_id": tenant_id,
        "agent_id": request.agent_id,
        "action": request.action,
        "resource_hash": resource_hash,
        "risk_level": request.risk_level,
        "decision": decision,
        "reasons": reasons,
        "policy_version": policy_version,
    }

    path = Path(AUDIT_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")


def create_pending_approval(
    tenant_id, request, reasons, policy_version
):
    approval_id = str(uuid.uuid4())

    resource_hash = hashlib.sha256(
        request.resource.encode("utf-8")
    ).hexdigest()

    with get_database() as connection:
        connection.execute(
            """
            INSERT INTO approvals (
                approval_id,
                tenant_id,
                agent_id,
                action,
                resource_hash,
                jurisdiction,
                risk_level,
                status,
                reasons_json,
                policy_version,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
            """,
            (
                approval_id,
                tenant_id,
                request.agent_id,
                request.action,
                resource_hash,
                request.jurisdiction,
                request.risk_level,
                json.dumps(reasons),
                policy_version,
                utc_now(),
            )
        )

    return approval_id


def approval_response(row):
    return {
        "approval_id": row["approval_id"],
        "tenant_id": row["tenant_id"],
        "agent_id": row["agent_id"],
        "action": row["action"],
        "resource_hash": row["resource_hash"],
        "jurisdiction": row["jurisdiction"],
        "risk_level": row["risk_level"],
        "status": row["status"],
        "reasons": json.loads(row["reasons_json"]),
        "policy_version": row["policy_version"],
        "created_at": row["created_at"],
        "decided_at": row["decided_at"],
    }


@router.post("/v1/authorize")
async def authorize_action(
    request: ActionRequest,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key"
    )
):
    tenant_id = authenticate_action_tenant(x_api_key)
    request.validate_risk()

    policy_input = {
        "input": {
            "tenant_id": tenant_id,
            "agent_id": request.agent_id,
            "action": request.action,
            "resource": request.resource,
            "jurisdiction": request.jurisdiction,
            "risk_level": request.risk_level,
            "permissions": ACTION_PERMISSIONS,
        }
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(
                f"{OPA_URL}/v1/data/trust/action_decision",
                json=policy_input
            )
            response.raise_for_status()
            body = response.json()
            result = body.get("result")

    except (httpx.HTTPError, ValueError):
        raise HTTPException(
            status_code=503,
            detail="Policy engine unavailable. Action blocked."
        )

    if (
        not isinstance(result, dict)
        or result.get("decision") not in {
            "allow", "require_approval", "deny"
        }
        or not isinstance(result.get("requires_approval"), bool)
        or not isinstance(result.get("reasons"), list)
        or not all(isinstance(item, str) for item in result["reasons"])
        or not isinstance(result.get("policy_version"), str)
    ):
        raise HTTPException(
            status_code=503,
            detail="Invalid policy response. Action blocked."
        )

    decision = result["decision"]
    reasons = result["reasons"]
    approval_id = None

    if decision == "require_approval":
        if result["requires_approval"] is not True:
            raise HTTPException(
                status_code=503,
                detail="Inconsistent approval policy response."
            )

        try:
            approval_id = create_pending_approval(
                tenant_id,
                request,
                reasons,
                result["policy_version"]
            )
        except sqlite3.Error:
            raise HTTPException(
                status_code=503,
                detail="Approval storage unavailable. Action blocked."
            )

    elif result["requires_approval"] is True:
        raise HTTPException(
            status_code=503,
            detail="Inconsistent policy response. Action blocked."
        )

    try:
        write_action_audit(
            tenant_id,
            request,
            decision,
            reasons,
            result["policy_version"]
        )
    except OSError:
        raise HTTPException(
            status_code=503,
            detail="Audit storage unavailable. Action blocked."
        )

    return {
        "decision": decision,
        "requires_approval": result["requires_approval"],
        "approval_id": approval_id,
        "reasons": reasons,
        "tenant_id": tenant_id,
        "policy_version": result["policy_version"],
        "action_executed": False,
    }


@router.get("/v1/approvals/{approval_id}")
async def get_approval(
    approval_id: str,
    x_approver_key: str | None = Header(
        default=None,
        alias="X-Approver-Key"
    )
):
    tenant_id = authenticate_approver(x_approver_key)

    try:
        with get_database() as connection:
            row = connection.execute(
                """
                SELECT * FROM approvals
                WHERE approval_id = ? AND tenant_id = ?
                """,
                (approval_id, tenant_id)
            ).fetchone()
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Approval storage unavailable."
        )

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Approval not found."
        )

    return approval_response(row)


@router.post("/v1/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: str,
    request: ApprovalDecisionRequest,
    x_approver_key: str | None = Header(
        default=None,
        alias="X-Approver-Key"
    )
):
    tenant_id = authenticate_approver(x_approver_key)

    new_status = (
        "approved" if request.decision == "approve"
        else "rejected"
    )
    decided_at = utc_now()

    try:
        with get_database() as connection:
            cursor = connection.execute(
                """
                UPDATE approvals
                SET status = ?, decided_at = ?, decided_by = ?
                WHERE approval_id = ?
                  AND tenant_id = ?
                  AND status = 'pending'
                """,
                (
                    new_status,
                    decided_at,
                    "authorized_approver",
                    approval_id,
                    tenant_id,
                )
            )

            if cursor.rowcount != 1:
                row = connection.execute(
                    """
                    SELECT status FROM approvals
                    WHERE approval_id = ? AND tenant_id = ?
                    """,
                    (approval_id, tenant_id)
                ).fetchone()

                if row is None:
                    raise HTTPException(
                        status_code=404,
                        detail="Approval not found."
                    )

                raise HTTPException(
                    status_code=409,
                    detail="Approval has already been decided."
                )

            row = connection.execute(
                """
                SELECT * FROM approvals
                WHERE approval_id = ? AND tenant_id = ?
                """,
                (approval_id, tenant_id)
            ).fetchone()

    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Approval storage unavailable."
        )

    return {
        **approval_response(row),
        "approval_recorded": True,
        "action_executed": False,
    }
