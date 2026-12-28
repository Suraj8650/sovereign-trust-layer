
import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

import httpx
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from tenant_control_plane import (
    authenticate_tenant,
    authenticate_approver,
    get_action_permissions,
    require_tenant_agent,
)
from agent_identity import verify_agent_credential

router = APIRouter()

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")
APPROVAL_DB_PATH = os.getenv(
    "APPROVAL_DB_PATH",
    "/var/lib/trust/approvals.db",
)
AUTHORIZATION_TTL_MINUTES = 15
SUPPORTED_DECISIONS = {"allow", "require_approval", "deny"}
SUPPORTED_RISKS = {"low", "medium", "high", "critical"}


class ActionRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=512)
    jurisdiction: str = Field(min_length=1, max_length=32)
    risk_level: str
    context: str | None = Field(default=None, max_length=1000)

    def validate_risk(self):
        if self.risk_level not in SUPPORTED_RISKS:
            raise HTTPException(
                status_code=422,
                detail="Invalid risk_level.",
            )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern="^(approve|reject)$")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_database():
    path = Path(APPROVAL_DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    """
    Create existing tables when absent.
    Only additive migration is performed.
    Existing records are never deleted or reset.
    """
    with get_database() as db:
        db.execute("""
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

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status
            ON approvals (tenant_id, status)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS approval_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                approval_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                decision TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_approval_events_id
            ON approval_events (approval_id, event_id)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS action_authorizations (
                authorization_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT,
                resource_hash TEXT NOT NULL,
                jurisdiction TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                decision TEXT NOT NULL,
                approval_id TEXT,
                policy_version TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)

        columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(action_authorizations)"
            ).fetchall()
        }

        if "resource" not in columns:
            db.execute(
                "ALTER TABLE action_authorizations ADD COLUMN resource TEXT"
            )

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_authorizations_tenant
            ON action_authorizations (tenant_id, authorization_id)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS action_executions (
                execution_id TEXT PRIMARY KEY,
                authorization_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('started', 'succeeded', 'failed')),
                result_json TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                UNIQUE(tenant_id, idempotency_key)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS execution_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                execution_id TEXT NOT NULL,
                authorization_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
        """)


initialize_database()


def resource_digest(resource):
    return hashlib.sha256(
        resource.encode("utf-8")
    ).hexdigest()


def authenticate_agent(tenant_id, agent_id, credential):
    """
    The tenant must already be authenticated.
    The agent credential must belong to that tenant and remain active.
    """
    if not credential:
        raise HTTPException(
            status_code=401,
            detail="X-Agent-Credential header is required.",
        )

    verify_agent_credential(
        tenant_id,
        agent_id,
        credential,
    )


def get_current_permissions(tenant_id, agent_id):
    """
    Read permissions from the managed database on every authorization
    and execution check. Never trust client-supplied permissions.
    """
    try:
        permissions = get_action_permissions(tenant_id)
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Permission storage unavailable. Action blocked.",
        ) from exc

    if not isinstance(permissions, list):
        raise HTTPException(
            status_code=503,
            detail="Invalid permission data. Action blocked.",
        )

    clean_permissions = []

    for permission in permissions:
        if not isinstance(permission, dict):
            continue

        if permission.get("tenant_id") != tenant_id:
            continue

        if permission.get("agent_id") != agent_id:
            continue

        if not all(
            isinstance(permission.get(field), str)
            and permission[field].strip()
            for field in ("tenant_id", "agent_id", "action", "resource")
        ):
            continue

        clean_permissions.append({
            "tenant_id": permission["tenant_id"],
            "agent_id": permission["agent_id"],
            "action": permission["action"],
            "resource": permission["resource"],
            "allow_high_risk": (
                permission.get("allow_high_risk") is True
            ),
        })

    return clean_permissions


def write_action_audit(
    tenant_id,
    agent_id,
    action,
    resource_hash,
    risk_level,
    decision,
    reasons,
    policy_version,
):
    record = {
        "timestamp": utc_now(),
        "event": "action_authorization",
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "action": action,
        "resource_hash": resource_hash,
        "risk_level": risk_level,
        "decision": decision,
        "reasons": reasons,
        "policy_version": policy_version,
    }

    path = Path(AUDIT_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")
        file.flush()
        os.fsync(file.fileno())


def validate_policy_result(result):
    if not isinstance(result, dict):
        raise HTTPException(
            status_code=503,
            detail="Invalid policy response. Action blocked.",
        )

    if result.get("decision") not in SUPPORTED_DECISIONS:
        raise HTTPException(
            status_code=503,
            detail="Invalid policy decision. Action blocked.",
        )

    if not isinstance(result.get("requires_approval"), bool):
        raise HTTPException(
            status_code=503,
            detail="Invalid approval requirement. Action blocked.",
        )

    if not isinstance(result.get("reasons"), list):
        raise HTTPException(
            status_code=503,
            detail="Invalid policy reasons. Action blocked.",
        )

    if not all(
        isinstance(item, str)
        for item in result["reasons"]
    ):
        raise HTTPException(
            status_code=503,
            detail="Invalid policy reasons. Action blocked.",
        )

    if (
        not isinstance(result.get("policy_version"), str)
        or not result["policy_version"].strip()
    ):
        raise HTTPException(
            status_code=503,
            detail="Invalid policy version. Action blocked.",
        )

    if (
        (result["decision"] == "require_approval")
        != result["requires_approval"]
    ):
        raise HTTPException(
            status_code=503,
            detail="Inconsistent policy response. Action blocked.",
        )

    return result


async def evaluate_policy(
    tenant_id,
    agent_id,
    action,
    resource,
    jurisdiction,
    risk_level,
    permissions,
):
    policy_input = {
        "input": {
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "action": action,
            "resource": resource,
            "jurisdiction": jurisdiction,
            "risk_level": risk_level,
            "permissions": permissions,
        }
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(
                f"{OPA_URL}/v1/data/trust/action_decision",
                json=policy_input,
            )
            response.raise_for_status()
            payload = response.json()

    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Policy engine unavailable. Action blocked.",
        ) from exc

    return validate_policy_result(
        payload.get("result") if isinstance(payload, dict) else None
    )


def create_pending_approval(
    db,
    tenant_id,
    request,
    reasons,
    policy_version,
):
    approval_id = str(uuid.uuid4())
    created_at = utc_now()

    db.execute("""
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
    """, (
        approval_id,
        tenant_id,
        request.agent_id,
        request.action,
        resource_digest(request.resource),
        request.jurisdiction,
        request.risk_level,
        json.dumps(reasons),
        policy_version,
        created_at,
    ))

    db.execute("""
        INSERT INTO approval_events (
            approval_id,
            tenant_id,
            event_type,
            actor_id,
            decision,
            timestamp
        )
        VALUES (?, ?, 'created', 'system', NULL, ?)
    """, (
        approval_id,
        tenant_id,
        created_at,
    ))

    return approval_id


def store_authorization(
    db,
    authorization_id,
    tenant_id,
    request,
    decision,
    approval_id,
    policy_version,
):
    created_at = datetime.now(timezone.utc)
    expires_at = (
        created_at
        + timedelta(minutes=AUTHORIZATION_TTL_MINUTES)
    ).isoformat()

    db.execute("""
        INSERT INTO action_authorizations (
            authorization_id,
            tenant_id,
            agent_id,
            action,
            resource,
            resource_hash,
            jurisdiction,
            risk_level,
            decision,
            approval_id,
            policy_version,
            created_at,
            expires_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        authorization_id,
        tenant_id,
        request.agent_id,
        request.action,
        request.resource,
        resource_digest(request.resource),
        request.jurisdiction,
        request.risk_level,
        decision,
        approval_id,
        policy_version,
        created_at.isoformat(),
        expires_at,
    ))

    return expires_at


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
        "decided_by": row["decided_by"],
    }


async def evaluate_current_policy(authorization):
    resource = authorization["resource"]

    if not isinstance(resource, str) or not resource:
        raise HTTPException(
            status_code=403,
            detail="Original resource unavailable. Execution blocked.",
        )

    if resource_digest(resource) != authorization["resource_hash"]:
        raise HTTPException(
            status_code=403,
            detail="Stored resource integrity check failed.",
        )

    permissions = get_current_permissions(
        authorization["tenant_id"],
        authorization["agent_id"],
    )

    return await evaluate_policy(
        tenant_id=authorization["tenant_id"],
        agent_id=authorization["agent_id"],
        action=authorization["action"],
        resource=resource,
        jurisdiction=authorization["jurisdiction"],
        risk_level=authorization["risk_level"],
        permissions=permissions,
    )


@router.post("/v1/authorize")
async def authorize_action(
    request: ActionRequest,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
    x_agent_credential: str | None = Header(
        default=None,
        alias="X-Agent-Credential",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)
    request.validate_risk()

    authenticate_agent(
        tenant_id,
        request.agent_id,
        x_agent_credential,
    )

    try:
        with get_database() as db:
            require_tenant_agent(
                db,
                tenant_id,
                request.agent_id,
            )
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Agent identity storage unavailable.",
        ) from exc

    permissions = get_current_permissions(
        tenant_id,
        request.agent_id,
    )

    result = await evaluate_policy(
        tenant_id=tenant_id,
        agent_id=request.agent_id,
        action=request.action,
        resource=request.resource,
        jurisdiction=request.jurisdiction,
        risk_level=request.risk_level,
        permissions=permissions,
    )

    decision = result["decision"]
    reasons = result["reasons"]
    authorization_id = str(uuid.uuid4())
    approval_id = None

    try:
        with get_database() as db:
            db.execute("BEGIN IMMEDIATE")

            if decision == "require_approval":
                approval_id = create_pending_approval(
                    db,
                    tenant_id,
                    request,
                    reasons,
                    result["policy_version"],
                )

            expires_at = store_authorization(
                db,
                authorization_id,
                tenant_id,
                request,
                decision,
                approval_id,
                result["policy_version"],
            )

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Authorization storage unavailable. Action blocked.",
        ) from exc

    try:
        write_action_audit(
            tenant_id,
            request.agent_id,
            request.action,
            resource_digest(request.resource),
            request.risk_level,
            decision,
            reasons,
            result["policy_version"],
        )
    except OSError as exc:
        raise HTTPException(
            status_code=503,
            detail="Audit storage unavailable. Action blocked.",
        ) from exc

    return {
        "authorization_id": authorization_id,
        "decision": decision,
        "requires_approval": result["requires_approval"],
        "approval_id": approval_id,
        "expires_at": expires_at,
        "reasons": reasons,
        "tenant_id": tenant_id,
        "policy_version": result["policy_version"],
        "action_executed": False,
    }


@router.get("/v1/approvals/{approval_id}")
async def get_approval(
    approval_id: str,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
    x_approver_key: str | None = Header(
        default=None,
        alias="X-Approver-Key",
    ),
):
    if bool(x_api_key) == bool(x_approver_key):
        raise HTTPException(
            status_code=401,
            detail="Provide exactly one tenant or approver credential.",
        )

    if x_api_key:
        tenant_id = authenticate_tenant(x_api_key)
    else:
        tenant_id, _ = authenticate_approver(x_approver_key)

    try:
        with get_database() as db:
            row = db.execute("""
                SELECT *
                FROM approvals
                WHERE approval_id = ?
                  AND tenant_id = ?
            """, (
                approval_id,
                tenant_id,
            )).fetchone()

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Approval storage unavailable.",
        ) from exc

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Approval not found.",
        )

    return approval_response(row)


@router.post("/v1/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: str,
    request: ApprovalDecisionRequest,
    x_approver_key: str | None = Header(
        default=None,
        alias="X-Approver-Key",
    ),
):
    tenant_id, approver_id = authenticate_approver(
        x_approver_key
    )

    new_status = (
        "approved"
        if request.decision == "approve"
        else "rejected"
    )
    decided_at = utc_now()

    try:
        with get_database() as db:
            db.execute("BEGIN IMMEDIATE")

            cursor = db.execute("""
                UPDATE approvals
                SET status = ?,
                    decided_at = ?,
                    decided_by = ?
                WHERE approval_id = ?
                  AND tenant_id = ?
                  AND status = 'pending'
            """, (
                new_status,
                decided_at,
                approver_id,
                approval_id,
                tenant_id,
            ))

            if cursor.rowcount != 1:
                existing = db.execute("""
                    SELECT status
                    FROM approvals
                    WHERE approval_id = ?
                      AND tenant_id = ?
                """, (
                    approval_id,
                    tenant_id,
                )).fetchone()

                if existing is None:
                    raise HTTPException(
                        status_code=404,
                        detail="Approval not found.",
                    )

                raise HTTPException(
                    status_code=409,
                    detail="Approval has already been decided.",
                )

            db.execute("""
                INSERT INTO approval_events (
                    approval_id,
                    tenant_id,
                    event_type,
                    actor_id,
                    decision,
                    timestamp
                )
                VALUES (?, ?, 'decision', ?, ?, ?)
            """, (
                approval_id,
                tenant_id,
                approver_id,
                new_status,
                decided_at,
            ))

            row = db.execute("""
                SELECT *
                FROM approvals
                WHERE approval_id = ?
                  AND tenant_id = ?
            """, (
                approval_id,
                tenant_id,
            )).fetchone()

    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Approval storage unavailable.",
        ) from exc

    return {
        **approval_response(row),
        "approval_recorded": True,
        "action_executed": False,
    }


@router.post("/v1/execute/{authorization_id}")
async def execute_authorized_action(
    authorization_id: str,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
    x_agent_credential: str | None = Header(
        default=None,
        alias="X-Agent-Credential",
    ),
    idempotency_key: str | None = Header(
        default=None,
        alias="Idempotency-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)

    if (
        not idempotency_key
        or len(idempotency_key) > 200
        or not idempotency_key.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="A valid Idempotency-Key header is required.",
        )

    try:
        with get_database() as db:
            authorization = db.execute("""
                SELECT *
                FROM action_authorizations
                WHERE authorization_id = ?
                  AND tenant_id = ?
            """, (
                authorization_id,
                tenant_id,
            )).fetchone()

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Authorization storage unavailable.",
        ) from exc

    if authorization is None:
        raise HTTPException(
            status_code=404,
            detail="Authorization not found.",
        )

    authenticate_agent(
        tenant_id,
        authorization["agent_id"],
        x_agent_credential,
    )

    try:
        with get_database() as db:
            require_tenant_agent(
                db,
                tenant_id,
                authorization["agent_id"],
            )
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Agent identity storage unavailable.",
        ) from exc

    if authorization["decision"] == "deny":
        raise HTTPException(
            status_code=403,
            detail="Denied actions cannot execute.",
        )

    if authorization["decision"] not in {
        "allow",
        "require_approval",
    }:
        raise HTTPException(
            status_code=403,
            detail="Invalid authorization state.",
        )

    try:
        expiry = datetime.fromisoformat(
            authorization["expires_at"]
        )

        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)

    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=403,
            detail="Invalid authorization expiry. Execution blocked.",
        ) from exc

    if datetime.now(timezone.utc) >= expiry:
        raise HTTPException(
            status_code=410,
            detail="Authorization expired.",
        )

    approval = None

    if authorization["approval_id"]:
        try:
            with get_database() as db:
                approval = db.execute("""
                    SELECT *
                    FROM approvals
                    WHERE approval_id = ?
                      AND tenant_id = ?
                """, (
                    authorization["approval_id"],
                    tenant_id,
                )).fetchone()

        except sqlite3.Error as exc:
            raise HTTPException(
                status_code=503,
                detail="Approval storage unavailable.",
            ) from exc

        if approval is None:
            raise HTTPException(
                status_code=403,
                detail="Required approval is missing.",
            )

        if approval["status"] == "pending":
            raise HTTPException(
                status_code=409,
                detail="Human approval is still pending.",
            )

        if approval["status"] != "approved":
            raise HTTPException(
                status_code=403,
                detail="Approval was rejected.",
            )

        if (
            approval["agent_id"] != authorization["agent_id"]
            or approval["action"] != authorization["action"]
            or approval["resource_hash"] != authorization["resource_hash"]
            or approval["risk_level"] != authorization["risk_level"]
            or approval["jurisdiction"] != authorization["jurisdiction"]
        ):
            raise HTTPException(
                status_code=403,
                detail="Approval does not match this action.",
            )

    elif authorization["decision"] == "require_approval":
        raise HTTPException(
            status_code=403,
            detail="Required approval is missing.",
        )

    current_policy = await evaluate_current_policy(
        authorization
    )

    if current_policy["decision"] == "deny":
        raise HTTPException(
            status_code=403,
            detail="Current policy denies this action. Execution blocked.",
        )

    if current_policy["decision"] == "require_approval":
        if approval is None or approval["status"] != "approved":
            raise HTTPException(
                status_code=403,
                detail="Current policy requires human approval.",
            )

        if (
            approval["policy_version"]
            != current_policy["policy_version"]
        ):
            raise HTTPException(
                status_code=403,
                detail="Approval policy version is outdated.",
            )

    if current_policy["decision"] == "allow":
        if authorization["decision"] == "require_approval":
            if approval is None or approval["status"] != "approved":
                raise HTTPException(
                    status_code=403,
                    detail="Previously required approval is missing.",
                )

    # No real-world action adapter is enabled in this version.
    # Keep the existing safe simulation behavior.
    if authorization["action"] != "send_email":
        raise HTTPException(
            status_code=422,
            detail="No execution adapter is configured for this action.",
        )

    execution_id = str(uuid.uuid4())
    created_at = utc_now()

    try:
        with get_database() as db:
            db.execute("BEGIN IMMEDIATE")

            existing = db.execute("""
                SELECT *
                FROM action_executions
                WHERE authorization_id = ?
            """, (
                authorization_id,
            )).fetchone()

            if existing is not None:
                if existing["idempotency_key"] != idempotency_key:
                    raise HTTPException(
                        status_code=409,
                        detail="This authorization already has an execution record.",
                    )

                if existing["status"] == "succeeded":
                    return {
                        "execution_id": existing["execution_id"],
                        "authorization_id": authorization_id,
                        "execution_status": "succeeded",
                        "result": json.loads(existing["result_json"]),
                        "replayed": True,
                    }

                raise HTTPException(
                    status_code=409,
                    detail="Execution already started; duplicate execution blocked.",
                )

            key_used = db.execute("""
                SELECT execution_id
                FROM action_executions
                WHERE tenant_id = ?
                  AND idempotency_key = ?
            """, (
                tenant_id,
                idempotency_key,
            )).fetchone()

            if key_used is not None:
                raise HTTPException(
                    status_code=409,
                    detail="Idempotency key has already been used.",
                )

            db.execute("""
                INSERT INTO action_executions (
                    execution_id,
                    authorization_id,
                    tenant_id,
                    idempotency_key,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, 'started', ?)
            """, (
                execution_id,
                authorization_id,
                tenant_id,
                idempotency_key,
                created_at,
            ))

            db.execute("""
                INSERT INTO execution_events (
                    execution_id,
                    authorization_id,
                    tenant_id,
                    event_type,
                    timestamp,
                    details_json
                )
                VALUES (?, ?, ?, 'execution_started', ?, '{}')
            """, (
                execution_id,
                authorization_id,
                tenant_id,
                created_at,
            ))

    except HTTPException:
        raise
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409,
            detail="Duplicate execution blocked.",
        ) from exc
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Execution storage unavailable.",
        ) from exc

    result = {
        "mode": "simulation",
        "action": authorization["action"],
        "accepted": True,
        "side_effect_performed": False,
        "message": "Simulation completed. No email was sent.",
    }

    completed_at = utc_now()

    try:
        with get_database() as db:
            cursor = db.execute("""
                UPDATE action_executions
                SET status = 'succeeded',
                    result_json = ?,
                    completed_at = ?
                WHERE execution_id = ?
                  AND tenant_id = ?
                  AND status = 'started'
            """, (
                json.dumps(result),
                completed_at,
                execution_id,
                tenant_id,
            ))

            if cursor.rowcount != 1:
                raise sqlite3.Error(
                    "Execution state could not be updated."
                )

            db.execute("""
                INSERT INTO execution_events (
                    execution_id,
                    authorization_id,
                    tenant_id,
                    event_type,
                    timestamp,
                    details_json
                )
                VALUES (?, ?, ?, 'execution_succeeded', ?, ?)
            """, (
                execution_id,
                authorization_id,
                tenant_id,
                completed_at,
                json.dumps(result),
            ))

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Execution result could not be recorded.",
        ) from exc

    return {
        "execution_id": execution_id,
        "authorization_id": authorization_id,
        "execution_status": "succeeded",
        "result": result,
        "replayed": False,
    }
