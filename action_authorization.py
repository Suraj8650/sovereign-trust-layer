

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from gateway_database import connect_gateway_db, postgres_enabled
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter()

from identity_auth import (
    authenticate_tenant,
    authenticate_approver,
    verify_agent,
    ALLOW_LEGACY_ENV_CREDENTIALS,
)
from tenant_control_plane import get_action_permissions, tenant_is_managed
from delegated_authority import get_delegated_action_permissions
from audit_integrity import append_audit_event, initialize_audit_schema, record_audit_event
from action_adapters import ActionExecutionContext, AdapterExecutionError, get_action_adapter
from execution_outbox import enqueue_execution, claim_pending_execution, mark_dispatching

OPA_URL = os.getenv("OPA_URL", "http://127.0.0.1:8181").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")
AUDIT_PSEUDONYM_KEY = os.getenv("AUDIT_PSEUDONYM_KEY", "")
APPROVAL_DB_PATH = os.getenv(
    "APPROVAL_DB_PATH", "/var/lib/trust/approvals.db"
)
AUTHORIZATION_TTL_MINUTES = 15

try:
    TENANT_API_KEYS = json.loads(os.getenv("TENANT_API_KEYS", "{}"))
    ACTION_PERMISSIONS = json.loads(os.getenv("ACTION_PERMISSIONS", "[]"))
    APPROVER_API_KEYS = json.loads(os.getenv("APPROVER_API_KEYS", "{}"))
except json.JSONDecodeError as exc:
    raise RuntimeError("Trust Layer configuration contains invalid JSON") from exc

if not isinstance(TENANT_API_KEYS, dict):
    raise RuntimeError("TENANT_API_KEYS must be a JSON object")
if not isinstance(ACTION_PERMISSIONS, list):
    raise RuntimeError("ACTION_PERMISSIONS must be a JSON array")
if not isinstance(APPROVER_API_KEYS, dict):
    raise RuntimeError("APPROVER_API_KEYS must be a JSON object")

if not all(
    isinstance(key, str) and key and isinstance(value, str) and value
    for key, value in TENANT_API_KEYS.items()
):
    raise RuntimeError("Invalid TENANT_API_KEYS configuration")

for key, identity in APPROVER_API_KEYS.items():
    if (
        not isinstance(key, str)
        or not key
        or not isinstance(identity, dict)
        or not isinstance(identity.get("tenant_id"), str)
        or not identity["tenant_id"]
        or not isinstance(identity.get("approver_id"), str)
        or not identity["approver_id"]
    ):
        raise RuntimeError("Invalid APPROVER_API_KEYS configuration")

if not {
    value["tenant_id"] for value in APPROVER_API_KEYS.values()
}.issubset(set(TENANT_API_KEYS.values())):
    raise RuntimeError("Approver tenant must exist in TENANT_API_KEYS")


def permissions_for_tenant(tenant_id, agent_id=None):
    """Resolve permissions from the tenant's database-backed control plane.

    Environment permissions are retained only for explicitly enabled local
    legacy tenants. A managed tenant with zero active permissions stays denied.
    Database errors fail closed and never trigger the legacy fallback.
    """
    try:
        if tenant_is_managed(tenant_id):
            direct = get_action_permissions(tenant_id)
            delegated = (
                get_delegated_action_permissions(tenant_id, agent_id)
                if agent_id is not None else []
            )
            return direct + delegated
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Permission storage unavailable. Action blocked.",
        ) from exc

    if ALLOW_LEGACY_ENV_CREDENTIALS:
        return [
            permission
            for permission in ACTION_PERMISSIONS
            if isinstance(permission, dict)
            and permission.get("tenant_id") == tenant_id
        ]

    return []


class ActionRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=512)
    jurisdiction: str = Field(min_length=1, max_length=32)
    risk_level: str
    purpose: str = Field(default="", max_length=256)
    context: str | None = Field(default=None, max_length=1000)
    action_arguments: dict[str, Any] = Field(default_factory=dict)

    def validate_risk(self):
        if self.risk_level not in {"low", "medium", "high", "critical"}:
            raise HTTPException(status_code=422, detail="Invalid risk_level")


class ExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_arguments: dict[str, Any] = Field(default_factory=dict)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_database():
    return connect_gateway_db(path=APPROVAL_DB_PATH, timeout=10)


def initialize_database():
    if postgres_enabled():
        db = get_database()
        try:
            rows = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public'"
            ).fetchall()
            required = {
                "approvals", "approval_events", "action_authorizations",
                "action_executions", "execution_events", "audit_events",
                "audit_chain_state", "audit_anchor_receipts",
            }
            found = {row["table_name"] for row in rows}
            if not required.issubset(found):
                raise RuntimeError(
                    "PostgreSQL authorization schema is incomplete; apply reviewed migrations"
                )
            columns = db.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'action_authorizations'"
            ).fetchall()
            column_names = {row["column_name"] for row in columns}
            required_columns = {
                "resource", "request_digest", "action_arguments_json", "purpose"
            }
            if not required_columns.issubset(column_names):
                raise RuntimeError(
                    "PostgreSQL action_authorizations digest/purpose schema is missing; apply migrations 003 and 005"
                )
            approval_columns = db.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'approvals'"
            ).fetchall()
            if not {"request_digest", "action_arguments_json", "purpose"}.issubset(
                {row["column_name"] for row in approval_columns}
            ):
                raise RuntimeError(
                    "PostgreSQL approvals digest/purpose schema is missing; apply migrations 003 and 005"
                )
        finally:
            db.close()
        return
    with get_database() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                purpose TEXT NOT NULL DEFAULT '',
                resource_hash TEXT NOT NULL,
                jurisdiction TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('pending', 'approved', 'rejected')),
                reasons_json TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                request_digest TEXT NOT NULL DEFAULT '',
                action_arguments_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                decided_at TEXT,
                decided_by TEXT
            )
        """)
        approval_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(approvals)").fetchall()
        }
        if "request_digest" not in approval_columns:
            db.execute("ALTER TABLE approvals ADD COLUMN request_digest TEXT NOT NULL DEFAULT ''")
        if "action_arguments_json" not in approval_columns:
            db.execute("ALTER TABLE approvals ADD COLUMN action_arguments_json TEXT NOT NULL DEFAULT '{}'")
        if "purpose" not in approval_columns:
            db.execute("ALTER TABLE approvals ADD COLUMN purpose TEXT NOT NULL DEFAULT ''")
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
                purpose TEXT NOT NULL DEFAULT '',
                resource TEXT,
                resource_hash TEXT NOT NULL,
                jurisdiction TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                decision TEXT NOT NULL,
                approval_id TEXT,
                policy_version TEXT NOT NULL,
                request_digest TEXT NOT NULL DEFAULT '',
                action_arguments_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)

        # Additive migration: preserve existing authorization records.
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
        if "request_digest" not in columns:
            db.execute(
                "ALTER TABLE action_authorizations ADD COLUMN request_digest TEXT NOT NULL DEFAULT ''"
            )
        if "action_arguments_json" not in columns:
            db.execute(
                "ALTER TABLE action_authorizations ADD COLUMN action_arguments_json TEXT NOT NULL DEFAULT '{}'"
            )
        if "purpose" not in columns:
            db.execute(
                "ALTER TABLE action_authorizations ADD COLUMN purpose TEXT NOT NULL DEFAULT ''"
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
        initialize_audit_schema(db)


initialize_database()


def resource_digest(resource):
    return hashlib.sha256(resource.encode("utf-8")).hexdigest()


def canonical_action_arguments(arguments):
    try:
        encoded = json.dumps(
            arguments, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail="Action arguments must be valid JSON values.",
        ) from exc
    if len(encoded.encode("utf-8")) > 16384:
        raise HTTPException(
            status_code=413,
            detail="Action arguments exceed the 16 KiB limit.",
        )
    return encoded


def action_request_digest(
    tenant_id, agent_id, action, resource, jurisdiction,
    risk_level, policy_version, action_arguments_json, purpose="",
):
    envelope = {
        "schema": "sovereign-action-envelope-v2",
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "jurisdiction": jurisdiction,
        "risk_level": risk_level,
        "policy_version": policy_version,
        "purpose": purpose,
        "action_arguments": json.loads(action_arguments_json),
    }
    canonical = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_stored_action_digest(row):
    stored_arguments_json = row["action_arguments_json"]
    try:
        decoded_arguments = json.loads(stored_arguments_json)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=403,
            detail="Stored action arguments are invalid. Execution blocked.",
        ) from exc
    canonical_stored_arguments = canonical_action_arguments(decoded_arguments)
    if canonical_stored_arguments != stored_arguments_json:
        raise HTTPException(
            status_code=403,
            detail="Stored action arguments are not canonical. Execution blocked.",
        )
    expected = action_request_digest(
        row["tenant_id"], row["agent_id"], row["action"], row["resource"],
        row["jurisdiction"], row["risk_level"], row["policy_version"],
        canonical_stored_arguments, row["purpose"],
    )
    if not row["request_digest"] or not secrets.compare_digest(
        expected, row["request_digest"]
    ):
        raise HTTPException(
            status_code=403,
            detail="Stored action digest verification failed. Execution blocked.",
        )
    return canonical_stored_arguments


def audit_reference(value):
    if not AUDIT_PSEUDONYM_KEY:
        raise RuntimeError("AUDIT_PSEUDONYM_KEY must be configured")
    return hmac.new(AUDIT_PSEUDONYM_KEY.encode("utf-8"), str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def write_action_audit(
    tenant_id, agent_id, action, resource_hash,
    risk_level, decision, reasons, policy_version, request_digest
):
    record = {
        "timestamp": utc_now(),
        "event": "action_authorization",
        "tenant_ref": audit_reference(tenant_id),
        "agent_ref": audit_reference(agent_id),
        "action_ref": audit_reference(action),
        "resource_hash": resource_hash,
        "risk_level": risk_level,
        "decision": decision,
        "reason_count": len(reasons) if isinstance(reasons, list) else 0,
        "policy_version": policy_version,
    }
    path = Path(AUDIT_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")


def audit_action_payload_mismatch(tenant_id, authorization, supplied_digest):
    timestamp = utc_now()
    with get_database() as db:
        append_audit_event(
            db,
            "action.payload_mismatch",
            tenant_id,
            authorization["agent_id"],
            {
                "authorization_id": authorization["authorization_id"],
                "expected_request_digest": authorization["request_digest"],
                "supplied_request_digest": supplied_digest,
                "reason": "action_arguments_mismatch",
            },
            timestamp,
        )
    write_action_audit(
        tenant_id,
        authorization["agent_id"],
        authorization["action"],
        authorization["resource_hash"],
        authorization["risk_level"],
        "deny",
        ["action_arguments_mismatch"],
        authorization["policy_version"],
        authorization["request_digest"],
    )


def create_pending_approval(
    tenant_id, request, reasons, policy_version,
    request_digest, action_arguments_json,
):
    approval_id = str(uuid.uuid4())
    created_at = utc_now()

    with get_database() as db:
        db.execute("""
            INSERT INTO approvals (
                approval_id, tenant_id, agent_id, action, purpose,
                resource_hash, jurisdiction, risk_level, status,
                reasons_json, policy_version, request_digest,
                action_arguments_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
        """, (
            approval_id, tenant_id, request.agent_id, request.action,
            request.purpose, resource_digest(request.resource), request.jurisdiction,
            request.risk_level, json.dumps(reasons), policy_version,
            request_digest, action_arguments_json, created_at
        ))
        db.execute("""
            INSERT INTO approval_events (
                approval_id, tenant_id, event_type,
                actor_id, decision, timestamp
            )
            VALUES (?, ?, 'created', 'system', NULL, ?)
        """, (approval_id, tenant_id, created_at))
        append_audit_event(
            db, "approval.created", tenant_id, "system",
            {"approval_id": approval_id, "agent_id": request.agent_id,
             "action": request.action, "risk_level": request.risk_level,
             "resource_hash": resource_digest(request.resource),
             "request_digest": request_digest},
            created_at,
        )

    return approval_id


def store_authorization(
    authorization_id, tenant_id, request, decision,
    approval_id, policy_version, reasons, request_digest,
    action_arguments_json
):
    created_at = datetime.now(timezone.utc)
    expires_at = (
        created_at + timedelta(minutes=AUTHORIZATION_TTL_MINUTES)
    ).isoformat()

    with get_database() as db:
        db.execute("""
            INSERT INTO action_authorizations (
                authorization_id, tenant_id, agent_id, action, purpose,
                resource, resource_hash, jurisdiction, risk_level, decision,
                approval_id, policy_version, request_digest,
                action_arguments_json, created_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            authorization_id, tenant_id, request.agent_id,
            request.action, request.purpose, request.resource,
            resource_digest(request.resource),
            request.jurisdiction, request.risk_level, decision,
            approval_id, policy_version, request_digest,
            action_arguments_json, created_at.isoformat(), expires_at
        ))
        append_audit_event(
            db, "action.authorization_stored", tenant_id, request.agent_id,
            {"authorization_id": authorization_id, "agent_id": request.agent_id,
             "action": request.action, "risk_level": request.risk_level,
             "decision": decision, "reasons": reasons,
             "approval_id": approval_id, "policy_version": policy_version,
             "request_digest": request_digest},
            created_at.isoformat(),
        )

    return expires_at


def approval_response(row):
    return {
        "approval_id": row["approval_id"],
        "tenant_id": row["tenant_id"],
        "agent_id": row["agent_id"],
        "action": row["action"],
        "purpose": row["purpose"],
        "resource_hash": row["resource_hash"],
        "request_digest": row["request_digest"],
        "action_arguments": json.loads(row["action_arguments_json"]),
        "jurisdiction": row["jurisdiction"],
        "risk_level": row["risk_level"],
        "status": row["status"],
        "reasons": json.loads(row["reasons_json"]),
        "policy_version": row["policy_version"],
        "created_at": row["created_at"],
        "decided_at": row["decided_at"],
        "decided_by": row["decided_by"],
    }


def canonical_permission_snapshot(permissions):
    """Stable representation used to detect permission changes across policy evaluation."""
    return json.dumps(
        sorted(
            permissions,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        ),
        sort_keys=True,
        separators=(",", ":"),
    )


def evaluate_current_policy(row, permissions=None):
    resource = row["resource"]

    # Old records created before the resource migration cannot be
    # safely re-evaluated. Fail closed rather than guessing.
    if not isinstance(resource, str) or not resource:
        raise HTTPException(
            status_code=403,
            detail="Original resource unavailable. Execution blocked."
        )

    if resource_digest(resource) != row["resource_hash"]:
        raise HTTPException(
            status_code=403,
            detail="Stored resource integrity check failed."
        )

    policy_input = {
        "input": {
            "tenant_id": row["tenant_id"],
            "agent_id": row["agent_id"],
            "action": row["action"],
            "resource": resource,
            "jurisdiction": row["jurisdiction"],
            "risk_level": row["risk_level"],
            "purpose": row["purpose"],
            "action_arguments": json.loads(row["action_arguments_json"]),
            "permissions": permissions if permissions is not None else permissions_for_tenant(row["tenant_id"], row["agent_id"]),
        }
    }

    try:
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            response = client.post(
                f"{OPA_URL}/v1/data/trust/action_decision",
                json=policy_input
            )
            response.raise_for_status()
            result = response.json().get("result")
    except (httpx.HTTPError, ValueError):
        raise HTTPException(
            status_code=503,
            detail="Policy engine unavailable. Execution blocked."
        )

    if (
        not isinstance(result, dict)
        or result.get("decision") not in {
            "allow", "require_approval", "deny"
        }
        or not isinstance(result.get("requires_approval"), bool)
        or not isinstance(result.get("policy_version"), str)
    ):
        raise HTTPException(
            status_code=503,
            detail="Invalid policy response. Execution blocked."
        )

    if (
        (result["decision"] == "require_approval")
        != result["requires_approval"]
    ):
        raise HTTPException(
            status_code=503,
            detail="Inconsistent policy response. Execution blocked."
        )

    return result


@router.post("/v1/authorize")
def authorize_action(
    request: ActionRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
):
    tenant_id = authenticate_tenant(x_api_key)
    verify_agent(tenant_id, request.agent_id, x_agent_key)
    request.validate_risk()
    action_arguments_json = canonical_action_arguments(request.action_arguments)

    policy_input = {
        "input": {
            "tenant_id": tenant_id,
            "agent_id": request.agent_id,
            "action": request.action,
            "resource": request.resource,
            "jurisdiction": request.jurisdiction,
            "risk_level": request.risk_level,
            "purpose": request.purpose,
            "action_arguments": request.action_arguments,
            "permissions": permissions_for_tenant(tenant_id, request.agent_id),
        }
    }

    try:
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            response = client.post(
                f"{OPA_URL}/v1/data/trust/action_decision",
                json=policy_input
            )
            response.raise_for_status()
            result = response.json().get("result")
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
    request_digest = action_request_digest(
        tenant_id, request.agent_id, request.action, request.resource,
        request.jurisdiction, request.risk_level, result["policy_version"],
        action_arguments_json, request.purpose,
    )

    if (
        (decision == "require_approval")
        != result["requires_approval"]
    ):
        raise HTTPException(
            status_code=503,
            detail="Inconsistent policy response. Action blocked."
        )

    authorization_id = str(uuid.uuid4())
    approval_id = None

    try:
        if decision == "require_approval":
            approval_id = create_pending_approval(
                tenant_id, request, reasons, result["policy_version"],
                request_digest, action_arguments_json,
            )

        expires_at = store_authorization(
            authorization_id, tenant_id, request, decision,
            approval_id, result["policy_version"], reasons,
            request_digest, action_arguments_json,
        )
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Authorization storage unavailable. Action blocked."
        )

    try:
        write_action_audit(
            tenant_id, request.agent_id, request.action,
            resource_digest(request.resource), request.risk_level,
            decision, reasons, result["policy_version"], request_digest
        )
    except (OSError, sqlite3.Error):
        raise HTTPException(
            status_code=503,
            detail="Audit storage unavailable. Action blocked."
        )

    return {
        "authorization_id": authorization_id,
        "decision": decision,
        "requires_approval": result["requires_approval"],
        "approval_id": approval_id,
        "expires_at": expires_at,
        "reasons": reasons,
        "tenant_id": tenant_id,
        "policy_version": result["policy_version"],
        "purpose": request.purpose,
        "request_digest": request_digest,
        "action_executed": False,
    }


@router.get("/v1/approvals/{approval_id}")
def get_approval(
    approval_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_approver_key: str | None = Header(default=None, alias="X-Approver-Key")
):
    if x_api_key:
        tenant_id = authenticate_tenant(x_api_key)
    elif x_approver_key:
        tenant_id, _ = authenticate_approver(x_approver_key)
    else:
        raise HTTPException(
            status_code=401,
            detail="Tenant or approver credential required"
        )

    try:
        with get_database() as db:
            row = db.execute("""
                SELECT * FROM approvals
                WHERE approval_id = ? AND tenant_id = ?
            """, (approval_id, tenant_id)).fetchone()
    except sqlite3.Error:
        raise HTTPException(
            status_code=503, detail="Approval storage unavailable."
        )

    if row is None:
        raise HTTPException(status_code=404, detail="Approval not found.")

    return approval_response(row)


@router.post("/v1/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    request: ApprovalDecisionRequest,
    x_approver_key: str | None = Header(
        default=None, alias="X-Approver-Key"
    )
):
    tenant_id, approver_id = authenticate_approver(x_approver_key)
    new_status = "approved" if request.decision == "approve" else "rejected"
    decided_at = utc_now()

    try:
        with get_database() as db:
            db.execute("BEGIN IMMEDIATE")

            existing_approval = db.execute("""
                SELECT status FROM approvals
                WHERE approval_id = ? AND tenant_id = ?
            """, (approval_id, tenant_id)).fetchone()
            if existing_approval is None:
                raise HTTPException(
                    status_code=404, detail="Approval not found."
                )
            if existing_approval["status"] != "pending":
                raise HTTPException(
                    status_code=409,
                    detail="Approval has already been decided."
                )

            # Approval is only meaningful while its linked authorization is
            # still live. Check expiry inside the same write transaction as
            # the decision so an approver cannot approve a stale request.
            linked_authorization = db.execute("""
                SELECT expires_at FROM action_authorizations
                WHERE approval_id = ? AND tenant_id = ?
            """, (approval_id, tenant_id)).fetchone()
            if linked_authorization is None:
                raise HTTPException(
                    status_code=409,
                    detail="Linked authorization is unavailable. Approval blocked."
                )
            try:
                authorization_expiry = datetime.fromisoformat(
                    linked_authorization["expires_at"]
                )
                if authorization_expiry.tzinfo is None:
                    authorization_expiry = authorization_expiry.replace(
                        tzinfo=timezone.utc
                    )
            except (TypeError, ValueError):
                raise HTTPException(
                    status_code=409,
                    detail="Linked authorization expiry is invalid. Approval blocked."
                )
            if datetime.now(timezone.utc) >= authorization_expiry:
                raise HTTPException(
                    status_code=410,
                    detail="Authorization expired. Approval decision rejected."
                )

            cursor = db.execute("""
                UPDATE approvals
                SET status = ?, decided_at = ?, decided_by = ?
                WHERE approval_id = ? AND tenant_id = ?
                  AND status = 'pending'
            """, (
                new_status, decided_at, approver_id,
                approval_id, tenant_id
            ))

            if cursor.rowcount != 1:
                existing = db.execute("""
                    SELECT status FROM approvals
                    WHERE approval_id = ? AND tenant_id = ?
                """, (approval_id, tenant_id)).fetchone()

                if existing is None:
                    raise HTTPException(
                        status_code=404, detail="Approval not found."
                    )
                raise HTTPException(
                    status_code=409,
                    detail="Approval has already been decided."
                )

            db.execute("""
                INSERT INTO approval_events (
                    approval_id, tenant_id, event_type,
                    actor_id, decision, timestamp
                )
                VALUES (?, ?, 'decision', ?, ?, ?)
            """, (
                approval_id, tenant_id, approver_id,
                new_status, decided_at
            ))
            append_audit_event(
                db, "approval.decision", tenant_id, approver_id,
                {"approval_id": approval_id, "decision": new_status},
                decided_at,
            )

            row = db.execute("""
                SELECT * FROM approvals
                WHERE approval_id = ? AND tenant_id = ?
            """, (approval_id, tenant_id)).fetchone()

    except HTTPException:
        raise
    except sqlite3.Error:
        raise HTTPException(
            status_code=503, detail="Approval storage unavailable."
        )

    return {
        **approval_response(row),
        "approval_recorded": True,
        "action_executed": False,
    }


@router.post("/v1/execute/{authorization_id}")
def execute_authorized_action(
    authorization_id: str,
    request: ExecutionRequest | None = None,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")
):
    tenant_id = authenticate_tenant(x_api_key)
    action_arguments = request.action_arguments if request is not None else {}
    action_arguments_json = canonical_action_arguments(action_arguments)

    if not idempotency_key or len(idempotency_key) > 200:
        raise HTTPException(
            status_code=400,
            detail="A valid Idempotency-Key header is required."
        )

    try:
        with get_database() as db:
            authorization = db.execute("""
                SELECT * FROM action_authorizations
                WHERE authorization_id = ? AND tenant_id = ?
            """, (authorization_id, tenant_id)).fetchone()
    except sqlite3.Error:
        raise HTTPException(
            status_code=503, detail="Authorization storage unavailable."
        )

    if authorization is None:
        raise HTTPException(status_code=404, detail="Authorization not found.")

    verify_agent(tenant_id, authorization["agent_id"], x_agent_key)

    stored_arguments_json = validate_stored_action_digest(authorization)
    supplied_digest = action_request_digest(
        tenant_id, authorization["agent_id"], authorization["action"],
        authorization["resource"], authorization["jurisdiction"],
        authorization["risk_level"], authorization["policy_version"],
        action_arguments_json, authorization["purpose"],
    )
    if (
        not secrets.compare_digest(action_arguments_json, stored_arguments_json)
        or not secrets.compare_digest(
            supplied_digest, authorization["request_digest"]
        )
    ):
        audit_action_payload_mismatch(tenant_id, authorization, supplied_digest)
        raise HTTPException(
            status_code=403,
            detail="Action arguments do not match the authorized request."
        )

    if authorization["decision"] == "deny":
        raise HTTPException(status_code=403, detail="Denied actions cannot execute.")

    if authorization["decision"] not in {"allow", "require_approval"}:
        raise HTTPException(status_code=403, detail="Invalid authorization state.")

    try:
        expiry = datetime.fromisoformat(authorization["expires_at"])
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=403, detail="Invalid authorization expiry. Execution blocked."
        )

    if datetime.now(timezone.utc) >= expiry:
        raise HTTPException(status_code=410, detail="Authorization expired.")

    approval = None
    if authorization["approval_id"]:
        try:
            with get_database() as db:
                approval = db.execute("""
                    SELECT * FROM approvals
                    WHERE approval_id = ? AND tenant_id = ?
                """, (authorization["approval_id"], tenant_id)).fetchone()
        except sqlite3.Error:
            raise HTTPException(
                status_code=503, detail="Approval storage unavailable."
            )

        if approval is None:
            raise HTTPException(
                status_code=403, detail="Required approval is missing."
            )
        if approval["status"] == "pending":
            raise HTTPException(
                status_code=409, detail="Human approval is still pending."
            )
        if approval["status"] != "approved":
            raise HTTPException(status_code=403, detail="Approval was rejected.")

        if (
            approval["agent_id"] != authorization["agent_id"]
            or approval["action"] != authorization["action"]
            or approval["resource_hash"] != authorization["resource_hash"]
            or approval["risk_level"] != authorization["risk_level"]
            or approval["jurisdiction"] != authorization["jurisdiction"]
            or approval["purpose"] != authorization["purpose"]
            or approval["request_digest"] != authorization["request_digest"]
            or approval["action_arguments_json"] != authorization["action_arguments_json"]
        ):
            raise HTTPException(
                status_code=403,
                detail="Approval does not match this action."
            )
    elif authorization["decision"] == "require_approval":
        raise HTTPException(
            status_code=403, detail="Required approval is missing."
        )

    try:
        action_adapter = get_action_adapter(authorization["action"])
    except AdapterExecutionError as exc:
        raise HTTPException(
            status_code=422,
            detail="No execution adapter is configured for this action."
        ) from exc

    # Evaluate OPA before taking the database write lock. OPA is an external
    # network dependency and must never run while a transaction lock is
    # held: another request on this request path could otherwise stall other requests
    # while waiting for that same lock.
    permissions_snapshot = permissions_for_tenant(tenant_id, authorization["agent_id"])
    current_policy = evaluate_current_policy(authorization, permissions_snapshot)

    execution_id = str(uuid.uuid4())
    created_at = utc_now()

    try:
        with get_database() as db:
            db.execute("BEGIN IMMEDIATE")

            # Authorization may expire while waiting for the shared write
            # lock; enforce expiry again at the execution linearization point.
            if datetime.now(timezone.utc) >= expiry:
                raise HTTPException(
                    status_code=410,
                    detail="Authorization expired."
                )

            # Revalidate agent identity while holding the same SQLite write
            # reservation used to create the execution record. Agent rotation
            # or revocation uses BEGIN IMMEDIATE on this database too, so the
            # two state transitions are serialized.
            agent = db.execute("""
                SELECT credential_hash, status
                FROM agent_identities
                WHERE tenant_id = ? AND agent_id = ?
            """, (tenant_id, authorization["agent_id"])).fetchone()

            if (
                agent is None
                or agent["status"] != "active"
                or not x_agent_key
                or not secrets.compare_digest(
                    hashlib.sha256(x_agent_key.encode("utf-8")).hexdigest(),
                    agent["credential_hash"] if agent is not None else ""
                )
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Agent credential is no longer valid. Execution blocked."
                )

            # Policy evaluation ran before acquiring the transaction lock.
            # Compare the permission snapshot under the lock so a concurrent
            # grant/revocation cannot slip between policy evaluation and the
            # execution reservation. Permission mutations use this same lock.
            current_permissions = permissions_for_tenant(tenant_id, authorization["agent_id"])
            if not secrets.compare_digest(
                canonical_permission_snapshot(permissions_snapshot),
                canonical_permission_snapshot(current_permissions),
            ):
                raise HTTPException(
                    status_code=409,
                    detail="Action permissions changed during policy evaluation. Reauthorize this action."
                )

            # OPA may take several seconds. Recheck expiry after that await and
            # at the execution linearization point, before reserving execution.
            if datetime.now(timezone.utc) >= expiry:
                raise HTTPException(
                    status_code=410,
                    detail="Authorization expired."
                )

            if current_policy["policy_version"] != authorization["policy_version"]:
                raise HTTPException(
                    status_code=403,
                    detail="Policy version changed. Reauthorize this action."
                )

            if current_policy["decision"] == "deny":
                raise HTTPException(
                    status_code=403,
                    detail="Current policy denies this action. Execution blocked."
                )

            if current_policy["decision"] == "require_approval":
                if approval is None or approval["status"] != "approved":
                    raise HTTPException(
                        status_code=403,
                        detail="Current policy requires human approval."
                    )
                if approval["policy_version"] != current_policy["policy_version"]:
                    raise HTTPException(
                        status_code=403,
                        detail="Approval policy version is outdated. Execution blocked."
                    )

            resume_pending = False
            existing = db.execute("""
                SELECT * FROM action_executions
                WHERE authorization_id = ?
            """, (authorization_id,)).fetchone()

            if existing is not None:
                if existing["idempotency_key"] != idempotency_key:
                    raise HTTPException(
                        status_code=409,
                        detail="This authorization already has an execution record."
                    )
                if existing["status"] == "succeeded":
                    return {
                        "execution_id": existing["execution_id"],
                        "authorization_id": authorization_id,
                        "execution_status": "succeeded",
                        "result": json.loads(existing["result_json"]),
                        "replayed": True,
                    }
                if existing["status"] == "started":
                    outbox = db.execute("""
                        SELECT status FROM execution_outbox
                        WHERE execution_id = ? AND tenant_id = ?
                    """, (existing["execution_id"], tenant_id)).fetchone()
                    if outbox is not None and outbox["status"] == "pending":
                        # Safe to resume: the durable record proves dispatch
                        # has not begun. Identity, digest, expiry, policy and
                        # approval have all been revalidated above.
                        execution_id = existing["execution_id"]
                        resume_pending = True
                    else:
                        raise HTTPException(
                            status_code=409,
                            detail="Execution is already leased, dispatching, uncertain, or terminal; duplicate execution blocked."
                        )
                else:
                    raise HTTPException(
                        status_code=409,
                        detail="Execution already has a terminal non-success state."
                    )

            if resume_pending:
                db.execute("""
                    INSERT INTO execution_events (
                        execution_id, authorization_id, tenant_id,
                        event_type, timestamp, details_json
                    )
                    VALUES (?, ?, ?, 'execution_dispatch_resume_attempted', ?, ?)
                """, (
                    execution_id, authorization_id, tenant_id, created_at,
                    json.dumps({"request_digest": authorization["request_digest"]}),
                ))
                append_audit_event(
                    db, "action.execution_dispatch_resume_attempted", tenant_id,
                    authorization["agent_id"],
                    {"execution_id": execution_id,
                     "authorization_id": authorization_id,
                     "request_digest": authorization["request_digest"]},
                    created_at,
                )
            else:
                key_used = db.execute("""
                    SELECT execution_id FROM action_executions
                    WHERE tenant_id = ? AND idempotency_key = ?
                """, (tenant_id, idempotency_key)).fetchone()

                if key_used is not None:
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency key has already been used."
                    )

                db.execute("""
                    INSERT INTO action_executions (
                        execution_id, authorization_id, tenant_id,
                        idempotency_key, status, created_at
                    )
                    VALUES (?, ?, ?, ?, 'started', ?)
                """, (
                    execution_id, authorization_id, tenant_id,
                    idempotency_key, created_at
                ))

                db.execute("""
                    INSERT INTO execution_events (
                        execution_id, authorization_id, tenant_id,
                        event_type, timestamp, details_json
                    )
                    VALUES (?, ?, ?, 'execution_started', ?, ?)
                """, (
                    execution_id, authorization_id, tenant_id, created_at,
                    json.dumps({"request_digest": authorization["request_digest"]}),
                ))
                enqueue_execution(
                    db, execution_id, tenant_id, idempotency_key, created_at
                )
                append_audit_event(
                    db, "action.execution_started", tenant_id,
                    authorization["agent_id"],
                    {"execution_id": execution_id,
                     "authorization_id": authorization_id,
                     "request_digest": authorization["request_digest"]},
                    created_at,
                )

    except HTTPException:
        raise
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Duplicate execution blocked.")
    except sqlite3.Error:
        raise HTTPException(
            status_code=503, detail="Execution storage unavailable."
        )

    # Adapter execution happens only after the gateway has reserved the
    # authorization/idempotency tuple and revalidated current policy and approval.
    adapter_context = ActionExecutionContext(
        tenant_id=tenant_id,
        agent_id=authorization["agent_id"],
        execution_id=execution_id,
        action=authorization["action"],
        resource=authorization["resource"],
        jurisdiction=authorization["jurisdiction"],
        risk_level=authorization["risk_level"],
        action_arguments=json.loads(stored_arguments_json),
        idempotency_key=idempotency_key,
        request_digest=authorization["request_digest"],
    )
    try:
        outbox_lease = claim_pending_execution(
            owner=f"gateway:{execution_id}", execution_id=execution_id
        )
        dispatch_started = (
            outbox_lease is not None
            and mark_dispatching(
                outbox_lease["outbox_id"], outbox_lease["lease_token"]
            )
        )
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Execution was reserved but durable dispatch storage is unavailable.",
        ) from exc
    if not dispatch_started:
        raise HTTPException(
            status_code=409,
            detail="Execution has already been claimed for dispatch; duplicate execution blocked.",
        )

    try:
        result = action_adapter.execute(adapter_context)
        if not isinstance(result, dict):
            raise RuntimeError("adapter returned an invalid result")
    except Exception as exc:
        # An adapter exception is ambiguous by default: the provider may have
        # accepted the side effect before the connection/process failed. Never
        # convert that uncertainty into "failed", because doing so could invite
        # an unsafe retry. Keep the durable reservation in "started" and append
        # an explicit outcome-unknown event. Reconciliation is a separate,
        # operator-controlled workflow and is not implemented yet.
        unknown_at = utc_now()
        try:
            with get_database() as db:
                db.execute("""
                    INSERT INTO execution_events (
                        execution_id, authorization_id, tenant_id,
                        event_type, timestamp, details_json
                    )
                    VALUES (?, ?, ?, 'execution_outcome_unknown', ?, ?)
                """, (
                    execution_id, authorization_id, tenant_id, unknown_at,
                    json.dumps({"reason_code": "adapter_result_unconfirmed"})
                ))
                append_audit_event(
                    db, "action.execution_outcome_unknown", tenant_id,
                    authorization["agent_id"],
                    {
                        "execution_id": execution_id,
                        "authorization_id": authorization_id,
                        "request_digest": authorization["request_digest"],
                        "reason_code": "adapter_result_unconfirmed",
                    },
                    unknown_at,
                )
                db.execute("""
                    UPDATE execution_outbox
                    SET status='uncertain',
                        last_error_code='adapter_result_unconfirmed',
                        updated_at=?, lease_owner=NULL, lease_token=NULL,
                        lease_expires_at=NULL
                    WHERE execution_id=? AND tenant_id=?
                      AND status='dispatching' AND lease_token=?
                """, (
                    unknown_at, execution_id, tenant_id,
                    outbox_lease["lease_token"],
                ))
                append_audit_event(
                    db, "action.outbox_uncertain", tenant_id,
                    authorization["agent_id"],
                    {"execution_id": execution_id,
                     "outbox_id": outbox_lease["outbox_id"],
                     "reason_code": "adapter_result_unconfirmed"},
                    unknown_at,
                )
        except sqlite3.Error as storage_exc:
            raise HTTPException(
                status_code=503,
                detail="Execution outcome is unknown and its uncertainty could not be recorded.",
            ) from storage_exc
        raise HTTPException(
            status_code=502,
            detail="Execution outcome is unknown. The execution remains blocked from retry pending reconciliation.",
        ) from exc

    completed_at = utc_now()

    try:
        with get_database() as db:
            db.execute("""
                UPDATE action_executions
                SET status = 'succeeded', result_json = ?, completed_at = ?
                WHERE execution_id = ? AND tenant_id = ?
            """, (
                json.dumps(result), completed_at,
                execution_id, tenant_id
            ))
            db.execute("""
                INSERT INTO execution_events (
                    execution_id, authorization_id, tenant_id,
                    event_type, timestamp, details_json
                )
                VALUES (?, ?, ?, 'execution_succeeded', ?, ?)
            """, (
                execution_id, authorization_id, tenant_id,
                completed_at, json.dumps({
                    **result,
                    "request_digest": authorization["request_digest"],
                })
            ))
            provider_reference = result.get("provider_reference")
            if not isinstance(provider_reference, str) or not re.fullmatch(r"[A-Za-z0-9:._-]{1,256}", provider_reference):
                provider_reference = None
            outbox_completed = db.execute("""
                UPDATE execution_outbox
                SET status='succeeded', provider_reference=?,
                    completed_at=?, updated_at=?, lease_owner=NULL,
                    lease_token=NULL, lease_expires_at=NULL
                WHERE execution_id=? AND tenant_id=?
                  AND status='dispatching' AND lease_token=?
            """, (
                provider_reference, completed_at, completed_at,
                execution_id, tenant_id, outbox_lease["lease_token"],
            ))
            if outbox_completed.rowcount != 1:
                raise sqlite3.IntegrityError("Execution outbox lease was lost before completion")
            append_audit_event(
                db, "action.outbox_succeeded", tenant_id,
                authorization["agent_id"],
                {"execution_id": execution_id,
                 "outbox_id": outbox_lease["outbox_id"],
                 "provider_reference_present": bool(provider_reference)},
                completed_at,
            )
            append_audit_event(
                db, "action.execution_succeeded", tenant_id,
                authorization["agent_id"],
                {"execution_id": execution_id,
                 "authorization_id": authorization_id,
                 "request_digest": authorization["request_digest"],
                 "mode": result.get("mode", "adapter"), "side_effect_performed": bool(result.get("side_effect_performed", False))},
                completed_at,
            )
    except sqlite3.Error:
        raise HTTPException(
            status_code=503,
            detail="Execution result could not be recorded."
        )

    return {
        "execution_id": execution_id,
        "authorization_id": authorization_id,
        "request_digest": authorization["request_digest"],
        "execution_status": "succeeded",
        "result": result,
        "replayed": False,
    }


@router.get("/v1/executions/{execution_id}")
def get_execution_status(
    execution_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    """Return tenant-scoped execution metadata without exposing action payloads."""
    tenant_id = authenticate_tenant(x_api_key)
    try:
        with get_database() as db:
            execution = db.execute("""
                SELECT e.execution_id, e.authorization_id, e.status,
                       e.created_at, e.completed_at,
                       a.agent_id, a.action, a.request_digest
                FROM action_executions e
                JOIN action_authorizations a
                  ON a.authorization_id = e.authorization_id
                 AND a.tenant_id = e.tenant_id
                WHERE e.execution_id = ? AND e.tenant_id = ?
            """, (execution_id, tenant_id)).fetchone()
            if execution is None:
                raise HTTPException(status_code=404, detail="Execution not found.")
            events = db.execute("""
                SELECT event_type, timestamp
                FROM execution_events
                WHERE execution_id = ? AND tenant_id = ?
                ORDER BY event_id ASC
            """, (execution_id, tenant_id)).fetchall()
            delivery = db.execute("""
                SELECT status, attempt_count, provider_reference, outcome_evidence_id
                FROM execution_outbox
                WHERE execution_id = ? AND tenant_id = ?
            """, (execution_id, tenant_id)).fetchone()
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503, detail="Execution status storage unavailable."
        ) from exc

    return {
        "execution_id": execution["execution_id"],
        "authorization_id": execution["authorization_id"],
        "agent_id": execution["agent_id"],
        "action": execution["action"],
        "request_digest": execution["request_digest"],
        "status": execution["status"],
        "created_at": execution["created_at"],
        "completed_at": execution["completed_at"],
        "result_recorded": execution["status"] in {"succeeded", "failed"},
        "delivery": (
            {
                "status": delivery["status"],
                "attempt_count": delivery["attempt_count"],
                "provider_reference_present": bool(delivery["provider_reference"]),
                "reconciliation_evidence_present": bool(delivery["outcome_evidence_id"]),
            }
            if delivery else None
        ),
        "events": [
            {"event_type": event["event_type"], "timestamp": event["timestamp"]}
            for event in events
        ],
    }
