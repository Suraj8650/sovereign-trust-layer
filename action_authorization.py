
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field


router = APIRouter()

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")

try:
    TENANT_API_KEYS = json.loads(os.getenv("TENANT_API_KEYS", "{}"))
    ACTION_PERMISSIONS = json.loads(os.getenv("ACTION_PERMISSIONS", "[]"))
except json.JSONDecodeError:
    raise RuntimeError("Trust Layer configuration contains invalid JSON")

if not isinstance(TENANT_API_KEYS, dict):
    raise RuntimeError("TENANT_API_KEYS must be a JSON object")

if not isinstance(ACTION_PERMISSIONS, list):
    raise RuntimeError("ACTION_PERMISSIONS must be a JSON array")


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


def authenticate_action_tenant(api_key):
    if not api_key:
        raise HTTPException(status_code=401, detail="API key required")

    for stored_key, tenant_id in TENANT_API_KEYS.items():
        if (
            isinstance(stored_key, str)
            and isinstance(tenant_id, str)
            and secrets.compare_digest(api_key, stored_key)
        ):
            return tenant_id

    raise HTTPException(status_code=401, detail="Invalid API key")


def write_action_audit(
    tenant_id, request, decision, reasons, policy_version
):
    resource_hash = hashlib.sha256(
        request.resource.encode("utf-8")
    ).hexdigest()

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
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
        "reasons": reasons,
        "tenant_id": tenant_id,
        "policy_version": result["policy_version"],
    }
