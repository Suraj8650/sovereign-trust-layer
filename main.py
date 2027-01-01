
import asyncio
import hashlib
import hmac
import re
import json
import logging
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from action_authorization import (
    router as action_authorization_router,
)
from agent_identity import (
    router as agent_identity_router,
)
from tenant_control_plane import (
    router as tenant_control_plane_router,
    authenticate_master,
)
from tenant_credential_admin import (
    router as tenant_credential_admin_router,
)

from identity_auth import authenticate_tenant
from gateway_database import postgres_enabled  # retained for runtime guards and compatibility tests
from audit_integrity import initialize_audit_store, record_audit_event, verify_audit_chain
from readiness_checks import check_readiness_storage
from license_verification import router as license_verification_router
from audit_ots import (
    OpenTimestampsError,
    submit_current_checkpoint,
    upgrade_checkpoint,
    get_checkpoint_status,
)
from audit_anchoring import (
    AnchorConfigurationError,
    AnchorVerificationError,
    anchor_current_checkpoint,
    verify_remote_anchor,
)
app = FastAPI(
    title="Sovereign AI Trust Gateway",
    version="0.5.0"
)

app.include_router(action_authorization_router)
app.include_router(agent_identity_router)
app.include_router(tenant_control_plane_router)
app.include_router(tenant_credential_admin_router)
app.include_router(license_verification_router)

def _service_url(name: str, default: str) -> str:
    """Accept either a full URL or Render's injected host:port service address."""
    value = os.getenv(name, default).strip().rstrip("/")
    if "://" not in value:
        value = f"http://{value}"
    return value


OPA_URL = _service_url("OPA_URL", "http://127.0.0.1:8181")
AI_URL = _service_url("AI_URL", "http://127.0.0.1:9000")
AUDIT_FILE = os.getenv("AUDIT_FILE", "/var/log/trust/audit.jsonl")
AUDIT_PSEUDONYM_KEY = os.getenv("AUDIT_PSEUDONYM_KEY", "")

# Each domain module validates the reviewed PostgreSQL schema at startup.
# SQLite keeps its additive legacy initialization path for local development.
logging.getLogger(__name__).info("Initializing gateway audit store")
initialize_audit_store()
logging.getLogger(__name__).info("Gateway audit store initialized")

class ChatRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid"
    )

    jurisdiction: str = Field(min_length=1, max_length=32)
    prompt: str = Field(min_length=1, max_length=10000)


def audit_reference(value):
    if not AUDIT_PSEUDONYM_KEY:
        raise RuntimeError("AUDIT_PSEUDONYM_KEY must be configured")
    return hmac.new(AUDIT_PSEUDONYM_KEY.encode("utf-8"), str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def safe_reason_codes(reason):
    candidates = str(reason).lower().split(",")
    safe = [item.strip() for item in candidates if re.fullmatch(r"[a-z0-9_.:-]{1,64}", item.strip())]
    return safe[:8] or ["policy_reason_redacted"]


def write_audit(tenant_id, jurisdiction, decision, reason):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tenant_ref": audit_reference(tenant_id),
        "jurisdiction": jurisdiction,
        "decision": decision,
        "reason_codes": safe_reason_codes(reason),
    }

    # Keep the tenant ID as the audit partition key, not in the event payload/export.
    try:
        record_audit_event("chat.decision", tenant_id, "gateway", record)
        path = Path(AUDIT_FILE)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Audit storage unavailable. Request blocked.",
        ) from exc


@app.get("/v1/audit/verify")
def verify_audit_endpoint(
    x_master_key: str | None = Header(default=None, alias="X-Master-Key"),
):
    authenticate_master(x_master_key)
    result = verify_audit_chain()
    if result["reason"] == "audit_storage_unavailable":
        raise HTTPException(
            status_code=503,
            detail="Audit storage unavailable. Verification cannot complete.",
        )
    if not result["valid"]:
        raise HTTPException(
            status_code=409,
            detail={"message": "Audit integrity verification failed.", **result},
        )
    return {"status": "verified", **result}


@app.post("/v1/audit/checkpoints/anchor")
def create_external_audit_checkpoint(
    x_master_key: str | None = Header(default=None, alias="X-Master-Key"),
):
    authenticate_master(x_master_key)
    try:
        result = anchor_current_checkpoint()
        return {"status": "anchored", **result}
    except AnchorConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AnchorVerificationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail="External audit anchor service is unavailable.",
        ) from exc


@app.get("/v1/audit/checkpoints/{anchor_id}/verify")
def verify_external_audit_checkpoint(
    anchor_id: str,
    x_master_key: str | None = Header(default=None, alias="X-Master-Key"),
):
    authenticate_master(x_master_key)
    try:
        return {"status": "verified", **verify_remote_anchor(anchor_id)}
    except AnchorConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AnchorVerificationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail="External audit anchor service is unavailable.",
        ) from exc


@app.post("/v1/audit/ots/checkpoints")
def submit_ots_audit_checkpoint(
    x_master_key: str | None = Header(default=None, alias="X-Master-Key"),
):
    """Submit a privacy-preserving audit checkpoint to public OTS calendars."""
    authenticate_master(x_master_key)
    try:
        return {"status": "submitted", **submit_current_checkpoint()}
    except OpenTimestampsError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/v1/audit/ots/checkpoints/{checkpoint_hash}/upgrade")
def upgrade_ots_audit_checkpoint(
    checkpoint_hash: str,
    x_master_key: str | None = Header(default=None, alias="X-Master-Key"),
):
    """Fetch calendar attestations and verify Bitcoin confirmation when available."""
    authenticate_master(x_master_key)
    try:
        return upgrade_checkpoint(checkpoint_hash)
    except OpenTimestampsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/audit/ots/checkpoints/{checkpoint_hash}")
def read_ots_audit_checkpoint(
    checkpoint_hash: str,
    x_master_key: str | None = Header(default=None, alias="X-Master-Key"),
):
    authenticate_master(x_master_key)
    try:
        return get_checkpoint_status(checkpoint_hash)
    except OpenTimestampsError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/ready")
async def readiness():
    """Bounded dependency readiness; full audit verification is a separate operation."""
    components = {
        "database": "unknown",
        "audit_storage": "unknown",
        "policy_engine": "unknown",
    }
    ready = True

    try:
        # Bound the full storage probe in addition to database-level limits.
        storage_result = await asyncio.wait_for(
            asyncio.to_thread(check_readiness_storage),
            timeout=2.5,
        )
        components["database"] = storage_result["database"]
        components["audit_storage"] = storage_result["audit_storage"]
        components["database_backend"] = storage_result["backend"]
    except Exception:
        components["database"] = "unavailable"
        components["audit_storage"] = "unavailable"
        ready = False

    # Keep the complete readiness probe comfortably below Render's 5s
    # health-check timeout, even when an internal dependency is unhealthy.
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(1.5, connect=0.75),
            trust_env=False,
        ) as client:
            response = await client.get(f"{OPA_URL}/health")
            response.raise_for_status()
        components["policy_engine"] = "ready"
    except httpx.HTTPError as exc:
        logging.getLogger(__name__).warning(
            "OPA readiness request failed url=%s type=%s detail=%s",
            OPA_URL,
            type(exc).__name__,
            str(exc),
        )
        components["policy_engine"] = "unavailable"
        ready = False

    if os.getenv("LICENSE_ENFORCEMENT", "false").lower() == "true":
        from license_verification import license_status
        license_result = license_status()
        components["license"] = (
            "ready" if license_result.get("status") in {"active", "grace"} else "unhealthy"
        )
        if components["license"] != "ready":
            ready = False

    if not ready:
        logging.getLogger(__name__).warning(
            "readiness probe failed components=%s", components
        )
        raise HTTPException(
            status_code=503,
            detail={"status": "not_ready", "components": components},
        )
    return {"status": "ready", "components": components}

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "trust-gateway",
        "version": app.version
    }


@app.post("/v1/chat")
async def chat(
    request: ChatRequest,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key"
    )
):
    tenant_id = authenticate_tenant(x_api_key)

    policy_input = {
        "input": {
            "tenant_id": tenant_id,
            "jurisdiction": request.jurisdiction,
            "prompt": request.prompt
        }
    }

    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            policy_response = await client.post(
                f"{OPA_URL}/v1/data/trust/decision",
                json=policy_input
            )
            policy_response.raise_for_status()
            policy_body = policy_response.json()
            policy_result = policy_body.get("result")

    except (httpx.HTTPError, ValueError):
        write_audit(
            tenant_id,
            request.jurisdiction,
            "error",
            "policy_engine_unavailable"
        )
        raise HTTPException(
            status_code=503,
            detail="Policy engine unavailable. Request blocked."
        )

    if (
        not isinstance(policy_result, dict)
        or not isinstance(policy_result.get("allow"), bool)
        or not isinstance(policy_result.get("reasons"), list)
    ):
        write_audit(
            tenant_id,
            request.jurisdiction,
            "error",
            "invalid_policy_response"
        )
        raise HTTPException(
            status_code=503,
            detail="Invalid policy response. Request blocked."
        )

    reasons = [
        item for item in policy_result["reasons"]
        if isinstance(item, str)
    ]

    if policy_result["allow"] is not True:
        write_audit(
            tenant_id,
            request.jurisdiction,
            "denied",
            ",".join(reasons) or "policy_denied"
        )
        raise HTTPException(
            status_code=403,
            detail={
                "message": "Request blocked by Trust Layer",
                "reasons": reasons
            }
        )

    # Persist the allow decision before forwarding any prompt to the AI service.
    write_audit(
        tenant_id,
        request.jurisdiction,
        "allowed",
        "policy_approved"
    )

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            ai_response = await client.post(
                f"{AI_URL}/generate",
                json={"prompt": request.prompt}
            )
            ai_response.raise_for_status()
            ai_result = ai_response.json()

    except (httpx.HTTPError, ValueError):
        write_audit(
            tenant_id,
            request.jurisdiction,
            "error",
            "ai_service_unavailable"
        )
        raise HTTPException(
            status_code=502,
            detail="AI service unavailable."
        )

    if (
        not isinstance(ai_result, dict)
        or not isinstance(ai_result.get("response"), str)
    ):
        write_audit(
            tenant_id,
            request.jurisdiction,
            "error",
            "invalid_ai_response"
        )
        raise HTTPException(
            status_code=502,
            detail="Invalid AI response."
        )

    return {
        "status": "allowed",
        "tenant_id": tenant_id,
        "trust_decision": "approved",
        "policy_reasons": reasons,
        "response": ai_result["response"]
    }

