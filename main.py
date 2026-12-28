
import json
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
from audit_integrity import initialize_audit_store, record_audit_event, verify_audit_chain
from gateway_database import check_gateway_database, postgres_enabled
from license_verification import router as license_verification_router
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

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
AI_URL = os.getenv("AI_URL", "http://localhost:9000").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")

# Initialize the legacy SQLite ledger only when SQLite is the selected runtime.
# PostgreSQL mode remains closed to traffic until every gateway workflow and its
# authoritative audit writes have been migrated together.
if not postgres_enabled():
    initialize_audit_store()


@app.middleware("http")
async def block_incomplete_postgres_runtime(request: Request, call_next):
    """Do not serve API traffic against a partially migrated mixed database."""
    if postgres_enabled() and request.url.path not in {"/health", "/ready"}:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "error": "postgres_runtime_migration_incomplete",
                "message": (
                    "PostgreSQL is configured, but the complete gateway runtime "
                    "and audit transaction path have not passed cutover verification."
                ),
            },
        )
    return await call_next(request)

class ChatRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid"
    )

    jurisdiction: str = Field(min_length=1, max_length=32)
    prompt: str = Field(min_length=1, max_length=10000)


def write_audit(tenant_id, jurisdiction, decision, reason):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tenant_id": tenant_id,
        "jurisdiction": jurisdiction,
        "decision": decision,
        "reason": reason
    }

    # The SQLite hash chain is authoritative; JSONL remains a convenience export.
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


@app.get("/ready")
async def readiness():
    """Fail-closed dependency readiness; never claim PostgreSQL audit parity prematurely."""
    components = {
        "database": "unknown",
        "audit_chain": "unknown",
        "policy_engine": "unknown",
    }
    ready = True

    try:
        database_result = check_gateway_database()
        components["database"] = (
            "ready" if database_result.get("reachable") else "unhealthy"
        )
        components["database_backend"] = database_result.get("backend", "unknown")
        if not database_result.get("reachable"):
            ready = False
    except (sqlite3.Error, OSError, RuntimeError):
        components["database"] = "unavailable"
        ready = False

    # Audit integrity currently remains SQLite-backed. If PostgreSQL is selected
    # for gateway data, report this explicitly and fail readiness instead of
    # checking a legacy SQLite file and accidentally advertising a healthy
    # PostgreSQL deployment with an unverified audit ledger.
    if postgres_enabled():
        components["audit_chain"] = "unsupported_for_postgresql_runtime"
        ready = False
    else:
        try:
            audit_result = verify_audit_chain()
            components["audit_chain"] = (
                "ready" if audit_result.get("valid") else "unhealthy"
            )
            if not audit_result.get("valid"):
                ready = False
        except (sqlite3.Error, OSError):
            components["audit_chain"] = "unavailable"
            ready = False

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(2.0, connect=1.0)) as client:
            response = await client.get(f"{OPA_URL}/health")
            response.raise_for_status()
        components["policy_engine"] = "ready"
    except httpx.HTTPError:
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
        async with httpx.AsyncClient(timeout=5.0) as client:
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

