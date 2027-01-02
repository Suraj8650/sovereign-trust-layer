
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from action_authorization import (
    router as action_authorization_router,
)
from agent_identity import (
    router as agent_identity_router,
)
from tenant_control_plane import (
    router as tenant_control_plane_router,
    get_db,
)
from tenant_credential_admin import (
    router as tenant_credential_admin_router,
)

app = FastAPI(
    title="Sovereign AI Trust Gateway",
    version="0.5.0"
)

app.include_router(action_authorization_router)
app.include_router(agent_identity_router)
app.include_router(tenant_control_plane_router)
app.include_router(tenant_credential_admin_router)

@app.middleware("http")
async def security_headers(request, call_next):
    """Apply browser security headers to API and hosted console responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'",
    )
    if request.url.scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    if request.url.path.startswith("/v1/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# Serve the bundled customer control console from the same origin as the API.
# This avoids a separate static-hosting dependency and cross-origin API setup.
CONSOLE_DIR = Path(__file__).resolve().parent / "console"
PRODUCT_DIR = Path(__file__).resolve().parent / "product"
if CONSOLE_DIR.is_dir():
    app.mount("/console", StaticFiles(directory=str(CONSOLE_DIR), html=True), name="console")
if PRODUCT_DIR.is_dir():
    app.mount("/product", StaticFiles(directory=str(PRODUCT_DIR), html=True), name="product")


@app.get("/", include_in_schema=False)
async def console_home():
    return RedirectResponse(url="/console/")

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
AI_URL = os.getenv("AI_URL", "http://localhost:9000").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")
AUDIT_PSEUDONYM_KEY = os.getenv("AUDIT_PSEUDONYM_KEY", "")

try:
    TENANT_API_KEYS = json.loads(os.getenv("TENANT_API_KEYS", "{}"))
except json.JSONDecodeError:
    raise RuntimeError("TENANT_API_KEYS must contain valid JSON")

if not isinstance(TENANT_API_KEYS, dict) or not all(
    isinstance(key, str)
    and key
    and isinstance(value, str)
    and value
    for key, value in TENANT_API_KEYS.items()
):
    raise RuntimeError(
        "TENANT_API_KEYS must map non-empty API keys to tenant IDs"
    )


class ChatRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid"
    )

    jurisdiction: str = Field(min_length=1, max_length=32)
    prompt: str = Field(min_length=1, max_length=10000)


def authenticate_tenant(api_key):
    if not api_key:
        raise HTTPException(status_code=401, detail="API key required")

    for stored_key, tenant_id in TENANT_API_KEYS.items():
        if secrets.compare_digest(api_key, stored_key):
            return tenant_id

    raise HTTPException(status_code=401, detail="Invalid API key")


def audit_reference(value):
    if not AUDIT_PSEUDONYM_KEY:
        raise RuntimeError("AUDIT_PSEUDONYM_KEY must be configured")
    return hmac.new(AUDIT_PSEUDONYM_KEY.encode("utf-8"), str(value).encode("utf-8"), hashlib.sha256).hexdigest()[:32]

def safe_reason_code(reason):
    # Persist stable machine-readable codes only, never arbitrary policy text.
    candidates = str(reason).lower().split(",")
    safe = [item.strip() for item in candidates if re.fullmatch(r"[a-z0-9_.:-]{1,64}", item.strip())]
    return safe[:8] or ["policy_reason_redacted"]

def write_audit(tenant_id, jurisdiction, decision, reason):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tenant_ref": audit_reference(tenant_id),
        "jurisdiction": jurisdiction,
        "decision": decision,
        "reason_codes": safe_reason_code(reason)
    }
    path = Path(AUDIT_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "trust-gateway",
        "version": app.version
    }

@app.get("/ready")
async def readiness():
    """Bounded readiness check for the gateway's database and policy engine."""
    components = {}

    try:
        db = get_db()
        try:
            db.execute("SELECT 1").fetchone()
        finally:
            db.close()
        components["database"] = "ready"
    except Exception:
        components["database"] = "unavailable"

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(f"{OPA_URL}/health")
            response.raise_for_status()
        components["policy_engine"] = "ready"
    except httpx.HTTPError:
        components["policy_engine"] = "unavailable"

    if any(value != "ready" for value in components.values()):
        raise HTTPException(
            status_code=503,
            detail={"status": "not_ready", "components": components},
        )

    return {"status": "ready", "components": components}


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

    write_audit(
        tenant_id,
        request.jurisdiction,
        "allowed",
        "policy_approved"
    )

    return {
        "status": "allowed",
        "tenant_id": tenant_id,
        "trust_decision": "approved",
        "policy_reasons": reasons,
        "response": ai_result["response"]
    }

