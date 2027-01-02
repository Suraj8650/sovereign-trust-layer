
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
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, FileResponse, RedirectResponse
from fastapi.openapi.docs import get_swagger_ui_html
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
from delegated_authority import router as delegated_authority_router
from tenant_credential_admin import (
    router as tenant_credential_admin_router,
)
from tenant_provider_credentials import (
    router as tenant_provider_credentials_router,
    active_provider_for_tenant,
)
from execution_outbox import recover_expired_leases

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
    version="0.5.0",
    docs_url=None,
    redoc_url=None,
)

# The static Trust Console is a separate Render origin. Allow only that
# first-party origin and the exact headers/methods used by the operator UI.
# API-key headers are explicit; browser cookies are not used.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://sovereign-trust-layer-1.onrender.com"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "X-API-Key",
        "X-Approver-Key",
        "X-Agent-Key",
        "X-Provisioning-Key",
        "Idempotency-Key",
    ],
    max_age=600,
)

app.include_router(action_authorization_router)
app.include_router(agent_identity_router)
app.include_router(tenant_control_plane_router)
app.include_router(delegated_authority_router)
app.include_router(tenant_credential_admin_router)
app.include_router(tenant_provider_credentials_router)


app.include_router(license_verification_router)


@app.on_event("startup")
def recover_stale_execution_leases():
    """Reconcile lease expiry safely before serving requests after restart."""
    result = recover_expired_leases()
    logging.getLogger(__name__).info(
        "execution outbox recovery completed safe_pre_dispatch_requeued=%s dispatching_quarantined=%s",
        result["safe_pre_dispatch_requeued"],
        result["dispatching_quarantined"],
    )


@app.get("/console", include_in_schema=False)
def console_redirect():
    return RedirectResponse(url="/console/", status_code=307)


@app.get("/console/", include_in_schema=False)
def trust_operations_console():
    """Serve the operator console from the packaged, versioned static asset."""
    console_file = Path(__file__).resolve().parent / "console" / "index.html"
    if not console_file.is_file():
        raise HTTPException(status_code=503, detail="Operator console asset is unavailable.")
    return FileResponse(console_file, media_type="text/html")


@app.get("/docs", include_in_schema=False)
def branded_swagger_docs():
    """Serve the API explorer with the same animated sovereign aurora theme."""
    return get_swagger_ui_html(
        openapi_url=app.openapi_url,
        title=f"{app.title} — API Explorer",
        swagger_css_url="/docs-theme.css",
        swagger_ui_parameters={"deepLinking": True, "displayRequestDuration": True},
    )


@app.get("/docs-theme.css", include_in_schema=False)
def swagger_theme_css():
    """Keep the animated background behind the full Swagger document height."""
    return PlainTextResponse(
        r'''
@import url("https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css");
html, body {
  min-height: 100%;
  background: #050711 !important;
}
body {
  min-height: 100vh;
  position: relative;
  isolation: isolate;
  overflow-x: hidden;
  color: #edf5ff;
  background:
    radial-gradient(ellipse at 50% -10%, #1b2450 0, transparent 48%),
    #050711 !important;
}
body::before {
  content: "";
  position: fixed;
  z-index: -2;
  inset: -35%;
  pointer-events: none;
  background: conic-gradient(
    from 0deg at 50% 50%,
    #6d39ff24, #00d9ff2b, #20ffae20,
    #ffcf3922, #ff4fae2b, #6d39ff24
  );
  filter: blur(95px);
  transform-origin: center;
  animation: sovereign-aurora 26s linear infinite;
}
body::after {
  content: "";
  position: fixed;
  z-index: -1;
  inset: 0;
  pointer-events: none;
  background:
    radial-gradient(ellipse at 10% 15%, #25cfff13, transparent 34%),
    radial-gradient(ellipse at 88% 72%, #a64cff19, transparent 38%),
    linear-gradient(180deg, #05071144, #050711b8);
}
@keyframes sovereign-aurora {
  from { transform: rotate(0deg) scale(1); }
  50% { transform: rotate(180deg) scale(1.12); }
  to { transform: rotate(360deg) scale(1); }
}
.swagger-ui {
  min-height: 100vh;
  position: relative;
  background: transparent !important;
  color: #edf5ff;
}
.swagger-ui .topbar {
  background: #080d1bd9;
  border-bottom: 1px solid #9aafff22;
  backdrop-filter: blur(18px);
}
.swagger-ui .wrapper,
.swagger-ui .information-container,
.swagger-ui .scheme-container {
  background: transparent !important;
}
.swagger-ui .scheme-container {
  box-shadow: 0 10px 30px #0003;
}
.swagger-ui .opblock-tag,
.swagger-ui .info .title,
.swagger-ui .info p,
.swagger-ui .info li,
.swagger-ui label,
.swagger-ui .parameter__name,
.swagger-ui .parameter__type,
.swagger-ui .response-col_status,
.swagger-ui table thead tr td,
.swagger-ui table thead tr th {
  color: #e6f1ff !important;
}
.swagger-ui .opblock {
  background: #0d1728d9;
  border-color: #344660;
  box-shadow: 0 10px 28px #0003;
  backdrop-filter: blur(12px);
}
.swagger-ui .opblock .opblock-section-header {
  background: #17243a;
}
.swagger-ui input,
.swagger-ui select,
.swagger-ui textarea {
  background: #080f1d !important;
  color: #edf5ff !important;
  border-color: #3b506d !important;
}
.swagger-ui .btn {
  border-radius: 8px;
}
.swagger-ui .btn.execute {
  background: linear-gradient(110deg, #5ee5f5, #9b9cff 55%, #c48dff);
  border-color: #8cf0ff66;
  color: #07101c;
}
.swagger-ui section.models {
  border-color: #3b506d;
  background: #0d1728c9;
}
.swagger-ui section.models h4,
.swagger-ui .model-title,
.swagger-ui .model {
  color: #e6f1ff;
}
@media (prefers-reduced-motion: reduce) {
  body::before { animation: none; }
}
''',
        media_type="text/css",
    )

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
def chat(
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
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            policy_response = client.post(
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

    provider_config = active_provider_for_tenant(tenant_id)
    try:
        with httpx.Client(timeout=30.0, trust_env=False) as client:
            if provider_config:
                ai_response = client.post(
                    f"{provider_config['base_url']}/chat/completions",
                    headers={"Authorization": f"Bearer {provider_config['api_key']}"},
                    json={
                        "model": provider_config["model"],
                        "messages": [{"role": "user", "content": request.prompt}],
                    },
                )
                ai_response.raise_for_status()
                provider_body = ai_response.json()
                choices = provider_body.get("choices") if isinstance(provider_body, dict) else None
                message = choices[0].get("message") if isinstance(choices, list) and choices else None
                answer = message.get("content") if isinstance(message, dict) else None
                ai_result = {
                    "response": answer,
                    "provider": provider_config["provider"],
                    "model": provider_config["model"],
                }
            else:
                ai_response = client.post(
                    f"{AI_URL}/generate",
                    json={"prompt": request.prompt}
                )
                ai_response.raise_for_status()
                ai_result = ai_response.json()

    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
        write_audit(
            tenant_id,
            request.jurisdiction,
            "error",
            "ai_service_unavailable"
        )
        raise HTTPException(
            status_code=502,
            detail="AI service unavailable or returned an invalid response."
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
        "response": ai_result["response"],
        "provider": ai_result.get("provider", "staging_mock"),
        "model": ai_result.get("model")
    }

