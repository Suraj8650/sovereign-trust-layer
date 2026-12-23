

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(
    title="Sovereign AI Trust Gateway",
    version="0.2.0"
)

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
AI_URL = os.getenv("AI_URL", "http://localhost:9000").rstrip("/")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")


class ChatRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    tenant_id: str = Field(min_length=1, max_length=128)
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


@app.post("/v1/chat")
async def chat(request: ChatRequest):

    policy_input = {
        "input": {
            "tenant_id": request.tenant_id,
            "jurisdiction": request.jurisdiction,
            "prompt": request.prompt
        }
    }

    # Step 1: Policy check. Fail closed if OPA is unavailable.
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
            request.tenant_id,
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
            request.tenant_id,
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

    # Step 2: Denied requests never reach AI.
    if policy_result["allow"] is not True:
        write_audit(
            request.tenant_id,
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

    # Step 3: Approved request reaches AI.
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
            request.tenant_id,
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
            request.tenant_id,
            request.jurisdiction,
            "error",
            "invalid_ai_response"
        )
        raise HTTPException(
            status_code=502,
            detail="Invalid AI response."
        )

    write_audit(
        request.tenant_id,
        request.jurisdiction,
        "allowed",
        "policy_approved"
    )

    return {
        "status": "allowed",
        "trust_decision": "approved",
        "policy_reasons": reasons,
        "response": ai_result["response"]
    }
