
import os
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(
    title="Sovereign AI Trust Gateway",
    version="0.1.0"
)

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181")
AI_URL = os.getenv("AI_URL", "http://localhost:9000")
AUDIT_FILE = os.getenv("AUDIT_FILE", "audit.jsonl")


class ChatRequest(BaseModel):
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
    return {"status": "ok", "service": "trust-gateway"}


@app.post("/v1/chat")
async def chat(request: ChatRequest):
    policy_input = {
        "input": {
            "tenant_id": request.tenant_id,
            "jurisdiction": request.jurisdiction,
            "prompt": request.prompt
        }
    }

    # Step 1: Ask OPA for a policy decision
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            policy_response = await client.post(
                f"{OPA_URL}/v1/data/trust/decision",
                json=policy_input
            )
            policy_response.raise_for_status()
            policy_result = policy_response.json().get("result")

    except Exception:
        write_audit(
            request.tenant_id,
            request.jurisdiction,
            "error",
            "policy_engine_unavailable"
        )
        raise HTTPException(
            status_code=503,
            detail="Trust policy engine unavailable. Request blocked."
        )

    if not isinstance(policy_result, dict):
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

    allowed = policy_result.get("allow") is True
    reasons = policy_result.get("reasons", [])

    # Step 2: Block denied requests
    if not allowed:
        write_audit(
            request.tenant_id,
            request.jurisdiction,
            "denied",
            ",".join(reasons)
        )
        raise HTTPException(
            status_code=403,
            detail={
                "message": "Request blocked by Trust Layer",
                "reasons": reasons
            }
        )

    # Step 3: Only approved requests reach AI
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            ai_response = await client.post(
                f"{AI_URL}/generate",
                json={"prompt": request.prompt}
            )
            ai_response.raise_for_status()
            ai_result = ai_response.json()

    except Exception:
        write_audit(
            request.tenant_id,
            request.jurisdiction,
            "error",
            "ai_service_unavailable"
        )
        raise HTTPException(
            status_code=502,
            detail="AI service unavailable"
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
        "response": ai_result.get("response")
    }

