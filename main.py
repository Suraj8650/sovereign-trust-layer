import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")
MOCK_AI_URL = os.getenv("MOCK_AI_URL", "http://localhost:9000").rstrip("/")
AUDIT_LOG_PATH = Path(os.getenv("AUDIT_LOG_PATH", "./data/audit.jsonl"))

app = FastAPI(title="Sovereign AI Trust Gateway", version="0.1.0")


class ChatRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    jurisdiction: str = Field(min_length=1, max_length=32)
    prompt: str = Field(min_length=1, max_length=8000)


def write_audit_event(event: dict[str, Any]) -> None:
    # Metadata only: prompt text and credentials are deliberately excluded.
    AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event, ensure_ascii=False) + "\n")


async def get_policy_decision(payload: ChatRequest) -> dict[str, Any]:
    policy_input = {"input": {
        "tenant_id": payload.tenant_id,
        "jurisdiction": payload.jurisdiction,
        "prompt": payload.prompt,
    }}
    async with httpx.AsyncClient(timeout=5.0) as client:
        response = await client.post(
            f"{OPA_URL}/v1/data/trust/decision", json=policy_input
        )
        response.raise_for_status()
        result = response.json().get("result")
    if not isinstance(result, dict) or not isinstance(result.get("allow"), bool):
        raise RuntimeError("OPA returned an invalid policy decision")
    return result


@app.get("/health")
async def health() -> dict[str, Any]:
    dependencies = {}
    async with httpx.AsyncClient(timeout=2.0) as client:
        for name, url in (("opa", OPA_URL), ("mock_ai", MOCK_AI_URL)):
            try:
                response = await client.get(f"{url}/health")
                dependencies[name] = "ok" if response.is_success else "unhealthy"
            except httpx.HTTPError:
                dependencies[name] = "unreachable"
    healthy = all(value == "ok" for value in dependencies.values())
    return {"status": "ok" if healthy else "degraded", "dependencies": dependencies}


@app.post("/v1/chat")
async def chat(payload: ChatRequest) -> dict[str, Any]:
    request_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()

    try:
        decision = await get_policy_decision(payload)
    except (httpx.HTTPError, ValueError, RuntimeError):
        event = {
            "request_id": request_id, "timestamp": timestamp,
            "tenant_id": payload.tenant_id, "jurisdiction": payload.jurisdiction,
            "decision": "deny", "reason": "policy_engine_unavailable_or_invalid",
        }
        try:
            write_audit_event(event)
        except OSError:
            pass
        raise HTTPException(status_code=503, detail={
            "request_id": request_id, "decision": "deny",
            "reason": "policy_engine_unavailable_or_invalid",
        })

    allowed = decision["allow"] is True
    event = {
        "request_id": request_id, "timestamp": timestamp,
        "tenant_id": payload.tenant_id, "jurisdiction": payload.jurisdiction,
        "decision": "allow" if allowed else "deny",
        "reason": str(decision.get("reason", "unspecified"))[:128],
    }
    try:
        write_audit_event(event)
    except OSError:
        raise HTTPException(status_code=503, detail={
            "request_id": request_id, "decision": "deny",
            "reason": "audit_log_unavailable",
        })

    if not allowed:
        raise HTTPException(status_code=403, detail={
            "request_id": request_id, "decision": "deny",
            "reason": event["reason"],
        })

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            upstream = await client.post(
                f"{MOCK_AI_URL}/generate", json={"prompt": payload.prompt}
            )
            upstream.raise_for_status()
            upstream_body = upstream.json()
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail={
            "request_id": request_id, "reason": "upstream_unavailable",
        })

    return {
        "request_id": request_id,
        "decision": "allow",
        "policy_reason": event["reason"],
        "response": upstream_body.get("response", ""),
        "upstream": "mock-ai",
    }
