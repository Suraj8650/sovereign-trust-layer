"""Sovereign MCP adapter: controlled email actions against a local fake inbox.

The adapter calls Sovereign before any sandbox side effect. No SMTP client is
used. The gateway currently records a simulation execution; this adapter then
writes to its isolated SQLite mailbox using the same idempotency key.
"""
import os
import re
import uuid

import httpx
from mcp.server.fastmcp import FastMCP

from sandbox_store import (
    deliver_email,
    get_pending_email,
    initialize_store,
    save_pending_email,
)

SOVEREIGN_URL = os.getenv("SOVEREIGN_URL", "http://127.0.0.1:8000").rstrip("/")
TENANT_API_KEY = os.getenv("SOVEREIGN_TENANT_API_KEY", "")
AGENT_ID = os.getenv("SOVEREIGN_AGENT_ID", "mcp-demo-agent")
AGENT_API_KEY = os.getenv("SOVEREIGN_AGENT_API_KEY", "")
JURISDICTION = os.getenv("SOVEREIGN_JURISDICTION", "IN-DPDP")

mcp = FastMCP("Sovereign Agent Authorization Demo")
initialize_store()


def _validate_config():
    if not TENANT_API_KEY or not AGENT_API_KEY:
        raise RuntimeError(
            "Set SOVEREIGN_TENANT_API_KEY and SOVEREIGN_AGENT_API_KEY"
        )


def _validate_email(recipient: str, subject: str, body: str):
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", recipient):
        raise ValueError("recipient must be a valid synthetic email address")
    if not subject.strip() or len(subject) > 200:
        raise ValueError("subject must contain 1-200 characters")
    if not body.strip() or len(body) > 10000:
        raise ValueError("body must contain 1-10000 characters")


async def _gateway_post(path: str, payload: dict, idempotency_key: str | None = None):
    _validate_config()
    headers = {
        "X-API-Key": TENANT_API_KEY,
        "X-Agent-Key": AGENT_API_KEY,
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    async with httpx.AsyncClient(timeout=12.0) as client:
        response = await client.post(
            f"{SOVEREIGN_URL}{path}",
            json=payload,
            headers=headers,
        )
        if response.is_error:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text
            return {"http_status": response.status_code, "error": detail}
        return response.json()


async def _execute_authorized(authorization_id: str, key: str, email: dict):
    result = await _gateway_post(
        f"/v1/execute/{authorization_id}",
        {"action_arguments": email},
        key,
    )
    if result.get("error"):
        return {
            "status": "not_executed",
            "authorization_id": authorization_id,
            "gateway": result,
        }
    if result.get("execution_status") != "succeeded":
        return {
            "status": "not_executed",
            "authorization_id": authorization_id,
            "gateway": result,
        }

    # The destination is an isolated fake inbox. Its unique key makes retries
    # safe even if the adapter crashes after the gateway records execution.
    delivered = deliver_email(
        key,
        email["recipient"],
        email["subject"],
        email["body"],
    )
    return {
        "status": "delivered_to_sandbox",
        "authorization_id": authorization_id,
        "execution_id": result.get("execution_id"),
        "replayed": result.get("replayed", False),
        "sandbox_email": delivered,
        "external_email_sent": False,
    }


@mcp.tool()
async def send_email(
    recipient: str,
    subject: str,
    body: str,
    idempotency_key: str,
    risk_level: str = "low",
) -> dict:
    """Request an email action. It is delivered only to the local fake inbox.

    Use risk_level='high' to demonstrate the human-approval hold. The
    idempotency_key must be stable across retries of the same intended action.
    """
    _validate_email(recipient, subject, body)
    if risk_level not in {"low", "medium", "high", "critical"}:
        raise ValueError("risk_level must be low, medium, high, or critical")
    if not idempotency_key or len(idempotency_key) > 200:
        raise ValueError("Provide a stable idempotency_key (1-200 chars)")

    email = {"recipient": recipient, "subject": subject, "body": body}
    authorization = await _gateway_post(
        "/v1/authorize",
        {
            "agent_id": AGENT_ID,
            "action": "send_email",
            "resource": f"email:{recipient}",
            "jurisdiction": JURISDICTION,
            "risk_level": risk_level,
            "context": "MCP sandbox email action; synthetic data only",
            "action_arguments": email,
        },
    )
    if authorization.get("error"):
        return {"status": "authorization_failed", "gateway": authorization}

    decision = authorization.get("decision")
    authorization_id = authorization.get("authorization_id")
    if decision == "deny":
        return {
            "status": "denied",
            "authorization_id": authorization_id,
            "reasons": authorization.get("reasons", []),
            "side_effect_performed": False,
        }

    if decision == "require_approval":
        save_pending_email(
            authorization_id,
            idempotency_key,
            recipient,
            subject,
            body,
        )
        return {
            "status": "held_for_human_approval",
            "authorization_id": authorization_id,
            "approval_id": authorization.get("approval_id"),
            "approval_console": f"{SOVEREIGN_URL}/console/",
            "side_effect_performed": False,
            "next_step": (
                "A human approver must approve this authorization in the "
                "Sovereign console. Then call execute_approved_email."
            ),
        }

    if decision != "allow":
        return {
            "status": "blocked_unknown_decision",
            "decision": decision,
            "side_effect_performed": False,
        }

    return await _execute_authorized(authorization_id, idempotency_key, email)


@mcp.tool()
async def execute_approved_email(
    authorization_id: str,
    body_override: str | None = None,
) -> dict:
    """Execute a held email; a changed body is rejected by Sovereign's action digest."""
    pending = get_pending_email(authorization_id)
    if pending is None:
        return {"status": "not_found", "authorization_id": authorization_id}
    email = {
        "recipient": pending["recipient"],
        "subject": pending["subject"],
        "body": pending["body"],
    }
    if body_override is not None:
        email["body"] = body_override
    return await _execute_authorized(
        authorization_id,
        pending["idempotency_key"],
        email,
    )


@mcp.tool()
async def list_sandbox_inbox() -> dict:
    """List synthetic emails delivered to the local sandbox mailbox."""
    from sandbox_store import list_emails
    return {"emails": list_emails(), "external_email_sent": False}


if __name__ == "__main__":
    mcp.run(transport="stdio")
