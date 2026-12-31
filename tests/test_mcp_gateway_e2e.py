"""End-to-end API checks for the local Docker Compose gateway demo.

Run only against a fresh disposable Compose stack. No external services are
called; the gateway executor is simulation-only.
"""
import time
import uuid

import httpx

BASE = "http://127.0.0.1:8000"
TENANT = "demo-key"
APPROVER = "demo-approver-key"
AGENT_ID = "mcp-demo-agent"


def request(method, path, **kwargs):
    response = httpx.request(method, BASE + path, timeout=10.0, **kwargs)
    return response


def wait_for_gateway():
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            if request("GET", "/health").status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(2)
    raise AssertionError("Gateway did not become healthy")


def main():
    wait_for_gateway()
    tenant_headers = {"X-API-Key": TENANT}

    registered = request(
        "POST",
        "/v1/agents",
        headers=tenant_headers,
        json={
            "agent_id": AGENT_ID,
            "display_name": "MCP Email Sandbox",
            "description": "Synthetic end-to-end test agent",
        },
    )
    assert registered.status_code == 201, registered.text
    agent_key = registered.json()["agent_credential"]
    headers = {
        **tenant_headers,
        "X-Agent-Key": agent_key,
    }

    def authorize(risk):
        return request(
            "POST",
            "/v1/authorize",
            headers=headers,
            json={
                "agent_id": AGENT_ID,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": risk,
                "context": "synthetic MCP e2e test",
            },
        )

    # Allowed request and same-key replay.
    allowed = authorize("low")
    assert allowed.status_code == 200, allowed.text
    allowed_body = allowed.json()
    assert allowed_body["decision"] == "allow"
    authorization_id = allowed_body["authorization_id"]
    key = "e2e-" + str(uuid.uuid4())
    execution = request(
        "POST",
        f"/v1/execute/{authorization_id}",
        headers={**headers, "Idempotency-Key": key},
        json={},
    )
    assert execution.status_code == 200, execution.text
    assert execution.json()["result"]["side_effect_performed"] is False
    replay = request(
        "POST",
        f"/v1/execute/{authorization_id}",
        headers={**headers, "Idempotency-Key": key},
        json={},
    )
    assert replay.status_code == 200, replay.text
    assert replay.json()["replayed"] is True

    # Same authorization cannot be executed with a different key.
    different_key = request(
        "POST",
        f"/v1/execute/{authorization_id}",
        headers={**headers, "Idempotency-Key": key + "-different"},
        json={},
    )
    assert different_key.status_code == 409, different_key.text

    # High-risk request is held; pending approval cannot execute.
    held = authorize("high")
    assert held.status_code == 200, held.text
    held_body = held.json()
    assert held_body["decision"] == "require_approval"
    held_id = held_body["authorization_id"]
    held_key = "e2e-" + str(uuid.uuid4())
    pending_execution = request(
        "POST",
        f"/v1/execute/{held_id}",
        headers={**headers, "Idempotency-Key": held_key},
        json={},
    )
    assert pending_execution.status_code == 409, pending_execution.text

    approved = request(
        "POST",
        f"/v1/approvals/{held_body['approval_id']}/decision",
        headers={"X-Approver-Key": APPROVER},
        json={"decision": "approve"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["action_executed"] is False
    approved_execution = request(
        "POST",
        f"/v1/execute/{held_id}",
        headers={**headers, "Idempotency-Key": held_key},
        json={},
    )
    assert approved_execution.status_code == 200, approved_execution.text

    # Critical risk is denied by policy.
    denied = authorize("critical")
    assert denied.status_code == 200, denied.text
    assert denied.json()["decision"] == "deny"

    # Revocation invalidates the agent credential even for an existing grant.
    revoke = request(
        "POST",
        f"/v1/agents/{AGENT_ID}/revoke",
        headers=tenant_headers,
    )
    assert revoke.status_code == 200, revoke.text
    after_revoke = authorize("low")
    assert after_revoke.status_code == 401, after_revoke.text
    revoked_execution = request(
        "POST",
        f"/v1/execute/{authorization_id}",
        headers={**headers, "Idempotency-Key": key},
        json={},
    )
    assert revoked_execution.status_code == 401, revoked_execution.text

    print("PASS: allow, deny, approval hold, approval, replay, idempotency, revocation")


if __name__ == "__main__":
    main()
