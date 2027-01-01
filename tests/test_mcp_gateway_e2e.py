"""End-to-end checks for the local Docker Compose gateway and MCP demo.

Run only against a fresh disposable Compose stack. No external services are
called; the gateway executor is simulation-only and the MCP sink is local.
"""
import asyncio
import hashlib
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway_database import connect_gateway_db

BASE = "http://127.0.0.1:8000"
TENANT = os.getenv("TEST_TENANT_API_KEY", "demo-key")
APPROVER = os.getenv("TEST_APPROVER_API_KEY", "demo-approver-key")
AGENT_ID = "mcp-demo-agent"


def request(method, path, **kwargs):
    return httpx.request(method, BASE + path, timeout=10.0, **kwargs)


def ensure_managed_tenant():
    if not os.getenv("GATEWAY_DATABASE_URL"):
        return
    key_hash = hashlib.sha256(TENANT.encode("utf-8")).hexdigest()
    with connect_gateway_db(timeout=5) as db:
        db.execute("BEGIN IMMEDIATE")
        tenant = db.execute(
            "SELECT tenant_id FROM tenants WHERE tenant_id = ?",
            ("ci-tenant",),
        ).fetchone()
        if tenant is None:
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                ("ci-tenant", "CI MCP integration tenant", "2027-01-01T00:00:00+00:00"),
            )
        key = db.execute(
            "SELECT key_id FROM tenant_api_keys "
            "WHERE tenant_id = ? AND key_hash = ? AND status = 'active'",
            ("ci-tenant", key_hash),
        ).fetchone()
        if key is None:
            db.execute(
                "INSERT INTO tenant_api_keys "
                "(key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (
                    str(uuid.uuid4()),
                    "ci-tenant",
                    key_hash,
                    "2027-01-01T00:00:00+00:00",
                ),
            )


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


def parse_tool_result(result):
    assert not result.isError, result
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        return structured
    return json.loads(result.content[0].text)


async def run_mcp_demo(agent_key: str):
    server_path = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "mcp-email-sandbox"
        / "server.py"
    )
    with tempfile.TemporaryDirectory() as temp_dir:
        env = {
            "SOVEREIGN_URL": BASE,
            "SOVEREIGN_TENANT_API_KEY": TENANT,
            "SOVEREIGN_AGENT_ID": AGENT_ID,
            "SOVEREIGN_AGENT_API_KEY": agent_key,
            "SANDBOX_DB_PATH": str(Path(temp_dir) / "mailbox.db"),
        }
        params = StdioServerParameters(
            command=sys.executable,
            args=[str(server_path)],
            env=env,
            cwd=str(server_path.parent),
        )
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = {tool.name for tool in tools.tools}
                assert {
                    "send_email",
                    "execute_approved_email",
                    "list_sandbox_inbox",
                }.issubset(names)

                low = parse_tool_result(await session.call_tool(
                    "send_email",
                    arguments={
                        "recipient": "alice@example.test",
                        "subject": "Allowed MCP action",
                        "body": "Synthetic allowed message.",
                        "idempotency_key": "mcp-e2e-allow-001",
                        "risk_level": "low",
                    },
                ))
                assert low["status"] == "delivered_to_sandbox", low
                assert low["external_email_sent"] is False

                denied = parse_tool_result(await session.call_tool(
                    "send_email",
                    arguments={
                        "recipient": "alice@example.test",
                        "subject": "Denied MCP action",
                        "body": "Synthetic critical-risk message.",
                        "idempotency_key": "mcp-e2e-deny-001",
                        "risk_level": "critical",
                    },
                ))
                assert denied["status"] == "denied", denied

                held = parse_tool_result(await session.call_tool(
                    "send_email",
                    arguments={
                        "recipient": "alice@example.test",
                        "subject": "Approval required",
                        "body": "Synthetic high-risk message.",
                        "idempotency_key": "mcp-e2e-approval-001",
                        "risk_level": "high",
                    },
                ))
                assert held["status"] == "held_for_human_approval", held
                decision = request(
                    "POST",
                    f"/v1/approvals/{held['approval_id']}/decision",
                    headers={"X-Approver-Key": APPROVER},
                    json={"decision": "approve"},
                )
                assert decision.status_code == 200, decision.text
                tampered = parse_tool_result(await session.call_tool(
                    "execute_approved_email",
                    arguments={
                        "authorization_id": held["authorization_id"],
                        "body_override": "Changed after human approval",
                    },
                ))
                assert tampered["status"] == "not_executed", tampered
                assert tampered["gateway"]["http_status"] == 403, tampered

                executed = parse_tool_result(await session.call_tool(
                    "execute_approved_email",
                    arguments={"authorization_id": held["authorization_id"]},
                ))
                assert executed["status"] == "delivered_to_sandbox", executed

                # Approval exists, but revoking the agent before execution
                # must still stop the pending tool action.
                revoked_pending = parse_tool_result(await session.call_tool(
                    "send_email",
                    arguments={
                        "recipient": "alice@example.test",
                        "subject": "Must not be delivered",
                        "body": "Synthetic action after revocation race.",
                        "idempotency_key": "mcp-e2e-revoke-001",
                        "risk_level": "high",
                    },
                ))
                assert revoked_pending["status"] == "held_for_human_approval"

                revoked = request(
                    "POST",
                    f"/v1/agents/{AGENT_ID}/revoke",
                    headers={"X-API-Key": TENANT},
                )
                assert revoked.status_code == 200, revoked.text
                approved_after_revoke = request(
                    "POST",
                    f"/v1/approvals/{revoked_pending['approval_id']}/decision",
                    headers={"X-Approver-Key": APPROVER},
                    json={"decision": "approve"},
                )
                assert approved_after_revoke.status_code == 200, approved_after_revoke.text

                blocked = parse_tool_result(await session.call_tool(
                    "execute_approved_email",
                    arguments={
                        "authorization_id": revoked_pending["authorization_id"]
                    },
                ))
                assert blocked["status"] == "not_executed", blocked

                inbox = parse_tool_result(
                    await session.call_tool("list_sandbox_inbox", arguments={})
                )
                subjects = [email["subject"] for email in inbox["emails"]]
                assert "Allowed MCP action" in subjects
                assert "Approval required" in subjects
                assert "Denied MCP action" not in subjects
                assert "Must not be delivered" not in subjects
                assert len(inbox["emails"]) == 2
                assert inbox["external_email_sent"] is False


def main():
    wait_for_gateway()
    ensure_managed_tenant()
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

    permission = request(
        "POST",
        "/v1/control/permissions",
        headers=tenant_headers,
        json={
            "agent_id": AGENT_ID,
            "action": "send_email",
            "resource": "*",
            "allow_high_risk": False,
        },
    )
    assert permission.status_code == 201, permission.text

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

    # Verify core API allow/deny/approval/replay semantics.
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
    different_key = request(
        "POST",
        f"/v1/execute/{authorization_id}",
        headers={**headers, "Idempotency-Key": key + "-different"},
        json={},
    )
    assert different_key.status_code == 409, different_key.text

    held = authorize("high")
    assert held.status_code == 200, held.text
    held_body = held.json()
    assert held_body["decision"] == "require_approval"
    pending_execution = request(
        "POST",
        f"/v1/execute/{held_body['authorization_id']}",
        headers={**headers, "Idempotency-Key": "pending-" + str(uuid.uuid4())},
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
    approved_execution = request(
        "POST",
        f"/v1/execute/{held_body['authorization_id']}",
        headers={**headers, "Idempotency-Key": "approved-" + str(uuid.uuid4())},
        json={},
    )
    assert approved_execution.status_code == 200, approved_execution.text

    denied = authorize("critical")
    assert denied.status_code == 200, denied.text
    assert denied.json()["decision"] == "deny"

    unauthorized = request(
        "POST", "/v1/authorize", headers=headers,
        json={
            "agent_id": AGENT_ID,
            "action": "delete_account",
            "resource": "account:unauthorized-user",
            "jurisdiction": "IN-DPDP",
            "risk_level": "low",
            "context": "explicit permission boundary test",
        },
    )
    assert unauthorized.status_code == 200, unauthorized.text
    assert unauthorized.json()["decision"] == "deny", unauthorized.text

    asyncio.run(run_mcp_demo(agent_key))

    audit = request(
        "GET", "/v1/audit/verify",
        headers={"X-Master-Key": "ci-master-key"},
    )
    assert audit.status_code == 200, audit.text
    assert audit.json()["status"] == "verified", audit.text
    print(
        "PASS: API + MCP stdio allow/deny/approval/revocation/replay; "
        "synthetic inbox only"
    )


if __name__ == "__main__":
    main()
