"""Run destructive-free adversarial checks against the isolated STL staging gateway.

All writes use a newly registered agent and the synthetic alice@example.test
resource. The gateway executor must remain simulation-only. No real external
email, payment, CRM, or file action is invoked.
"""
from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx


SYNTHETIC_RESOURCE = "email:alice@example.test"
SYNTHETIC_RECIPIENT = "alice@example.test"


def required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def post_with_transient_retry(client: httpx.Client, path: str, *, headers: dict[str, str], json_body: dict) -> httpx.Response:
    """Retry transient gateway errors for repeat-safe authorization/control-plane writes."""
    response = None
    for attempt in range(5):
        response = client.post(path, headers=headers, json=json_body)
        if response.status_code not in {502, 503, 504}:
            return response
        if attempt < 4:
            time.sleep(2 * (attempt + 1))
    return response


def main() -> int:
    base_url = required("STL_STAGING_URL").rstrip("/")
    parsed = urlparse(base_url)
    expect(
        parsed.scheme == "https"
        and parsed.hostname is not None
        and "staging" in parsed.hostname.lower()
        and parsed.hostname.lower().endswith(".onrender.com")
        and parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment,
        "Refusing to run: STL_STAGING_URL must be the HTTPS Render staging hostname.",
    )

    tenant_a = required("STL_STAGING_TENANT_A_API_KEY")
    tenant_b = required("STL_STAGING_TENANT_B_API_KEY")
    approver_a = required("STL_STAGING_APPROVER_A_API_KEY")
    include_expiry = os.getenv("STL_INCLUDE_EXPIRY_TEST", "false").lower() == "true"
    master_key = os.getenv("STL_STAGING_MASTER_ADMIN_KEY", "").strip()

    with httpx.Client(
        base_url=base_url,
        timeout=httpx.Timeout(60.0, connect=10.0),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        health = client.get("/ready")
        expect(health.status_code == 200, f"Staging readiness failed: HTTP {health.status_code}")

        suffix = uuid.uuid4().hex[:12]
        agent_id = "hosted-adversarial-" + suffix
        headers_a = {"X-API-Key": tenant_a}
        headers_b = {"X-API-Key": tenant_b}

        registered = client.post(
            "/v1/agents",
            headers=headers_a,
            json={
                "agent_id": agent_id,
                "display_name": "Hosted staging adversarial test agent",
                "description": "Synthetic, temporary release verification agent",
            },
        )
        expect(registered.status_code == 201, f"Agent registration failed: HTTP {registered.status_code}")
        agent_key = registered.json().get("agent_credential")
        expect(bool(agent_key), "Agent registration did not return its one-time credential.")
        agent_headers = {**headers_a, "X-Agent-Key": agent_key}
        cross_headers = {**headers_b, "X-Agent-Key": agent_key}

        # This endpoint is an upsert keyed by tenant/agent/action/resource,
        # so retrying a transient 502/503/504 cannot create duplicate grants.
        permission = post_with_transient_retry(
            client,
            "/v1/control/permissions",
            headers=headers_a,
            json_body={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": SYNTHETIC_RESOURCE,
                "allow_high_risk": False,
            },
        )
        expect(permission.status_code == 201, f"Permission creation failed: HTTP {permission.status_code}")

        # Tenant B must not see, revoke, or act as Tenant A's agent.
        cross_auth = client.post(
            "/v1/authorize",
            headers=cross_headers,
            json={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": SYNTHETIC_RESOURCE,
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "context": "Hosted cross-tenant denial test; synthetic only",
            },
        )
        expect(cross_auth.status_code == 401, f"Cross-tenant agent use was not denied: HTTP {cross_auth.status_code}")

        other_agents = client.get("/v1/agents", headers=headers_b)
        expect(other_agents.status_code == 200, f"Tenant B agent listing failed: HTTP {other_agents.status_code}")
        visible_agents = other_agents.json().get("agents", [])
        expect(
            not any(item.get("agent_id") == agent_id for item in visible_agents),
            "Tenant B can see Tenant A's agent.",
        )

        cross_revoke = client.post(
            f"/v1/agents/{agent_id}/revoke",
            headers=headers_b,
        )
        expect(cross_revoke.status_code == 404, f"Cross-tenant revoke was not hidden: HTTP {cross_revoke.status_code}")

        # Same idempotency key must replay; a different key must not execute
        # the same authorization again.
        low = post_with_transient_retry(
            client,
            "/v1/authorize",
            headers=agent_headers,
            json_body={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": SYNTHETIC_RESOURCE,
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "context": "Hosted replay resistance test; synthetic only",
            },
        )
        expect(low.status_code == 200 and low.json().get("decision") == "allow", f"Low-risk synthetic authorization did not allow: HTTP {low.status_code}; response={low.text[:500]}")
        low_id = low.json()["authorization_id"]
        idem = "hosted-replay-" + suffix
        first = post_with_transient_retry(
            client,
            f"/v1/execute/{low_id}",
            headers={**agent_headers, "Idempotency-Key": idem},
            json_body={},
        )
        expect(first.status_code == 200, f"First synthetic execution failed: HTTP {first.status_code}; response={first.text[:500]}")
        expect(first.json().get("result", {}).get("side_effect_performed") is False, "Gateway reported a real external side effect.")
        replay = post_with_transient_retry(
            client,
            f"/v1/execute/{low_id}",
            headers={**agent_headers, "Idempotency-Key": idem},
            json_body={},
        )
        expect(replay.status_code == 200 and replay.json().get("replayed") is True, f"Same-key replay was not safely deduplicated: HTTP {replay.status_code}; response={replay.text[:500]}")
        different_key = post_with_transient_retry(
            client,
            f"/v1/execute/{low_id}",
            headers={**agent_headers, "Idempotency-Key": idem + "-different"},
            json_body={},
        )
        expect(different_key.status_code == 409, f"Different-key replay was not rejected: HTTP {different_key.status_code}")

        # Cross-tenant approval visibility and the human approval boundary.
        held = post_with_transient_retry(
            client,
            "/v1/authorize",
            headers=agent_headers,
            json_body={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": SYNTHETIC_RESOURCE,
                "jurisdiction": "IN-DPDP",
                "risk_level": "high",
                "context": "Hosted approval boundary test; synthetic only",
            },
        )
        expect(held.status_code == 200 and held.json().get("decision") == "require_approval", f"High-risk action did not require human approval: HTTP {held.status_code}; response={held.text[:500]}")
        held_body = held.json()
        approval_id = held_body["approval_id"]
        authorization_id = held_body["authorization_id"]

        cross_read = client.get(
            f"/v1/approvals/{approval_id}",
            headers=headers_b,
        )
        expect(cross_read.status_code == 404, f"Tenant B can read Tenant A's approval: HTTP {cross_read.status_code}")

        pending = post_with_transient_retry(
            client,
            f"/v1/execute/{authorization_id}",
            headers={**agent_headers, "Idempotency-Key": "hosted-pending-" + suffix},
            json_body={},
        )
        expect(pending.status_code == 409, f"Pending approval executed or returned an unexpected status: HTTP {pending.status_code}")

        approved = client.post(
            f"/v1/approvals/{approval_id}/decision",
            headers={"X-Approver-Key": approver_a},
            json={"decision": "approve"},
        )
        expect(approved.status_code == 200, f"Authorized human approval failed: HTTP {approved.status_code}")
        expect(approved.json().get("action_executed") is False, "Approval endpoint executed the action itself.")

        after_approval = post_with_transient_retry(
            client,
            f"/v1/execute/{authorization_id}",
            headers={**agent_headers, "Idempotency-Key": "hosted-approved-" + suffix},
            json_body={},
        )
        expect(after_approval.status_code == 200, f"Approved synthetic execution failed: HTTP {after_approval.status_code}")
        expect(after_approval.json().get("result", {}).get("side_effect_performed") is False, "Approved action performed an external side effect.")

        # Optional 15-minute expiry drill. This is intentionally opt-in because
        # it waits for the actual authorization lifetime rather than mutating DB state.
        if include_expiry:
            expiry_held = client.post(
                "/v1/authorize",
                headers=agent_headers,
                json={
                    "agent_id": agent_id,
                    "action": "send_email",
                    "resource": SYNTHETIC_RESOURCE,
                    "jurisdiction": "IN-DPDP",
                    "risk_level": "high",
                    "context": "Hosted authorization expiry test; synthetic only",
                },
            )
            expect(
                expiry_held.status_code == 200
                and expiry_held.json().get("decision") == "require_approval",
                "Expiry test did not create a pending approval.",
            )
            expiry_body = expiry_held.json()
            expires_at = datetime.fromisoformat(expiry_body["expires_at"])
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            wait_seconds = (expires_at - datetime.now(timezone.utc)).total_seconds() + 2
            expect(0 < wait_seconds <= 16 * 60, "Authorization expiry is outside the expected 15-minute window.")
            print(f"Expiry drill: waiting approximately {int(wait_seconds)} seconds for the real authorization TTL.")
            time.sleep(wait_seconds)

            late_approval = client.post(
                f"/v1/approvals/{expiry_body['approval_id']}/decision",
                headers={"X-Approver-Key": approver_a},
                json={"decision": "approve"},
            )
            expect(late_approval.status_code == 410, f"Expired approval decision was not rejected: HTTP {late_approval.status_code}")

            still_pending = client.get(
                f"/v1/approvals/{expiry_body['approval_id']}",
                headers=headers_a,
            )
            expect(
                still_pending.status_code == 200
                and still_pending.json().get("status") == "pending",
                "Expired approval state changed unexpectedly.",
            )
            expired_execution = client.post(
                f"/v1/execute/{expiry_body['authorization_id']}",
                headers={**agent_headers, "Idempotency-Key": "hosted-expired-" + suffix},
                json={},
            )
            expect(expired_execution.status_code == 410, f"Expired authorization executed or returned unexpected status: HTTP {expired_execution.status_code}")

        # Revocation must invalidate an authorization that was created earlier.
        revoke_auth = post_with_transient_retry(
            client,
            "/v1/authorize",
            headers=agent_headers,
            json_body={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": SYNTHETIC_RESOURCE,
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "context": "Hosted revocation test; synthetic only",
            },
        )
        expect(revoke_auth.status_code == 200 and revoke_auth.json().get("decision") == "allow", "Could not create pre-revocation authorization.")
        revoke_id = revoke_auth.json()["authorization_id"]

        revoked = client.post(
            f"/v1/agents/{agent_id}/revoke",
            headers=headers_a,
        )
        expect(revoked.status_code == 200, f"Agent revocation failed: HTTP {revoked.status_code}")
        blocked = post_with_transient_retry(
            client,
            f"/v1/execute/{revoke_id}",
            headers={**agent_headers, "Idempotency-Key": "hosted-revoked-" + suffix},
            json_body={},
        )
        expect(blocked.status_code == 401, f"Revoked agent executed an earlier authorization: HTTP {blocked.status_code}")

        if master_key:
            audit = client.get("/v1/audit/verify", headers={"X-Master-Key": master_key})
            expect(audit.status_code == 200 and audit.json().get("status") == "verified", "Staging audit verification failed.")

    print("PASS: hosted staging tenant isolation, approval boundary, replay resistance, revocation, and simulation-only execution.")
    if include_expiry:
        print("PASS: real 15-minute authorization expiry blocks approval and execution.")
    if master_key:
        print("PASS: hosted staging audit chain verifies.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
