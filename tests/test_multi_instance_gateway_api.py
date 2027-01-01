"""Cross-instance PostgreSQL concurrency tests using two independent gateway processes."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import sys
import threading
import uuid

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway_database import connect_gateway_db


BASES = ("http://127.0.0.1:8001", "http://127.0.0.1:8002")
TENANT_KEY = os.environ["TEST_TENANT_API_KEY"]
APPROVER_KEY = os.environ["TEST_APPROVER_API_KEY"]
MASTER_KEY = os.environ["MASTER_ADMIN_KEY"]


def request(base, method, path, *, headers=None, json=None):
    with httpx.Client(timeout=15.0, trust_env=False) as client:
        return client.request(method, base + path, headers=headers, json=json)


def tenant_headers(agent_key=None):
    headers = {"X-API-Key": TENANT_KEY}
    if agent_key:
        headers["X-Agent-Key"] = agent_key
    return headers


def register_agent(agent_id):
    response = request(
        BASES[0], "POST", "/v1/agents",
        headers=tenant_headers(),
        json={
            "agent_id": agent_id,
            "display_name": "Cross-instance integration agent",
            "description": "Synthetic two-process PostgreSQL test",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["agent_credential"]


def grant_permission(agent_id):
    response = request(
        BASES[0], "POST", "/v1/control/permissions",
        headers=tenant_headers(),
        json={
            "agent_id": agent_id,
            "action": "send_email",
            "resource": "email:alice@example.test",
            "allow_high_risk": False,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["permission"]["permission_id"]


def authorize(agent_id, agent_key, risk="low"):
    response = request(
        BASES[1], "POST", "/v1/authorize",
        headers=tenant_headers(agent_key),
        json={
            "agent_id": agent_id,
            "action": "send_email",
            "resource": "email:alice@example.test",
            "jurisdiction": "IN-DPDP",
            "risk_level": risk,
            "context": "Cross-instance PostgreSQL integration test",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def execute(base, authorization_id, agent_key, idempotency_key):
    return request(
        base, "POST", f"/v1/execute/{authorization_id}",
        headers={
            **tenant_headers(agent_key),
            "Idempotency-Key": idempotency_key,
        },
        json={},
    )


def seed_second_tenant():
    tenant_id = "cross-instance-other-" + uuid.uuid4().hex[:12]
    api_key = "tnt_cross_instance_" + uuid.uuid4().hex
    db = connect_gateway_db(timeout=5)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
            "VALUES (?, ?, 'active', ?)",
            (tenant_id, "Cross-instance isolation tenant", "2027-01-01T00:00:00+00:00"),
        )
        db.execute(
            "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
            "VALUES (?, ?, ?, 'active', ?)",
            (
                str(uuid.uuid4()),
                tenant_id,
                hashlib.sha256(api_key.encode()).hexdigest(),
                "2027-01-01T00:00:00+00:00",
            ),
        )
        db.commit()
    finally:
        db.close()
    return api_key


def main():
    suffix = uuid.uuid4().hex[:10]
    agent_id = "multi-instance-" + suffix
    agent_key = register_agent(agent_id)
    permission_id = grant_permission(agent_id)

    # A second tenant cannot see or revoke the first tenant's agent across
    # either gateway process.
    other_key = seed_second_tenant()
    other_list = request(
        BASES[1], "GET", "/v1/agents",
        headers={"X-API-Key": other_key},
    )
    assert other_list.status_code == 200, other_list.text
    assert not any(item["agent_id"] == agent_id for item in other_list.json()["agents"])
    cross_revoke = request(
        BASES[0], "POST", f"/v1/agents/{agent_id}/revoke",
        headers={"X-API-Key": other_key},
    )
    assert cross_revoke.status_code == 404, cross_revoke.text

    # Approval is one-winner even when separate gateway processes race.
    held = authorize(agent_id, agent_key, "high")
    assert held["decision"] == "require_approval", held
    approval_id = held["approval_id"]

    approval_barrier = threading.Barrier(4)

    def decide(index):
        approval_barrier.wait(timeout=10)
        return request(
            BASES[index % 2], "POST", f"/v1/approvals/{approval_id}/decision",
            headers={"X-Approver-Key": APPROVER_KEY},
            json={"decision": "approve"},
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        decisions = list(pool.map(decide, range(4)))
    statuses = [response.status_code for response in decisions]
    assert statuses.count(200) == 1, statuses
    assert statuses.count(409) == 3, statuses

    approved_execution = execute(
        BASES[1], held["authorization_id"], agent_key, "multi-approved-" + suffix
    )
    assert approved_execution.status_code == 200, approved_execution.text
    assert approved_execution.json()["execution_status"] == "succeeded"
    assert approved_execution.json()["result"]["side_effect_performed"] is False

    # Duplicate execution routed to different gateway processes must reserve
    # only one execution record and return one stable execution identifier.
    allowed = authorize(agent_id, agent_key, "low")
    idem = "multi-idem-" + suffix

    duplicate_barrier = threading.Barrier(4)

    def duplicate(index):
        duplicate_barrier.wait(timeout=10)
        return execute(BASES[index % 2], allowed["authorization_id"], agent_key, idem)

    with ThreadPoolExecutor(max_workers=4) as pool:
        duplicates = list(pool.map(duplicate, range(4)))
    assert all(response.status_code in {200, 409} for response in duplicates), [
        (response.status_code, response.text) for response in duplicates
    ]
    successes = [response.json() for response in duplicates if response.status_code == 200]
    assert successes, [response.text for response in duplicates]
    assert len({item["execution_id"] for item in successes}) == 1, successes

    # Permission revocation races with execution across separate gateway
    # processes. Either the already-linearized execution succeeds or it fails
    # closed; all later attempts must be denied.
    revoke_agent_id = "multi-permission-revoke-" + suffix
    revoke_agent_key = register_agent(revoke_agent_id)
    revoke_permission_id = grant_permission(revoke_agent_id)
    revoke_auth = authorize(revoke_agent_id, revoke_agent_key, "low")

    permission_race_barrier = threading.Barrier(2)

    def race_execute():
        permission_race_barrier.wait(timeout=10)
        return execute(
            BASES[0], revoke_auth["authorization_id"], revoke_agent_key,
            "multi-permission-race-" + suffix,
        )

    def race_permission_revoke():
        permission_race_barrier.wait(timeout=10)
        return request(
            BASES[1], "DELETE", f"/v1/control/permissions/{revoke_permission_id}",
            headers=tenant_headers(),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        execution_future = pool.submit(race_execute)
        revoke_future = pool.submit(race_permission_revoke)
        raced_execution = execution_future.result()
        permission_revoke = revoke_future.result()
    assert permission_revoke.status_code == 200, permission_revoke.text
    assert raced_execution.status_code in {200, 403, 409}, raced_execution.text
    later = execute(
        BASES[1], revoke_auth["authorization_id"], revoke_agent_key,
        "multi-permission-after-" + suffix,
    )
    assert later.status_code == 403, later.text

    # Agent revocation races with execution across gateway processes.
    agent_revoke_id = "multi-agent-revoke-" + suffix
    agent_revoke_key = register_agent(agent_revoke_id)
    grant_permission(agent_revoke_id)
    agent_revoke_auth = authorize(agent_revoke_id, agent_revoke_key, "low")

    agent_race_barrier = threading.Barrier(2)

    def race_agent_execute():
        agent_race_barrier.wait(timeout=10)
        return execute(
            BASES[1], agent_revoke_auth["authorization_id"], agent_revoke_key,
            "multi-agent-race-" + suffix,
        )

    def race_agent_revoke():
        agent_race_barrier.wait(timeout=10)
        return request(
            BASES[0], "POST", f"/v1/agents/{agent_revoke_id}/revoke",
            headers=tenant_headers(),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        execution_future = pool.submit(race_agent_execute)
        revoke_future = pool.submit(race_agent_revoke)
        raced_execution = execution_future.result()
        agent_revoke = revoke_future.result()
    assert agent_revoke.status_code == 200, agent_revoke.text
    assert raced_execution.status_code in {200, 401}, raced_execution.text
    after_revoke = execute(
        BASES[0], agent_revoke_auth["authorization_id"], agent_revoke_key,
        "multi-agent-after-" + suffix,
    )
    assert after_revoke.status_code == 401, after_revoke.text

    audit = request(
        BASES[0], "GET", "/v1/audit/verify",
        headers={"X-Master-Key": MASTER_KEY},
    )
    assert audit.status_code == 200, audit.text
    assert audit.json()["status"] == "verified", audit.text

    print("Two-process gateway test passed: tenant isolation, approval single-winner, duplicate execution idempotency, permission revocation, agent revocation, and audit verification.")


if __name__ == "__main__":
    main()
