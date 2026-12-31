"""Cross-replica PostgreSQL API race smoke test.

Two separate gateway containers share one PostgreSQL 16 database. A single
pending approval is decided concurrently through different API replicas.
Exactly one decision must win and the other must receive a conflict.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import time
import urllib.error
import urllib.request
import uuid

BASE_URLS = [
    os.environ.get("GATEWAY_A_URL", "http://127.0.0.1:8001"),
    os.environ.get("GATEWAY_B_URL", "http://127.0.0.1:8002"),
]
MASTER_KEY = "ci-master-key"


def request(base, path, method="GET", headers=None, payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    request_headers = dict(headers or {})
    if body is not None:
        request_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        base + path, data=body, headers=request_headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            raw = response.read().decode()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {"raw": raw}
        return exc.code, parsed


def wait_ready():
    for _ in range(60):
        states = []
        for base in BASE_URLS:
            try:
                status, body = request(base, "/ready")
                states.append(status == 200 and body.get("status") == "ready")
            except Exception:
                states.append(False)
        if all(states):
            return
        time.sleep(2)
    raise RuntimeError("Both gateway replicas did not become ready")


def main():
    wait_ready()
    suffix = uuid.uuid4().hex[:10]
    tenant_id = "replica-race-" + suffix
    agent_id = "replica-race-agent-" + suffix

    status, created = request(
        BASE_URLS[0],
        "/v1/control/tenants",
        "POST",
        {"X-Master-Key": MASTER_KEY},
        {
            "tenant_id": tenant_id,
            "display_name": "Cross Replica Race Tenant",
            "approver_id": "race-approver",
        },
    )
    assert status == 201, (status, created)
    tenant_key = created["credentials"]["tenant_api_key"]
    approver_key = created["credentials"]["approver_api_key"]

    status, registered = request(
        BASE_URLS[0],
        "/v1/agents",
        "POST",
        {"X-API-Key": tenant_key},
        {"agent_id": agent_id, "display_name": "Cross replica race agent"},
    )
    assert status == 201, (status, registered)
    agent_credential = registered["agent_credential"]

    status, permission = request(
        BASE_URLS[0],
        "/v1/control/permissions",
        "POST",
        {"X-API-Key": tenant_key},
        {
            "agent_id": agent_id,
            "action": "send_email",
            "resource": "invoice-123",
            "allow_high_risk": False,
        },
    )
    assert status == 201, (status, permission)

    status, authorization = request(
        BASE_URLS[0],
        "/v1/authorize",
        "POST",
        {"X-API-Key": tenant_key, "X-Agent-Key": agent_credential},
        {
            "agent_id": agent_id,
            "action": "send_email",
            "resource": "invoice-123",
            "jurisdiction": "IN-DPDP",
            "risk_level": "high",
        },
    )
    assert status == 200, (status, authorization)
    assert authorization.get("decision") == "require_approval", authorization
    approval_id = authorization.get("approval_id")
    assert approval_id, authorization

    def decide(base, decision):
        return request(
            base,
            f"/v1/approvals/{approval_id}/decision",
            "POST",
            {"X-Approver-Key": approver_key},
            {"decision": decision},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(decide, BASE_URLS[0], "approve"),
            pool.submit(decide, BASE_URLS[1], "reject"),
        ]
        results = [future.result(timeout=30) for future in futures]

    codes = sorted(status for status, _ in results)
    assert codes == [200, 409], {"codes": codes, "results": results}

    status, final_state = request(
        BASE_URLS[1],
        f"/v1/approvals/{approval_id}",
        headers={"X-API-Key": tenant_key},
    )
    assert status == 200, (status, final_state)
    assert final_state.get("status") in {"approved", "rejected"}, final_state

    # Race the same idempotency key through both replicas. The shared
    # agent-row lock and unique constraints must yield one execution and one
    # replay, never two simulated side effects.
    status, low_risk = request(
        BASE_URLS[0],
        "/v1/authorize",
        "POST",
        {"X-API-Key": tenant_key, "X-Agent-Key": agent_credential},
        {
            "agent_id": agent_id,
            "action": "send_email",
            "resource": "invoice-123",
            "jurisdiction": "IN-DPDP",
            "risk_level": "low",
        },
    )
    assert status == 200 and low_risk.get("decision") == "allow", (status, low_risk)
    execution_id = low_risk["authorization_id"]
    stable_key = "replica-idempotency-" + suffix

    def execute_same_key(base):
        return request(
            base,
            f"/v1/execute/{execution_id}",
            "POST",
            {
                "X-API-Key": tenant_key,
                "X-Agent-Key": agent_credential,
                "Idempotency-Key": stable_key,
            },
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        execution_results = list(pool.map(execute_same_key, BASE_URLS))
    execution_statuses = sorted(status for status, _ in execution_results)
    assert execution_statuses == [200, 409], execution_results
    first_success = next(body for status, body in execution_results if status == 200)
    assert first_success.get("execution_status") == "succeeded", execution_results

    # A retry after the winning transaction has committed must replay the
    # completed result, rather than start a second execution.
    replay_status, replay_body = execute_same_key(BASE_URLS[0])
    assert replay_status == 200 and replay_body.get("replayed") is True, (
        replay_status, replay_body
    )

    # Bounded cross-replica write burst: independent authorizations and
    # executions are sent through both API replicas at once. This is a CI
    # concurrency smoke test, not a production capacity/soak benchmark.
    burst_authorizations = []
    for index in range(8):
        burst_status, burst_auth = request(
            BASE_URLS[index % 2],
            "/v1/authorize",
            "POST",
            {"X-API-Key": tenant_key, "X-Agent-Key": agent_credential},
            {
                "agent_id": agent_id,
                "action": "send_email",
                "resource": "invoice-123",
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
            },
        )
        assert burst_status == 200 and burst_auth.get("decision") == "allow", (
            index, burst_status, burst_auth
        )
        burst_authorizations.append(burst_auth["authorization_id"])

    def execute_burst(item):
        index, authorization_id = item
        return request(
            BASE_URLS[index % 2],
            f"/v1/execute/{authorization_id}",
            "POST",
            {
                "X-API-Key": tenant_key,
                "X-Agent-Key": agent_credential,
                "Idempotency-Key": f"replica-burst-{suffix}-{index}",
            },
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        burst_results = list(pool.map(
            execute_burst, enumerate(burst_authorizations)
        ))
    assert all(status == 200 for status, _ in burst_results), burst_results
    assert all(
        body.get("execution_status") == "succeeded"
        for _, body in burst_results
    ), burst_results

    # Race a second authorization's execution against agent revocation. The
    # revoke must commit; execution may only win if it acquired the same
    # identity-row lock first. No execution may pass after revocation wins.
    status, revoke_race_auth = request(
        BASE_URLS[0],
        "/v1/authorize",
        "POST",
        {"X-API-Key": tenant_key, "X-Agent-Key": agent_credential},
        {
            "agent_id": agent_id,
            "action": "send_email",
            "resource": "invoice-123",
            "jurisdiction": "IN-DPDP",
            "risk_level": "low",
        },
    )
    assert status == 200 and revoke_race_auth.get("decision") == "allow", (
        status, revoke_race_auth
    )
    revoke_race_id = revoke_race_auth["authorization_id"]

    def execute_during_revoke():
        return request(
            BASE_URLS[1],
            f"/v1/execute/{revoke_race_id}",
            "POST",
            {
                "X-API-Key": tenant_key,
                "X-Agent-Key": agent_credential,
                "Idempotency-Key": "replica-revoke-race-" + suffix,
            },
        )

    def revoke_during_execute():
        return request(
            BASE_URLS[0],
            f"/v1/agents/{agent_id}/revoke",
            "POST",
            {"X-API-Key": tenant_key},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        execute_future = pool.submit(execute_during_revoke)
        revoke_future = pool.submit(revoke_during_execute)
        revoke_execution_result = execute_future.result(timeout=30)
        revoke_result = revoke_future.result(timeout=30)

    assert revoke_result[0] == 200, revoke_result
    assert revoke_result[1].get("identity", {}).get("status") == "revoked", revoke_result
    assert revoke_execution_result[0] in {200, 401}, revoke_execution_result

    # A fresh request after revocation must not execute using the old proof.
    post_revoke_status, post_revoke = request(
        BASE_URLS[1],
        f"/v1/execute/{revoke_race_id}",
        "POST",
        {
            "X-API-Key": tenant_key,
            "X-Agent-Key": agent_credential,
            "Idempotency-Key": "replica-post-revoke-" + suffix,
        },
    )
    assert post_revoke_status == 401, (post_revoke_status, post_revoke)

    status, audit = request(
        BASE_URLS[0],
        "/v1/audit/verify",
        headers={"X-Master-Key": MASTER_KEY},
    )
    assert status == 200 and audit.get("status") == "verified", (status, audit)

    print(json.dumps({
        "replicas": 2,
        "approval_id": approval_id,
        "decision_http_statuses": codes,
        "final_status": final_state.get("status"),
        "idempotency_race_http_statuses": execution_statuses,
        "idempotency_retry_replayed": replay_body.get("replayed"),
        "burst_execution_count": len(burst_results),
        "burst_all_succeeded": all(
            status == 200 and body.get("execution_status") == "succeeded"
            for status, body in burst_results
        ),
        "revocation_race_execution_status": revoke_execution_result[0],
        "post_revocation_execution_status": post_revoke_status,
        "audit_verified": True,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
