"""Cross-replica PostgreSQL API race smoke test.

The two gateway URLs are separate containers sharing one PostgreSQL 16 database.
A single pending approval is decided concurrently through both replicas. Exactly
one decision may win; the loser must observe the committed terminal state.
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
TENANT_KEY = "demo-key"
APPROVER_KEY = "demo-approver-key"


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
    agent_id = "replica-race-" + suffix

    status, registered = request(
        BASE_URLS[0],
        "/v1/agents",
        "POST",
        {"X-API-Key": TENANT_KEY},
        {"agent_id": agent_id, "display_name": "Cross replica race agent"},
    )
    assert status == 201, (status, registered)
    agent_credential = registered["agent_credential"]

    status, permission = request(
        BASE_URLS[0],
        "/v1/control/permissions",
        "POST",
        {"X-API-Key": TENANT_KEY},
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
        {"X-API-Key": TENANT_KEY, "X-Agent-Key": agent_credential},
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
            {"X-Approver-Key": APPROVER_KEY},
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
        headers={"X-API-Key": TENANT_KEY},
    )
    assert status == 200, (status, final_state)
    assert final_state.get("status") in {"approved", "rejected"}, final_state

    status, audit = request(
        BASE_URLS[0],
        "/v1/audit/verify",
        headers={"X-Master-Key": "ci-master-key"},
    )
    assert status == 200 and audit.get("status") == "verified", (status, audit)

    print(json.dumps({
        "replicas": 2,
        "approval_id": approval_id,
        "decision_http_statuses": codes,
        "final_status": final_state.get("status"),
        "audit_verified": True,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
