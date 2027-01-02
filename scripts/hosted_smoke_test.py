#!/usr/bin/env python3
"""Safe hosted smoke checks for the Sovereign AI Trust Gateway.

Default mode is read-only: health and invalid-credential rejection.
The synthetic end-to-end workflow creates an agent, permission, authorization,
approval and simulation execution record in the configured tenant. Run it only
against a disposable test tenant and only with --run-workflow.

Credentials are read from environment variables and never printed:
  TRUST_GATEWAY_URL
  TRUST_TENANT_API_KEY
  TRUST_APPROVER_API_KEY

Optional:
  TRUST_REPORT_PATH (write JSON report; defaults to stdout)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

BASE_URL = os.getenv("TRUST_GATEWAY_URL", "https://sovereign-trust-gateway.onrender.com").rstrip("/")
TENANT_KEY = os.getenv("TRUST_TENANT_API_KEY", "")
APPROVER_KEY = os.getenv("TRUST_APPROVER_API_KEY", "")
TIMEOUT = 20


class CheckFailure(Exception):
    pass


def request(method: str, path: str, *, headers: dict[str, str] | None = None,
            body: dict[str, Any] | None = None) -> tuple[int, Any]:
    request_headers = {"Accept": "application/json", "User-Agent": "SovereignTrust-HostedSmoke/1.0"}
    if headers:
        request_headers.update(headers)
    data = None
    if body is not None:
        request_headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE_URL + path, data=data, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            raw = response.read()
            status = response.status
    except urllib.error.HTTPError as exc:
        raw, status = exc.read(), exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CheckFailure(f"HTTP request failed: {type(exc).__name__}") from exc
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed = {"non_json_response": raw[:300].decode("utf-8", errors="replace")}
    return status, parsed


def record(results: list[dict[str, Any]], name: str, passed: bool,
            detail: str, status: int | None = None) -> None:
    item = {"check": name, "status": "PASS" if passed else "FAIL", "detail": detail}
    if status is not None:
        item["http_status"] = status
    results.append(item)
    print(f"[{item['status']}] {name}: {detail}")


def expect(results: list[dict[str, Any]], name: str, expected: int,
           method: str, path: str, *, headers: dict[str, str] | None = None,
           body: dict[str, Any] | None = None) -> Any:
    status, payload = request(method, path, headers=headers, body=body)
    passed = status == expected
    detail = f"expected HTTP {expected}, received {status}"
    record(results, name, passed, detail, status)
    if not passed:
        raise CheckFailure(f"{name} failed")
    return payload


def run_workflow(results: list[dict[str, Any]]) -> None:
    if not TENANT_KEY or not APPROVER_KEY:
        raise CheckFailure("Full workflow needs TRUST_TENANT_API_KEY and TRUST_APPROVER_API_KEY")
    tenant_headers = {"X-API-Key": TENANT_KEY}
    approver_headers = {"X-Approver-Key": APPROVER_KEY}
    suffix = uuid.uuid4().hex[:12]
    agent_id = "hosted-smoke-" + suffix
    action = "send_email"
    resource = "synthetic-test-resource-" + suffix
    jurisdiction = "IN-DPDP"

    agent = expect(results, "synthetic agent registration", 201, "POST", "/v1/agents",
                    headers=tenant_headers,
                    body={"agent_id": agent_id, "display_name": "Hosted smoke test agent",
                          "description": "Disposable synthetic verification record"})
    agent_credential = agent.get("agent_credential")
    record(results, "agent credential returned once", isinstance(agent_credential, str) and bool(agent_credential),
           "credential present in response; value intentionally not displayed")
    if not isinstance(agent_credential, str) or not agent_credential:
        raise CheckFailure("Agent registration did not return a usable credential")
    agent_headers = {**tenant_headers, "X-Agent-Key": agent_credential}
    expect(results, "tenant agent listing", 200, "GET", "/v1/agents", headers=tenant_headers)

    expect(results, "create narrow synthetic permission", 201, "POST", "/v1/control/permissions",
            headers=tenant_headers,
            body={"agent_id": agent_id, "action": action, "resource": resource,
                  "allow_high_risk": False})

    low = expect(results, "low-risk authorization allow", 200, "POST", "/v1/authorize",
                 headers=agent_headers,
                 body={"agent_id": agent_id, "action": action, "resource": resource,
                       "jurisdiction": jurisdiction, "risk_level": "low",
                       "context": "synthetic hosted smoke test"})
    low_id = low.get("authorization_id")
    record(results, "authorization not executed at decision time",
           low.get("action_executed") is False, "authorize response confirms no execution")
    if not low_id or low.get("decision") != "allow":
        raise CheckFailure("Low-risk authorization response missing expected allow decision")

    idem = "hosted-smoke-" + uuid.uuid4().hex
    execution = expect(results, "simulation execution", 200, "POST", f"/v1/execute/{low_id}",
                       headers={**agent_headers, "Idempotency-Key": idem})
    simulated = execution.get("result", {})
    record(results, "execution has no real side effect",
           simulated.get("mode") == "simulation" and simulated.get("side_effect_performed") is False,
           "executor explicitly reports simulation and side_effect_performed=false")
    if execution.get("execution_status") != "succeeded":
        raise CheckFailure("Simulation did not report success")

    replay = expect(results, "idempotent replay", 200, "POST", f"/v1/execute/{low_id}",
                    headers={**tenant_headers, "Idempotency-Key": idem})
    record(results, "replay marked without new execution",
           replay.get("replayed") is True, "same authorization and idempotency key replayed")
    expect(results, "different idempotency key rejected for same authorization", 409,
            "POST", f"/v1/execute/{low_id}",
            headers={**agent_headers, "Idempotency-Key": "different-" + uuid.uuid4().hex})

    high = expect(results, "high-risk request requires human approval", 200, "POST", "/v1/authorize",
                  headers=agent_headers,
                  body={"agent_id": agent_id, "action": action, "resource": resource,
                        "jurisdiction": jurisdiction, "risk_level": "high",
                        "context": "synthetic approval-gate verification"})
    approval_id = high.get("approval_id")
    record(results, "high-risk authorization is approval-gated",
           high.get("decision") == "require_approval" and high.get("requires_approval") is True
           and bool(approval_id), "decision requires approval and supplies an approval ID")
    if not approval_id:
        raise CheckFailure("Approval ID missing")

    pending = expect(results, "approval visible to tenant", 200, "GET",
                     f"/v1/approvals/{approval_id}", headers=tenant_headers)
    record(results, "approval starts pending", pending.get("status") == "pending",
           "new approval status is pending")

    expect(results, "pending approval cannot execute", 409, "POST",
            f"/v1/execute/{high['authorization_id']}",
            headers={**agent_headers, "Idempotency-Key": "pending-" + uuid.uuid4().hex})

    rejected = expect(results, "human approver rejects synthetic request", 200, "POST",
                      f"/v1/approvals/{approval_id}/decision", headers=approver_headers,
                      body={"decision": "reject"})
    record(results, "approval rejection recorded without execution",
           rejected.get("status") == "rejected" and rejected.get("action_executed") is False,
           "rejected state recorded; no action executed")

    expect(results, "rejected approval blocks execution", 403, "POST",
            f"/v1/execute/{high['authorization_id']}",
            headers={**agent_headers, "Idempotency-Key": "rejected-" + uuid.uuid4().hex})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-workflow", action="store_true",
                        help="Create synthetic records and test authorize/approval/simulation flows. Use only a disposable test tenant.")
    args = parser.parse_args()
    results: list[dict[str, Any]] = []
    started = datetime.now(timezone.utc).isoformat()
    print(f"Target: {BASE_URL}")
    print("Mode: MUTATING synthetic workflow" if args.run_workflow else "Mode: READ-ONLY smoke checks")
    try:
        status, health = request("GET", "/health")
        record(results, "gateway health", status == 200 and health.get("status") == "ok",
               f"expected HTTP 200 and status=ok; received HTTP {status}", status)
        if status != 200 or health.get("status") != "ok":
            raise CheckFailure("Gateway health check failed")
        expect(results, "missing tenant key rejected", 401, "POST", "/v1/agents",
               body={"agent_id": "invalid-smoke-agent", "display_name": "Invalid credential test"})
        expect(results, "invalid tenant key rejected", 401, "GET", "/v1/agents",
               headers={"X-API-Key": "invalid-hosted-smoke-key"})
        if args.run_workflow:
            run_workflow(results)
        else:
            print("Full flow not run: pass --run-workflow only for a disposable test tenant.")
    except CheckFailure as exc:
        print(f"STOP: {exc}", file=sys.stderr)

    passed = sum(item["status"] == "PASS" for item in results)
    failed = sum(item["status"] == "FAIL" for item in results)
    report = {
        "target": BASE_URL,
        "started_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "mode": "mutating_synthetic_workflow" if args.run_workflow else "read_only",
        "checks_passed": passed,
        "checks_failed": failed,
        "overall": "PASS" if failed == 0 and results else "FAIL",
        "results": results,
        "note": "Secrets are omitted. Full workflow creates synthetic tenant-scoped records; execution is simulation-only.",
    }
    report_path = os.getenv("TRUST_REPORT_PATH", "").strip()
    serialized = json.dumps(report, indent=2)
    if report_path:
        with open(report_path, "w", encoding="utf-8") as file:
            file.write(serialized + "\n")
        print(f"Report written to {report_path}")
    else:
        print("\nJSON REPORT\n" + serialized)
    return 0 if report["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
