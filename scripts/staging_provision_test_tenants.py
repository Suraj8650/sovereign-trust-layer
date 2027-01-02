"""Provision/rotate two dedicated RC1 staging test tenants with the limited key.

The script is intended for GitHub Actions only. It never prints credentials;
it masks them and writes them to GITHUB_ENV for the next step.
"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

import httpx


TENANTS = (
    ("11111111-1111-4111-8111-111111111111", "stl-rc1-security-tenant-a", "STL RC1 Security Tenant A", "stl-rc1-approver-a"),
    ("22222222-2222-4222-8222-222222222222", "stl-rc1-security-tenant-b", "STL RC1 Security Tenant B", "stl-rc1-approver-b"),
)


def required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


def credentials_from(response: httpx.Response) -> dict[str, str]:
    try:
        credentials = response.json()["credentials"]
        tenant_key = credentials["tenant_api_key"]
        approver_key = credentials["approver_api_key"]
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("Staging provisioning did not return the expected credentials.") from exc
    if not tenant_key or not approver_key:
        raise RuntimeError("Staging provisioning returned empty credentials.")
    return {"tenant": tenant_key, "approver": approver_key}


def provision(client: httpx.Client, provisioning_key: str, tenant: tuple[str, str, str, str]) -> dict[str, str]:
    organization_id, tenant_id, display_name, approver_id = tenant
    response = client.post(
        "/v1/internal/provisioning/tenants",
        headers={"X-Provisioning-Key": provisioning_key},
        json={
            "organization_id": organization_id,
            "tenant_id": tenant_id,
            "display_name": display_name,
            "approver_id": approver_id,
        },
    )
    if response.status_code != 201:
        try:
            detail = response.json().get("detail", "")
        except ValueError:
            detail = ""
        # The gateway's error detail is safe API diagnostics; never include
        # request headers, provisioning keys, or returned credentials.
        if not isinstance(detail, str):
            detail = "Gateway returned a structured error."
        detail = detail.replace("\\n", " ")[:240]
        raise RuntimeError(
            f"Could not provision dedicated staging test tenant: "
            f"HTTP {response.status_code}; detail={detail or 'not supplied'}"
        )
    return credentials_from(response)


def main() -> int:
    base_url = required("STL_STAGING_URL").rstrip("/")
    provisioning_key = required("STL_STAGING_PROVISIONING_KEY")
    github_env = required("GITHUB_ENV")
    parsed = urlparse(base_url)
    if not (
        parsed.scheme == "https"
        and parsed.hostname
        and "staging" in parsed.hostname.lower()
        and parsed.hostname.lower().endswith(".onrender.com")
        and not parsed.username
        and not parsed.password
        and not parsed.query
        and not parsed.fragment
    ):
        raise RuntimeError("Refusing to provision tenants outside the HTTPS Render staging hostname.")

    with httpx.Client(
        base_url=base_url,
        timeout=15.0,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        # A staging push triggers Render deployment and this workflow in
        # parallel. Wait for the new instance to become fully PostgreSQL-ready
        # instead of treating Render's brief deployment 502 as a code failure.
        ready_payload = None
        last_status = "no response"
        for attempt in range(48):
            try:
                ready = client.get("/ready")
                last_status = f"HTTP {ready.status_code}"
                if ready.status_code == 200:
                    candidate = ready.json()
                    components = candidate.get("components", {})
                    if (
                        candidate.get("status") == "ready"
                        and components.get("database_backend") == "postgresql"
                        and components.get("database") == "ready"
                        and components.get("audit_storage") == "ready"
                        and components.get("policy_engine") == "ready"
                    ):
                        ready_payload = candidate
                        break
                    last_status = "HTTP 200 but PostgreSQL readiness components are not ready"
            except (httpx.RequestError, ValueError) as exc:
                last_status = type(exc).__name__
            if attempt < 47:
                import time
                time.sleep(10)
        if ready_payload is None:
            raise RuntimeError(
                "Staging did not become PostgreSQL-ready within 8 minutes; last probe: "
                + last_status
            )
        print("PASS: staging gateway is ready with PostgreSQL, audit storage and policy engine.")
        tenant_a = provision(client, provisioning_key, TENANTS[0])
        tenant_b = provision(client, provisioning_key, TENANTS[1])

    values = {
        "STL_STAGING_TENANT_A_API_KEY": tenant_a["tenant"],
        "STL_STAGING_TENANT_B_API_KEY": tenant_b["tenant"],
        "STL_STAGING_APPROVER_A_API_KEY": tenant_a["approver"],
    }
    if len({values["STL_STAGING_TENANT_A_API_KEY"], values["STL_STAGING_TENANT_B_API_KEY"]}) != 2:
        raise RuntimeError("Staging test tenant credentials were not unique.")

    with Path(github_env).open("a", encoding="utf-8") as handle:
        for name, value in values.items():
            print(f"::add-mask::{value}")
            handle.write(f"{name}={value}\n")

    print("PASS: dedicated RC1 staging tenants are provisioned/rotated with the limited provisioning key; credentials are masked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
