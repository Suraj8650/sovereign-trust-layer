"""Provision and rotate two dedicated RC1 staging test tenants.

The script is intended for GitHub Actions only. It never prints credentials;
it masks them and writes them to GITHUB_ENV for the next step.
"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

import httpx


TENANTS = (
    ("stl-rc1-security-tenant-a", "STL RC1 Security Tenant A", "stl-rc1-approver-a"),
    ("stl-rc1-security-tenant-b", "STL RC1 Security Tenant B", "stl-rc1-approver-b"),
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
        raise RuntimeError("Staging tenant provisioning did not return the expected credentials.") from exc
    if not tenant_key or not approver_key:
        raise RuntimeError("Staging tenant provisioning returned empty credentials.")
    return {"tenant": tenant_key, "approver": approver_key}


def create_or_rotate(client: httpx.Client, master_key: str, tenant: tuple[str, str, str]) -> dict[str, str]:
    tenant_id, display_name, approver_id = tenant
    headers = {"X-Master-Key": master_key}
    created = client.post(
        "/v1/control/tenants",
        headers=headers,
        json={
            "tenant_id": tenant_id,
            "display_name": display_name,
            "approver_id": approver_id,
        },
    )
    if created.status_code == 201:
        return credentials_from(created)
    if created.status_code != 409:
        raise RuntimeError(f"Could not create dedicated staging test tenant: HTTP {created.status_code}")

    rotated = client.post(
        f"/v1/control/tenants/{tenant_id}/rotate-credentials",
        headers=headers,
    )
    if rotated.status_code != 200:
        raise RuntimeError(f"Could not rotate dedicated staging test tenant credentials: HTTP {rotated.status_code}")
    return credentials_from(rotated)


def main() -> int:
    base_url = required("STL_STAGING_URL").rstrip("/")
    master_key = required("STL_STAGING_MASTER_ADMIN_KEY")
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
        timeout=20.0,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        ready = client.get("/ready")
        if ready.status_code != 200:
            raise RuntimeError(f"Staging readiness failed: HTTP {ready.status_code}")

        tenant_a = create_or_rotate(client, master_key, TENANTS[0])
        tenant_b = create_or_rotate(client, master_key, TENANTS[1])

    values = {
        "STL_STAGING_TENANT_A_API_KEY": tenant_a["tenant"],
        "STL_STAGING_TENANT_B_API_KEY": tenant_b["tenant"],
        "STL_STAGING_APPROVER_A_API_KEY": tenant_a["approver"],
    }
    if len({values["STL_STAGING_TENANT_A_API_KEY"], values["STL_STAGING_TENANT_B_API_KEY"]}) != 2:
        raise RuntimeError("Staging test tenant credentials were not unique.")

    env_path = Path(github_env)
    with env_path.open("a", encoding="utf-8") as handle:
        for name, value in values.items():
            print(f"::add-mask::{value}")
            handle.write(f"{name}={value}\n")

    print("PASS: dedicated RC1 staging test tenants are ready; credentials were masked and passed to the next workflow step.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
