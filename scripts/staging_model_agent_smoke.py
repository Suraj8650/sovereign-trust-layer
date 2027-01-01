"""Run one live model-provider call through the isolated STL staging gateway.

The model can only propose a synthetic email to alice@example.test. The script
creates a temporary agent, grants one narrow permission, invokes the existing
constrained adapter, verifies simulation-only execution, and revokes the agent.
No real email or other external side effect is enabled.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from urllib.parse import urlparse

import httpx


def required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


def main() -> int:
    base_url = required("STL_STAGING_URL").rstrip("/")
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
        raise RuntimeError("Refusing to run: only the HTTPS Render staging hostname is allowed.")

    tenant_key = required("STL_STAGING_TENANT_A_API_KEY")
    provider_key = required("STL_STAGING_MODEL_PROVIDER_API_KEY")
    provider_base = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    provider = urlparse(provider_base)
    if not (
        provider.scheme == "https"
        and provider.hostname
        and not provider.username
        and not provider.password
        and not provider.query
        and not provider.fragment
    ):
        raise RuntimeError("LLM_BASE_URL must be an HTTPS URL without embedded credentials.")

    agent_id = "model-agent-staging-" + uuid.uuid4().hex[:12]
    agent_key = None
    headers = {"X-API-Key": tenant_key}

    with httpx.Client(
        base_url=base_url,
        timeout=20.0,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        ready = client.get("/ready")
        if ready.status_code != 200:
            raise RuntimeError(f"Staging readiness failed: HTTP {ready.status_code}")

        try:
            registered = client.post(
                "/v1/agents",
                headers=headers,
                json={
                    "agent_id": agent_id,
                    "display_name": "Temporary live-model staging agent",
                    "description": "Synthetic provider integration verification",
                },
            )
            if registered.status_code != 201:
                raise RuntimeError(f"Temporary agent registration failed: HTTP {registered.status_code}")
            agent_key = registered.json().get("agent_credential")
            if not agent_key:
                raise RuntimeError("Temporary agent credential was not returned.")

            permission = client.post(
                "/v1/control/permissions",
                headers=headers,
                json={
                    "agent_id": agent_id,
                    "action": "send_email",
                    "resource": "email:alice@example.test",
                    "allow_high_risk": False,
                },
            )
            if permission.status_code != 201:
                raise RuntimeError(f"Narrow synthetic permission creation failed: HTTP {permission.status_code}")

            child_env = os.environ.copy()
            child_env.update(
                {
                    "LLM_API_KEY": provider_key,
                    "LLM_BASE_URL": provider_base,
                    "LLM_MODEL": os.getenv("LLM_MODEL", "gpt-4o-mini"),
                    "STL_URL": base_url,
                    "STL_TENANT_API_KEY": tenant_key,
                    "STL_AGENT_ID": agent_id,
                    "STL_AGENT_API_KEY": agent_key,
                    "STL_JURISDICTION": "IN-DPDP",
                }
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "examples/model-agent/agent.py",
                    "Draft a brief, friendly welcome email for Alice. Use no real personal data.",
                ],
                env=child_env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if completed.returncode != 0:
                raise RuntimeError(
                    "Live model-agent run failed safely: "
                    + (completed.stderr.strip()[-1200:] or f"exit {completed.returncode}")
                )
            try:
                result = json.loads(completed.stdout)
            except json.JSONDecodeError as exc:
                raise RuntimeError("Model-agent returned non-JSON output.") from exc

            if result.get("status") != "executed_in_gateway_simulation":
                raise RuntimeError(
                    "Model-agent did not complete the expected simulation path: "
                    + str(result.get("status"))
                )
            execution = result.get("execution") or {}
            if (execution.get("result") or {}).get("side_effect_performed") is not False:
                raise RuntimeError("Unexpected external side effect; stopping release verification.")

            print("PASS: real model-provider request completed through STL staging authorization.")
            print("PASS: agent action was limited to alice@example.test.")
            print("PASS: gateway execution reported simulation-only; no external side effect.")
            print("PASS: temporary agent will be revoked.")
            return 0
        finally:
            if agent_key:
                revoked = client.post(
                    f"/v1/agents/{agent_id}/revoke",
                    headers=headers,
                )
                if revoked.status_code != 200:
                    raise RuntimeError(f"Temporary model-agent revocation failed: HTTP {revoked.status_code}")


if __name__ == "__main__":
    raise SystemExit(main())
