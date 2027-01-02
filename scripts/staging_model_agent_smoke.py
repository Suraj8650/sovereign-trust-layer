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
import time
import uuid
from urllib.parse import urlparse

import httpx


READINESS_DEADLINE_SECONDS = 180
READINESS_RETRY_SECONDS = 5


def required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


def post_with_transient_retry(
    client: httpx.Client,
    path: str,
    *,
    headers: dict[str, str],
    json_body: dict,
) -> httpx.Response:
    """Retry transient edge failures for the idempotent permission upsert."""
    response = None
    for attempt in range(5):
        response = client.post(path, headers=headers, json=json_body)
        if response.status_code not in (502, 503, 504):
            return response
        if attempt < 4:
            time.sleep(2 * (attempt + 1))
    return response


def wait_for_readiness(client: httpx.Client) -> None:
    """Allow Neon scale-to-zero to wake, but never bypass the readiness gate."""
    deadline = time.monotonic() + READINESS_DEADLINE_SECONDS
    last_status = "no response"
    last_detail = ""

    while True:
        try:
            response = client.get("/ready", timeout=15.0)
            if response.status_code == 200:
                payload = response.json()
                if payload.get("status") == "ready":
                    print("PASS: staging gateway and dependencies report ready.")
                    return
                last_status = f"HTTP {response.status_code}"
                last_detail = json.dumps(payload)[:500]
            else:
                last_status = f"HTTP {response.status_code}"
                last_detail = response.text[:500]
                # Only transient gateway/dependency responses are retried.
                if response.status_code not in (502, 503, 504):
                    raise RuntimeError(
                        f"Staging readiness rejected the request: {last_status} {last_detail}"
                    )
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout) as exc:
            last_status = type(exc).__name__
            last_detail = str(exc)[:300]

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                "Staging did not become ready within "
                f"{READINESS_DEADLINE_SECONDS}s; last result: "
                f"{last_status} {last_detail}. No agent action was attempted."
            )
        print(
            f"Staging dependencies are waking/not ready ({last_status}); "
            f"retrying in {min(READINESS_RETRY_SECONDS, int(remaining))}s."
        )
        time.sleep(min(READINESS_RETRY_SECONDS, remaining))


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
        wait_for_readiness(client)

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

            # Permission creation is an upsert keyed by tenant/agent/action/resource.
            # Retrying a transient edge failure is therefore safe and won't duplicate grants.
            permission = post_with_transient_retry(
                client,
                "/v1/control/permissions",
                headers=headers,
                json_body={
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
                    "LLM_TIMEOUT_SECONDS": os.getenv("LLM_TIMEOUT_SECONDS", "120"),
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
                timeout=300,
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
