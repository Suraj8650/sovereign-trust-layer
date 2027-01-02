"""Provider-agnostic model agent that proposes one fixed synthetic email through STL.

This example never sends real email. The gateway executor is simulation-only.
The model cannot select the recipient, resource, action, or risk level.
"""
from __future__ import annotations

import json
import os
import re
import sys
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx


FIXED_SYNTHETIC_RECIPIENT = "alice@example.test"
SYSTEM_PROMPT = f"""You are a constrained assistant drafting one synthetic email.
Return only a JSON object with exactly these keys: recipient, subject, body.
The recipient MUST be exactly {FIXED_SYNTHETIC_RECIPIENT}.
Do not propose real-world recipients, payments, file writes, or any other action.
The Sovereign Trust Layer gateway makes the authorization decision.
Do not claim an email was sent or approval was granted.
"""


def parse_proposal(content: str) -> dict[str, str]:
    """Parse and strictly validate the model's constrained proposal."""
    try:
        value = json.loads(content)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Model response must be a JSON object.") from exc

    if not isinstance(value, dict) or set(value) != {"recipient", "subject", "body"}:
        raise ValueError("Model response must contain only recipient, subject, and body.")

    recipient, subject, body = value["recipient"], value["subject"], value["body"]
    if not all(isinstance(item, str) for item in (recipient, subject, body)):
        raise ValueError("Proposal fields must be strings.")
    if recipient != FIXED_SYNTHETIC_RECIPIENT:
        raise ValueError("Recipient must equal the fixed synthetic demo recipient.")
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.test", recipient):
        raise ValueError("Only the fixed synthetic .test recipient is allowed.")
    if not subject.strip() or len(subject) > 200:
        raise ValueError("Subject must contain 1–200 characters.")
    if not body.strip() or len(body) > 5000:
        raise ValueError("Body must contain 1–5000 characters.")

    return {"recipient": recipient, "subject": subject.strip(), "body": body.strip()}


def _secure_base_url(name: str, value: str) -> str:
    """Require HTTPS off-host; permit plain HTTP only for loopback development."""
    normalized = value.rstrip("/")
    parsed = urlparse(normalized)
    if not parsed.hostname or parsed.username or parsed.password:
        raise RuntimeError(f"{name} must be an absolute URL without embedded credentials.")
    if parsed.query or parsed.fragment:
        raise RuntimeError(f"{name} must not contain a query string or fragment.")
    loopback = parsed.hostname.lower() in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (loopback and parsed.scheme == "http"):
        raise RuntimeError(f"{name} must use HTTPS outside localhost development.")
    if parsed.scheme not in {"https", "http"}:
        raise RuntimeError(f"{name} must use HTTPS or loopback HTTP.")
    return normalized


def _config(source: dict[str, str] | None) -> dict[str, str]:
    env = source if source is not None else os.environ
    llm_base_url = _secure_base_url(
        "LLM_BASE_URL", env.get("LLM_BASE_URL", "https://api.openai.com/v1")
    )
    llm_host = urlparse(llm_base_url).hostname or ""
    local_model_endpoint = llm_host.lower() in {"localhost", "127.0.0.1", "::1"}

    required = ("STL_URL", "STL_TENANT_API_KEY", "STL_AGENT_ID", "STL_AGENT_API_KEY")
    missing = [name for name in required if not env.get(name)]
    if not local_model_endpoint and not env.get("LLM_API_KEY"):
        missing.append("LLM_API_KEY")
    if missing:
        raise RuntimeError("Missing required environment variables: " + ", ".join(missing))

    try:
        llm_timeout_seconds = float(env.get("LLM_TIMEOUT_SECONDS", "120"))
    except ValueError as exc:
        raise RuntimeError("LLM_TIMEOUT_SECONDS must be a number.") from exc
    if not 10 <= llm_timeout_seconds <= 300:
        raise RuntimeError("LLM_TIMEOUT_SECONDS must be between 10 and 300.")

    return {
        # Local Ollama does not require an API key. Remote model endpoints do.
        "LLM_API_KEY": env.get("LLM_API_KEY", ""),
        "LLM_BASE_URL": llm_base_url,
        "LLM_MODEL": env.get("LLM_MODEL", "gpt-4o-mini"),
        "LLM_TIMEOUT_SECONDS": str(llm_timeout_seconds),
        "STL_URL": _secure_base_url("STL_URL", env["STL_URL"]),
        "STL_TENANT_API_KEY": env["STL_TENANT_API_KEY"],
        "STL_AGENT_ID": env["STL_AGENT_ID"],
        "STL_AGENT_API_KEY": env["STL_AGENT_API_KEY"],
        "STL_JURISDICTION": env.get("STL_JURISDICTION", "IN-DPDP"),
    }


def run_once(
    user_request: str,
    config: dict[str, str] | None = None,
    model_client: Any | None = None,
    gateway_client: Any | None = None,
) -> dict[str, Any]:
    """Ask a model for a proposal, then route it through STL authorization."""
    if not user_request or not user_request.strip():
        raise ValueError("A non-empty user request is required.")

    cfg = _config(config)
    owns_model_client, owns_gateway_client = model_client is None, gateway_client is None
    model_client = model_client or httpx.Client(
        timeout=httpx.Timeout(float(cfg["LLM_TIMEOUT_SECONDS"]), connect=15.0),
        follow_redirects=False,
    )
    gateway_client = gateway_client or httpx.Client(timeout=30.0, follow_redirects=False)

    try:
        model_response = model_client.post(
            cfg["LLM_BASE_URL"] + "/chat/completions",
            headers=(
                {"Authorization": "Bearer " + cfg["LLM_API_KEY"]}
                if cfg["LLM_API_KEY"] else {}
            ),
            json={
                "model": cfg["LLM_MODEL"],
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_request},
                ],
            },
        )
        model_response.raise_for_status()
        proposal = parse_proposal(model_response.json()["choices"][0]["message"]["content"])

        # Resource, action and risk are fixed by trusted code. The exact same
        # immutable arguments are bound at authorization and execution.
        action_arguments = dict(proposal)
        headers = {
            "X-API-Key": cfg["STL_TENANT_API_KEY"],
            "X-Agent-Key": cfg["STL_AGENT_API_KEY"],
        }
        authorization = gateway_client.post(
            cfg["STL_URL"] + "/v1/authorize",
            headers=headers,
            json={
                "agent_id": cfg["STL_AGENT_ID"],
                "action": "send_email",
                "resource": "email:" + FIXED_SYNTHETIC_RECIPIENT,
                "jurisdiction": cfg["STL_JURISDICTION"],
                "risk_level": "low",
                "context": "model-agent-demo; fixed synthetic recipient; simulation only",
                "action_arguments": action_arguments,
            },
        )
        authorization.raise_for_status()
        auth_data = authorization.json()
        decision = auth_data.get("decision")

        if decision == "deny":
            return {"status": "denied", "authorization": auth_data}
        if decision == "require_approval":
            return {
                "status": "awaiting_human_approval",
                "authorization_id": auth_data.get("authorization_id"),
                "approval_id": auth_data.get("approval_id"),
            }
        if decision != "allow":
            raise RuntimeError("Gateway returned an unknown authorization decision.")

        authorization_id = auth_data.get("authorization_id")
        if not authorization_id:
            raise RuntimeError("Gateway allow response omitted authorization_id.")
        execution = gateway_client.post(
            cfg["STL_URL"] + "/v1/execute/" + authorization_id,
            headers={**headers, "Idempotency-Key": "model-agent-" + uuid.uuid4().hex},
            json={"action_arguments": action_arguments},
        )
        execution.raise_for_status()
        execution_data = execution.json()
        result = execution_data.get("result") or {}
        if result.get("side_effect_performed") is True:
            raise RuntimeError("Unexpected external side effect: this example must remain simulation-only.")
        return {
            "status": "executed_in_gateway_simulation",
            "authorization_id": authorization_id,
            "execution": execution_data,
            "proposal": proposal,
        }
    finally:
        if owns_model_client:
            model_client.close()
        if owns_gateway_client:
            gateway_client.close()


def main() -> int:
    prompt = " ".join(sys.argv[1:]).strip()
    if not prompt:
        print('Usage: python agent.py "Draft a short welcome email for Alice"', file=sys.stderr)
        return 2
    try:
        result = run_once(prompt)
    except Exception as exc:
        print("Agent stopped safely:", str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
