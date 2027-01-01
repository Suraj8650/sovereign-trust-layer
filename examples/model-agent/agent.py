"""Provider-agnostic model agent that proposes a synthetic email through STL.

This example never sends real email. The gateway's current action executor is
simulation-only, and recipients are restricted to the reserved .test domain.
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


SYSTEM_PROMPT = """You are a constrained assistant proposing one synthetic email action.
Return only a JSON object with exactly these keys: recipient, subject, body.
The recipient MUST be an address at the reserved .test domain, for example
alice@example.test. Do not propose real-world recipients, payments, file writes,
or any other action. The Sovereign Trust Layer gateway will make the authorization
decision. Do not claim that an email was sent or that approval was granted.
"""


def parse_proposal(content: str) -> dict[str, str]:
    """Parse and strictly validate the model's constrained proposal."""
    try:
        value = json.loads(content)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Model response must be a JSON object.") from exc

    if not isinstance(value, dict) or set(value) != {"recipient", "subject", "body"}:
        raise ValueError("Model response must contain only recipient, subject, and body.")

    recipient = value["recipient"]
    subject = value["subject"]
    body = value["body"]
    if not all(isinstance(item, str) for item in (recipient, subject, body)):
        raise ValueError("Proposal fields must be strings.")

    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.test", recipient):
        raise ValueError("Only synthetic .test recipients are allowed.")
    if not subject.strip() or len(subject) > 200:
        raise ValueError("Subject must contain 1–200 characters.")
    if not body.strip() or len(body) > 5000:
        raise ValueError("Body must contain 1–5000 characters.")

    return {
        "recipient": recipient,
        "subject": subject.strip(),
        "body": body.strip(),
    }


def _config(source: dict[str, str] | None) -> dict[str, str]:
    env = source if source is not None else os.environ
    required = (
        "LLM_API_KEY",
        "STL_URL",
        "STL_TENANT_API_KEY",
        "STL_AGENT_ID",
        "STL_AGENT_API_KEY",
    )
    missing = [name for name in required if not env.get(name)]
    if missing:
        raise RuntimeError("Missing required environment variables: " + ", ".join(missing))

    llm_base_url = env.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    parsed_llm_url = urlparse(llm_base_url)
    if parsed_llm_url.scheme != "https" and parsed_llm_url.hostname not in {"localhost", "127.0.0.1"}:
        raise RuntimeError("LLM_BASE_URL must use HTTPS outside localhost development.")

    return {
        "LLM_API_KEY": env["LLM_API_KEY"],
        "LLM_BASE_URL": llm_base_url,
        "LLM_MODEL": env.get("LLM_MODEL", "gpt-4o-mini"),
        "STL_URL": env["STL_URL"].rstrip("/"),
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
    owns_model_client = model_client is None
    owns_gateway_client = gateway_client is None
    model_client = model_client or httpx.Client(timeout=30.0)
    gateway_client = gateway_client or httpx.Client(timeout=15.0)

    try:
        model_response = model_client.post(
            cfg["LLM_BASE_URL"] + "/chat/completions",
            headers={"Authorization": "Bearer " + cfg["LLM_API_KEY"]},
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
        model_content = model_response.json()["choices"][0]["message"]["content"]
        proposal = parse_proposal(model_content)

        action_arguments = {
            "recipient": proposal["recipient"],
            "subject": proposal["subject"],
            "body": proposal["body"],
        }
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
                "resource": "email:" + proposal["recipient"],
                "jurisdiction": cfg["STL_JURISDICTION"],
                # This example is restricted to a synthetic, simulation-only
                # low-risk action. Real external actions require a separate
                # risk model, human approval and independent release review.
                "risk_level": "low",
                "context": "model-agent-demo; synthetic .test recipient only",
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

        authorization_id = auth_data["authorization_id"]
        execution = gateway_client.post(
            cfg["STL_URL"] + "/v1/execute/" + authorization_id,
            headers={
                **headers,
                "Idempotency-Key": "model-agent-" + uuid.uuid4().hex,
            },
            json={"action_arguments": action_arguments},
        )
        execution.raise_for_status()
        execution_data = execution.json()
        result = execution_data.get("result") or {}
        if result.get("side_effect_performed") is True:
            raise RuntimeError(
                "Unexpected external side effect: this example must remain simulation-only."
            )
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
