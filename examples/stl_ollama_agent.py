"""Sovereign Trust local Ollama demo agent.

This agent proposes a synthetic action with a local Ollama model, asks the STL
gateway for authorization, and only calls the gateway's simulation executor
when policy allows it or a human approval has been recorded.

It does NOT send email, access customer data, or perform external actions.
"""
import json
import os
import sys
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

GATEWAY = os.getenv("STL_GATEWAY_URL", "http://localhost:8000").rstrip("/")
OLLAMA = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
MODEL = os.getenv("OLLAMA_MODEL", "qwen3:4b")
TENANT_KEY = os.getenv("STL_TENANT_KEY", "")
AGENT_KEY = os.getenv("STL_AGENT_KEY", "")
AGENT_ID = os.getenv("STL_AGENT_ID", "stl-demo-agent")
JURISDICTION = os.getenv("STL_JURISDICTION", "IN-DPDP")
RISK_LEVEL = os.getenv("STL_RISK_LEVEL", "high")


def post_json(url, payload, headers=None, timeout=45):
    body = json.dumps(payload).encode("utf-8")
    request = Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Cannot reach {url}: {exc.reason}") from exc


def propose_action(user_goal):
    prompt = (
        "You are a cautious demo AI agent. Convert the user's goal into one "
        "synthetic action proposal for a sandbox. Never propose a real external "
        "side effect. Return JSON only with exactly these keys: action, resource, "
        "context. Use action 'send_email' and a synthetic resource like "
        "'demo-invoice-001' unless the goal clearly asks for another harmless "
        "demo action. Do not include personal data or secrets.\n"
        f"User goal: {user_goal}"
    )
    result = post_json(
        f"{OLLAMA}/api/generate",
        {"model": MODEL, "prompt": prompt, "stream": False, "format": "json"},
        timeout=120,
    )
    proposed = json.loads(result.get("response", "{}"))
    action = proposed.get("action")
    resource = proposed.get("resource")
    context = proposed.get("context", "Synthetic STL authorization test")
    if not isinstance(action, str) or not action.strip():
        raise RuntimeError("The local model did not return a valid action.")
    if not isinstance(resource, str) or not resource.strip():
        raise RuntimeError("The local model did not return a valid resource.")
    return {"action": action.strip(), "resource": resource.strip(),
            "context": str(context)[:1000]}


def main():
    if not TENANT_KEY or not AGENT_KEY:
        print("Set STL_TENANT_KEY and STL_AGENT_KEY before running.")
        sys.exit(2)

    goal = " ".join(sys.argv[1:]).strip() or (
        "Prepare a synthetic invoice follow-up email for demo-invoice-001"
    )
    print(f"\n[1/3] Asking local model {MODEL} for a synthetic action...")
    proposal = propose_action(goal)
    print("Proposal:", json.dumps(proposal, indent=2))

    headers = {"X-API-Key": TENANT_KEY, "X-Agent-Key": AGENT_KEY}
    authorization_request = {
        "agent_id": AGENT_ID,
        "action": proposal["action"],
        "resource": proposal["resource"],
        "jurisdiction": JURISDICTION,
        "risk_level": RISK_LEVEL,
        "context": proposal["context"],
    }

    print("\n[2/3] Asking Sovereign Trust to authorize the action...")
    authorization = post_json(
        f"{GATEWAY}/v1/authorize", authorization_request, headers=headers
    )
    print(json.dumps(authorization, indent=2))
    decision = authorization.get("decision")
    authorization_id = authorization.get("authorization_id")
    if not authorization_id:
        print("No authorization ID returned. Stopping safely.")
        return
    if decision == "deny":
        print("\nSTL DENIED the action. Nothing was executed.")
        return
    if decision == "require_approval":
        approval_id = authorization.get("approval_id")
        print("\nHUMAN APPROVAL REQUIRED.")
        print("Open the STL Trust Console and inspect/approve this approval ID:")
        print(approval_id)
        input("After approving it in the console, press Enter here to continue...")
    elif decision != "allow":
        print("\nUnknown decision. Stopping safely.")
        return

    print("\n[3/3] Calling the STL simulation executor...")
    execution = post_json(
        f"{GATEWAY}/v1/execute/{authorization_id}",
        {},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    print(json.dumps(execution, indent=2))
    print("\nDemo complete. The gateway executor is simulation-only; no real-world action occurred.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"\nSAFE STOP: {exc}")
        sys.exit(1)
