# Model-powered agent adapter for Sovereign Trust Layer

This example connects an OpenAI-compatible model endpoint to STL's authorization and execution APIs. The model proposes a synthetic email; STL makes the authorization decision.

## Safety boundaries

- Only the `.test` email domain is accepted.
- The model cannot choose the action type, resource, or risk level.
- The example fixes the demo action to `send_email` with low risk because it is synthetic and simulation-only.
- Every action goes through `POST /v1/authorize` before `POST /v1/execute/{authorization_id}`.
- If STL returns `require_approval`, the agent stops and does not self-approve.
- The current gateway executor is simulation-only. This example must never be connected to a real email provider or other external side-effecting tool.

## Configure

Install the repository requirements:

```bash
pip install -r requirements.txt
```

Set these values in your local environment or secret manager. Do not commit them or paste them into chat.

- `LLM_API_KEY` — provider API credential.
- `LLM_BASE_URL` — OpenAI-compatible API base URL; defaults to `https://api.openai.com/v1`.
- `LLM_MODEL` — model name; defaults to `gpt-4o-mini`.
- `STL_URL` — gateway base URL.
- `STL_TENANT_API_KEY` — database-managed tenant credential.
- `STL_AGENT_ID` — pre-registered agent ID.
- `STL_AGENT_API_KEY` — credential returned when that agent was registered.
- `STL_JURISDICTION` — demo jurisdiction label; defaults to `IN-DPDP`.

The tenant administrator must separately provision an active `send_email` permission for the agent and synthetic resource scope. The agent itself cannot grant permissions.

## Run

```bash
python examples/model-agent/agent.py "Draft a short welcome email for Alice"
```

The output distinguishes a denied action, an approval-required action, and a successful gateway simulation. It never reports an external email as sent.

## Verification status

The adapter contract can be unit-tested without a paid model API. A live model-powered run requires a valid provider credential configured securely in the runtime environment. The staging service currently uses the bundled mock AI service; no external model-provider credential or live model-agent run has been verified.
