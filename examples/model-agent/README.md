# Model-powered agent adapter for Sovereign Trust Layer

This example connects an OpenAI-compatible model endpoint to STL's authorization and execution APIs. The model proposes a synthetic email; STL makes the authorization decision. It supports local Ollama as well as remote OpenAI-compatible providers.

## Safety boundaries

- Only the fixed synthetic recipient `alice@example.test` is accepted.
- The model cannot choose the action type, resource, or risk level.
- The example fixes the demo action to `send_email` with low risk because it is synthetic and simulation-only.
- Every action goes through `POST /v1/authorize` before `POST /v1/execute/{authorization_id}`.
- If STL returns `require_approval`, the agent stops and does not self-approve.
- The current gateway executor is simulation-only. This example must never be connected to a real email provider or other external side-effecting tool.
- Use only a dedicated demo tenant and agent credential. Never use a production credential or customer data.

## Option C — phone-only hosted run (no laptop required)

If you only have an iPhone, use the GitHub Actions cloud runner instead of trying to install Ollama on iOS. The workflow is manually triggered from the GitHub Actions tab and checks out the isolated staging branch. The phone is only used to configure secrets and start/view the run; Python and the agent execute on GitHub's hosted runner.

1. In the repository, open **Settings → Environments** and create an environment named `staging`.
2. Add these two environment secrets to `staging`:
   - `STL_STAGING_TENANT_A_API_KEY`: a dedicated staging tenant key with permission to register temporary demo agents and grant the narrow synthetic permission.
   - `STL_STAGING_MODEL_PROVIDER_API_KEY`: an API key from your chosen OpenAI-compatible hosted model provider.
3. Never put either secret in a workflow input, source file, issue, screenshot, or chat.
4. Open **Actions → Phone Pilot — Hosted Model Agent Smoke → Run workflow** on the default branch.
5. Keep the default provider URL/model only if your provider supports them; otherwise enter its documented HTTPS OpenAI-compatible base URL and a model ID available to your account.
6. Start the run and inspect the logs. A passing run confirms one synthetic model proposal went through the isolated staging gateway and simulation executor; it does not send an email.

The workflow uses only the isolated staging hostname and synthetic recipient `alice@example.test`. It creates a temporary agent and attempts to revoke it in a `finally` block. If the run fails before revocation, inspect the staging agent registry and revoke the temporary agent before retrying.

This hosted path uses a remote model provider. It does not run Ollama on the iPhone. Ollama remains an option only when a computer or separately hosted Ollama server is available. Provider API usage may be billable; check the provider's current pricing and limits before running.

## Option A — local Ollama (no model-provider API key)

Install Ollama on a Windows, macOS, or Linux computer from <https://ollama.com/download>. Start Ollama, then download and run a local model. This example uses Gemma 4 E2B:

```bash
ollama pull gemma4:e2b
ollama run gemma4:e2b
```

Keep the Ollama server bound to the local machine. Do not expose port `11434` to the public internet.

Install the Python dependency:

```bash
python -m pip install -r requirements.txt
```

Set the following environment variables. The model API key is intentionally omitted for local Ollama.

macOS / Linux:

```bash
export LLM_BASE_URL=http://127.0.0.1:11434/v1
export LLM_MODEL=gemma4:e2b
export STL_URL=https://sovereign-staging-gateway-xv6n.onrender.com
export STL_TENANT_API_KEY='<dedicated-demo-tenant-key>'
export STL_AGENT_ID='<registered-demo-agent-id>'
export STL_AGENT_API_KEY='<one-time-agent-credential>'
export STL_JURISDICTION=IN-DPDP
```

Windows PowerShell:

```powershell
$env:LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:LLM_MODEL = "gemma4:e2b"
$env:STL_URL = "https://sovereign-staging-gateway-xv6n.onrender.com"
$env:STL_TENANT_API_KEY = "<dedicated-demo-tenant-key>"
$env:STL_AGENT_ID = "<registered-demo-agent-id>"
$env:STL_AGENT_API_KEY = "<one-time-agent-credential>"
$env:STL_JURISDICTION = "IN-DPDP"
```

Run the constrained agent:

```bash
python examples/model-agent/agent.py "Draft a short welcome email for Alice"
```

Ollama's local OpenAI-compatible API is used at `/v1/chat/completions`. Local loopback endpoints are permitted without an API key; remote model endpoints still require `LLM_API_KEY`.

## Option B — remote OpenAI-compatible provider

Set `LLM_API_KEY`, `LLM_BASE_URL` (HTTPS), and `LLM_MODEL` for your provider, along with the STL variables above. Do not place provider keys in source control, browser code, or chat.

## Provisioning requirements

The tenant administrator must separately provision an active `send_email` permission for the agent and the fixed synthetic resource scope. The agent itself cannot grant permissions. Use the staging provisioning workflow and dedicated staging credentials; do not reuse production credentials.

## Run and verify

The output distinguishes a denied action, an approval-required action, and a successful gateway simulation. It never reports an external email as sent. If STL returns `require_approval`, the agent exits without executing; a separate authorized human must decide through the Trust Console.

## Verification status

Contract tests cover proposal validation, HTTPS enforcement for off-host services, local Ollama configuration without an API key, remote-provider key requirements, exact action-argument binding, approval hold, and rejection of unexpected side effects. A successful live Ollama-to-hosted-staging session still has to be run on a computer with Ollama installed and dedicated staging credentials configured.
