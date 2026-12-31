# Sovereign MCP Email Sandbox

This example connects an MCP-compatible agent to Sovereign's action
authorization API. It demonstrates allow, deny, human approval, agent
revocation checks at execution, canonical action-argument digest binding, and
idempotent delivery to a local fake inbox.

**Safety boundary:** no SMTP server or external email provider is used. The
gateway's current executor records a simulation; after that succeeds, this
adapter writes the synthetic message to its own local SQLite mailbox. This is
an integration demonstrator, not a production external-action adapter.

## 1. Start the Sovereign demo stack

From the repository root:

```bash
docker compose up --build
```

The local Compose configuration uses disposable demo credentials and a
preconfigured wildcard permission for `send_email`. Never expose this stack
to the public internet or reuse its credentials.

## 2. Register the MCP agent

In another terminal:

```bash
curl -sS -X POST http://localhost:8000/v1/agents \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: demo-key' \
  -d '{"agent_id":"mcp-demo-agent","display_name":"MCP Email Sandbox","description":"Local synthetic email tool"}'
```

Copy the one-time `agent_credential` from the response. Do not commit it or
paste it into source control.

## 3. Install and configure the MCP server

```bash
cd examples/mcp-email-sandbox
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SOVEREIGN_URL=http://localhost:8000
export SOVEREIGN_TENANT_API_KEY=demo-key
export SOVEREIGN_AGENT_ID=mcp-demo-agent
export SOVEREIGN_AGENT_API_KEY='<agent_credential from step 2>'
python server.py
```

For an MCP client, configure a stdio server using the same working directory,
environment variables and command `python server.py`.

## 4. Demonstrate the controls

### Allowed action

Call `send_email` with:
- recipient: `alice@example.test`
- subject: `Demo update`
- body: `Synthetic message for the Sovereign demo.`
- risk_level: `low`
- idempotency_key: `demo-email-001`

Expected: `delivered_to_sandbox`. Verify with `list_sandbox_inbox`.

### Human approval

Call `send_email` with the same synthetic recipient and
`risk_level: high`, using a new idempotency key. The response must be
`held_for_human_approval`. Open the Sovereign console, inspect the pending
approval and approve it with the separate approver credential. Then call
`execute_approved_email` with the returned authorization ID.

The MCP agent does not receive the approver credential and cannot approve its
own action.

### Denial

Call `send_email` with `risk_level: critical`. The OPA policy denies
critical-risk actions. Expected: `denied`, with no sandbox mailbox write.

### Revocation

Revoke the agent through the tenant control API while an approval is pending,
then approve the pending request and call `execute_approved_email`. The
gateway re-authenticates the agent at execution and must reject the revoked
credential. No sandbox email should be written.

### Replay

Repeat an already delivered request with the same idempotency key. The gateway
prevents the same tenant key from being reused for a different authorization;
the local sink also refuses to bind an existing key to different content.
The sink's unique key prevents duplicate mailbox entries on delivery retries.

## What this proves — and does not prove

It proves a real MCP tool boundary can call Sovereign before reaching a
synthetic destination, and that approval and revocation checks happen before
the adapter writes to that destination.

It does not prove production SMTP delivery, cross-process gateway concurrency,
PostgreSQL runtime cutover, exactly-once behavior for arbitrary third-party
APIs, or production readiness. The sandbox database is local demo state.


## Connecting a model-powered MCP client

The CI end-to-end harness uses the official MCP Python client to exercise the
protocol and tool boundary deterministically. It is not itself a model-powered
agent. The server uses stdio transport and can be registered as a local MCP
server in a compatible client such as Claude Desktop or Cursor. The client
must run the server with the environment variables from step 3; the
`SOVEREIGN_AGENT_API_KEY` must be a dedicated demo credential, never an
approver credential.

The MCP server is ready for that connection, but a live model-driven session
inside Claude Desktop/Cursor has not yet been verified in this repository.


### Example stdio configuration

In a compatible MCP client, register the server with absolute local paths. Replace
the placeholders with the paths and one-time agent credential from your machine:

```json
{
  "mcpServers": {
    "sovereign-email-sandbox": {
      "command": "/absolute/path/to/sovereign-trust-layer/examples/mcp-email-sandbox/.venv/bin/python",
      "args": [
        "/absolute/path/to/sovereign-trust-layer/examples/mcp-email-sandbox/server.py"
      ],
      "env": {
        "SOVEREIGN_URL": "http://localhost:8000",
        "SOVEREIGN_TENANT_API_KEY": "demo-key",
        "SOVEREIGN_AGENT_ID": "mcp-demo-agent",
        "SOVEREIGN_AGENT_API_KEY": "<one-time-agent-credential>"
      }
    }
  }
}
```

Keep the agent credential in the MCP client's local configuration only. Do not
share it with the model as an approver credential, commit it, or use it outside
the disposable demo stack.
