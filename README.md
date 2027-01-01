# Sovereign AI Trust Layer

**A policy-enforcement and authorization gateway for AI agents and autonomous software.**

The gateway is designed to sit between an AI agent and the actions or tools it wants to use. It evaluates identity, tenant scope, action permissions, risk and human approval before an action is allowed to proceed.

> **Current release status: demonstrator / controlled pilot foundation. Not production-certified.** The current application contains SQLite-backed gateway persistence and a mock AI service. PostgreSQL schema, adapter and audit-ledger work is being developed in stacked draft pull requests; the complete PostgreSQL runtime cutover is not yet delivered. Do not set a PostgreSQL runtime URL for business traffic until the migration and all dependent persistence paths are verified.

## What the current demonstrator includes

- FastAPI trust gateway with separate API routes for agent identity and action authorization.
- Tenant-scoped API credentials and separate approver credentials in the local Compose demonstration.
- Agent registration and identity lifecycle.
- Explicit action permissions scoped to tenant, agent, action and resource.
- Risk-based authorization decisions: allow, deny or require human approval.
- Separate human approval decision flow; approval does not itself execute an action.
- Execution endpoint with idempotency-key support. The current executor is simulation-only.
- OPA policy engine and mock AI service in the local demo stack.
- Metadata-oriented audit records for security decisions; never send production secrets or sensitive data to the demo.
- Customer Trust Console served from the same gateway origin at /console/ (when using the updated gateway container).

## Architecture

1. A client or agent authenticates to the gateway.
2. The gateway resolves the tenant and agent identity.
3. The authorization service evaluates the requested action, resource, risk and applicable policy.
4. A denied action is blocked. A high-risk action can require a separate authorized human approver.
5. Only an authorized action can reach the execution layer.
6. The current demo executor simulates execution; it does not send emails, transfer money, operate machines or invoke real external tools.
7. Decision and execution metadata are recorded for audit.

## Run the local demonstrator

Requirements: Docker Engine and Docker Compose.

From the repository root:

```bash
docker compose config
docker compose up --build
```

Open:
- Trust Console: http://localhost:8000/console/
- API health: http://localhost:8000/health
- API schema: http://localhost:8000/docs

The local Compose file contains demo-only credentials: tenant API key `demo-key` and approver API key `demo-approver-key`. They are for disposable local demonstration use only. Never reuse them in a hosted or customer environment.

## Demonstration flow

1. Open the Trust Console and connect to http://localhost:8000.
2. Use the local demo tenant and approver credentials supplied by the local Compose configuration.
3. Register an agent or inspect the configured demo agent.
4. Create a narrowly scoped action permission.
5. Request authorization for a low-risk action and observe the allow decision.
6. Request authorization for a high-risk action and observe the approval-required decision.
7. Inspect the approval with the approver credential, then approve or reject it separately.
8. Attempt execution with the authorization ID and a unique idempotency key. The demo returns a simulated execution result only.
9. Try an unknown agent/action combination and confirm it is denied.

## Key API routes

- GET /health — liveness.
- GET /ready — dependency readiness where implemented.
- POST /v1/agents — register an agent.
- GET /v1/agents — list tenant agents.
- POST /v1/control/permissions — create an action permission.
- GET /v1/control/permissions — list permissions.
- POST /v1/authorize — evaluate an action request.
- GET /v1/approvals/{approval_id} — inspect a pending/decided approval.
- POST /v1/approvals/{approval_id}/decision — record an authorized human decision.
- POST /v1/execute/{authorization_id} — invoke the simulation executor.

See the OpenAPI document at /docs for the exact request and response schemas for the current deployed revision.

## Security and deployment boundaries

- Keep the demo on synthetic data. Do not submit real personal data, customer secrets, production prompts or credentials.
- Replace all demo credentials with unique high-entropy secrets before any non-local deployment.
- Put the gateway behind TLS and a properly configured reverse proxy or managed ingress.
- Use a managed secrets store, least-privilege service identities, database TLS, backups and monitored restore procedures.
- Treat jurisdiction fields as policy inputs, not legal determinations. Data residency and DPDP/GDPR compliance require validated infrastructure controls and legal review.
- Do not enable PostgreSQL mode until all authorization, identity, approval, control-plane and audit persistence paths have been migrated and end-to-end verified.
- Independent security assessment, load testing, disaster-recovery drills and production operations sign-off are still required.

## PostgreSQL work in progress

The PostgreSQL work is deliberately staged in draft PRs:
- PR #17 — schema and migration foundation.
- PR #19 — shared database adapter foundation.
- PR #21 — PostgreSQL audit ledger and live integrity tests.

These PRs form a dependency stack. Their existence is not a claim that the application is already running fully on PostgreSQL. The gateway intentionally fails closed for business traffic if PostgreSQL is selected before the complete runtime cutover is verified.

## Product promise

The product's core purpose is not to generate answers. It is to provide a consistent authorization boundary around intelligent systems: **who is acting, for which tenant, under what policy, with whose approval, against which resource, and with what recorded outcome.**


## Run a real local AI-agent integration test (Ollama)

The repository includes `examples/stl_ollama_agent.py`. It uses a local Ollama model to propose a synthetic action, sends the request through the STL authorization endpoint, waits for a human approval when required, and then calls only the gateway's simulation executor. It does not send email or perform external actions.

1. Start the disposable local gateway stack from the repository root:

   ```bash
   docker compose up --build
   ```

2. Install Ollama for your operating system from https://ollama.com/download, open a terminal, and download a local model:

   ```bash
   ollama pull qwen3:4b
   ```

3. Open the local Trust Console at http://localhost:8000/console/. Set:
   - Gateway API URL: `http://localhost:8000`
   - Tenant API key: `demo-key`
   - Approver API key: `demo-approver-key`

   These demo credentials are only for the disposable local Compose environment. Never use them on the hosted staging gateway or with customer data.

4. Register an agent with ID `stl-demo-agent`, display name `STL Ollama Demo Agent`. Copy the one-time `agt_...` credential shown by registration. Do not publish or commit it.

5. Create a permission for:
   - Agent ID: `stl-demo-agent`
   - Action: `send_email`
   - Resource: `demo-invoice-001`
   - Allow high-risk without approval: **No**

6. In a second terminal, set the credentials and run the agent.

   Windows PowerShell:

   ```powershell
   $env:STL_GATEWAY_URL = "http://localhost:8000"
   $env:STL_TENANT_KEY = "demo-key"
   $env:STL_AGENT_ID = "stl-demo-agent"
   $env:STL_AGENT_KEY = "agt_PASTE_THE_CREDENTIAL_HERE"
   $env:STL_RISK_LEVEL = "high"
   python examples/stl_ollama_agent.py "Prepare a synthetic invoice follow-up"
   ```

   macOS/Linux:

   ```bash
   export STL_GATEWAY_URL="http://localhost:8000"
   export STL_TENANT_KEY="demo-key"
   export STL_AGENT_ID="stl-demo-agent"
   export STL_AGENT_KEY="agt_PASTE_THE_CREDENTIAL_HERE"
   export STL_RISK_LEVEL="high"
   python examples/stl_ollama_agent.py "Prepare a synthetic invoice follow-up"
   ```

7. The agent should receive `require_approval`, print an approval ID, and pause. In the Trust Console, inspect that approval and approve it using the local approver credential. Return to the terminal and press Enter. The agent then calls the gateway simulation executor. Confirm the response says the action was simulated; no email is sent.

To test an automatic low-risk path, repeat with `STL_RISK_LEVEL=low`. The same permission should authorize it without human approval. Critical-risk requests are intentionally denied by the current policy.

This is a controlled integration test, not a production deployment. Keep all data synthetic and do not expose the demo credentials or agent credential.
