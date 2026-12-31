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


## MCP integration demonstration

A controlled MCP email sandbox is available in [examples/mcp-email-sandbox](examples/mcp-email-sandbox/README.md). It routes tool calls through agent identity and action authorization, supports human approval and execution-time revocation checks, and writes only to a local synthetic mailbox. No SMTP provider or real recipient is contacted. The gateway executor remains simulation-only; the MCP adapter writes to the fake mailbox only after the gateway execution endpoint succeeds. This is an integration demonstrator, not a production email delivery or production-readiness claim.
