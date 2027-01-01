# Sovereign AI Trust Layer — Trust Gateway Prototype

Sovereign Trust Layer is being developed as an authorization and audit infrastructure layer for AI agents and autonomous systems. It is not a chatbot.

## Public product website

A responsive public-facing product website preview is available in [`web/index.html`](web/index.html). It is a static marketing and product overview page, not a customer portal. See [Public Website Deployment](docs/PUBLIC_WEBSITE_DEPLOYMENT.md) for local preview and static hosting instructions. Signup, login, billing, live customer dashboards, and API-key self-service are not yet implemented.

## Product delivery model

The product is designed for **both hosted SaaS and customer-operated self-hosted deployments**. Both editions will share the same versioned trust core, APIs, policy semantics, and security tests.

- **Hosted SaaS:** customers will subscribe to a managed control plane and provisioned trust data plane.
- **Self-hosted:** customers will deploy the same trust gateway in their own cloud, cluster, or data centre.

See [Product Deployment Architecture](docs/PRODUCT_DEPLOYMENT_ARCHITECTURE.md) for the architecture, phased delivery plan, security invariants, and release gates. See [SaaS and Self-Hosted Security Boundaries](docs/SAAS_SECURITY_BOUNDARIES.md) for tenant isolation, web account security, licensing, and telemetry requirements.

**Important status:** these documents define the target architecture. Commercial SaaS operations and production multi-tenant infrastructure remain unfinished. Mission 013 adds offline signed-license verification and a limited self-hosted entitlement gate; it does not make the gateway production-ready. The existing browser console is an API operations prototype, not a public customer portal.

## Current trust gateway prototype

A local prototype demonstrates policy checks **before** a request reaches an AI service.

### Identity and authentication

The gateway uses a shared authentication service for chat, agent registry, action authorization, execution, and human approval endpoints. Database-managed tenant and approver credentials are the primary identity source. Action authorization and execution additionally require a registered agent credential in the `X-Agent-Key` header.

See [Identity and Authentication](docs/IDENTITY_AUTHENTICATION.md) for the request flow, credential lifecycle, endpoint headers, and local-only compatibility mode.

### Flow

1. Client sends a request to the FastAPI gateway.
2. Gateway asks Open Policy Agent (OPA) for a decision.
3. OPA allows or denies the request.
4. Only allowed requests reach the mock AI service.
5. Gateway records metadata-only audit events; prompt text is not logged.

**Prototype only:** This is not a certified security product and does not establish GDPR, India's DPDP Act, or other legal compliance. Jurisdiction labels are demo inputs, not legal determinations. Do not submit real personal data, credentials, or confidential information.

## Requirements

Docker Desktop (or Docker Engine + Compose). No paid AI API key is needed.

## Start local demo

From the repository root:

```bash
docker compose up --build
```

Gateway: `http://localhost:8000`

## Test health

```bash
curl http://localhost:8000/health
```

## Test an allowed request

For the local demo, use the configured demo tenant key:

```bash
curl -i -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-key" \
  -d '{"jurisdiction":"IN-DPDP","prompt":"Summarize this public product description."}'
```

Expected: HTTP 200 and a mock response.

## Test a denied request

```bash
curl -i -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-key" \
  -d '{"jurisdiction":"IN-DPDP","prompt":"My password is example123."}'
```

Expected: HTTP 403. It must not reach the mock AI service.

Unsupported jurisdiction is also denied:

```bash
curl -i -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-key" \
  -d '{"jurisdiction":"UNKNOWN","prompt":"Hello."}'
```

## API

- `GET /health` (liveness only)\n- `GET /ready` (configured database/audit-schema reachability and OPA dependency readiness; full audit-chain verification is a separate authenticated operation)
- `POST /v1/chat` with `X-API-Key`, `jurisdiction`, and `prompt`.
- `POST /v1/authorize` with `X-API-Key` and `X-Agent-Key`.
- `POST /v1/execute/{authorization_id}` with `X-API-Key`, `X-Agent-Key`, and `Idempotency-Key`.
- `POST /v1/approvals/{approval_id}/decision` with `X-Approver-Key`.
- Demo jurisdiction labels: `IN-DPDP`, `EU-GDPR`.

## Audit integrity and external trust anchoring

Security-relevant events are recorded in an append-only, hash-chained audit ledger using the configured gateway database backend (SQLite for local development or PostgreSQL when `GATEWAY_DATABASE_URL` is configured). Verify the chain with `GET /v1/audit/verify` using the control-plane master key. See [Audit Integrity and Resilience](docs/AUDIT_INTEGRITY.md).

The gateway can submit verified audit-chain checkpoints to an independently operated HTTPS anchor service and verify Ed25519-signed receipts using a separately provisioned public key. The external provider is not included or configured by default. See [External Trust Anchoring](docs/EXTERNAL_TRUST_ANCHORING.md).

## Known limitations

- Keyword-based sensitive-data detection is deliberately basic, not a complete PII detector.
- Local Compose enables legacy demo keys for compatibility. Production deployments must leave `ALLOW_LEGACY_ENV_CREDENTIALS` unset or set it to `false`, configure a strong `MASTER_ADMIN_KEY` through a secret manager, and use database-managed credentials.
- Local development still defaults to SQLite; the staging gateway is configured for PostgreSQL. The current PostgreSQL adapter uses a transaction-scoped global advisory write lock as a correctness-first bridge, not a final high-throughput concurrency design. Demo policy configuration and the simulated action executor are not production infrastructure.
- Rate limiting, TLS termination, external secret management, high availability, production database operations, and independent security review remain required.
- Caller-supplied jurisdiction is not independently verified.
- No production customer data should be processed until the documented release gates are met.


## Customer control plane foundation

Mission 007 adds a separate OIDC/PostgreSQL customer-account service under `control_plane/`. It currently provides authenticated organization and membership APIs; it is not yet a public signup portal or a production SaaS deployment. See [Mission 007 implementation and remaining release gates](docs/MISSION_007_CUSTOMER_CONTROL_PLANE.md).


## Customer-to-gateway integration

Mission 009 adds secure organization tenant provisioning and customer-managed agent and permission APIs. See [Mission 009 gateway integration](docs/MISSION_009_GATEWAY_PROVISIONING.md).


## Browser customer console

Mission 010 adds a PKCE-based OIDC browser login, server-side HttpOnly sessions, CSRF protection and a same-origin customer console. See [Mission 010 implementation and release gates](docs/MISSION_010_BROWSER_LOGIN_AND_CONSOLE.md).


## Email invitations

Mission 011 adds TLS-only SMTP invitation delivery and secure invitation-link acceptance after OIDC sign-in. See [Mission 011 email delivery](docs/MISSION_011_EMAIL_INVITATIONS.md).


## Billing and usage

Mission 012 adds Stripe Checkout/Portal, signed webhook handling, plan entitlements and quota reservation APIs. See [Mission 012 billing and usage](docs/MISSION_012_STRIPE_BILLING_AND_USAGE.md).


## Self-hosted licensing

Mission 013 adds offline Ed25519 license verification, deployment binding, an explicit offline grace period, and a deployment-wide active-agent ceiling. Only the public verification key is installed with the gateway; the signing private key remains in a separate issuer environment. License expiry blocks new agent registration after grace but deliberately does not interrupt existing authorization or execution. See [Self-Hosted Licensing](docs/MISSION_013_SELF_HOSTED_LICENSING.md).


## Deployment and recovery operations

Mission 014 adds non-root gateway/control-plane containers, read-only runtime filesystems, reduced Linux capabilities, readiness healthchecks, a hardened self-hosted gateway Compose example, and verified backup/restore utilities for the current gateway SQLite database and the PostgreSQL customer control plane. See [Production Deployment and Operations](docs/MISSION_014_PRODUCTION_OPERATIONS.md).

**Important database boundary:** the Trust Gateway now has a PostgreSQL runtime adapter and the staging Render service is configured to use PostgreSQL. CI exercises authorization, approval, revocation and execution races across two independent PostgreSQL-backed gateway processes. Keep the hosted staging service at one instance until production-like load/soak, failover and operations tests pass. Local Compose can still use SQLite. The backup tools and hardened container defaults are an operations foundation, not proof of production readiness. Database role/TLS validation, actual provider backup/PITR and restore drills, external alerting, independent security review and production operations remain release gates.


## Gateway PostgreSQL migration foundation

Mission 015 adds a PostgreSQL schema and a verified one-time migration utility for gateway SQLite data, including tenant credentials (hashes), agents, approvals, authorizations, executions, audit events and external anchor receipts. It verifies source integrity and the audit chain, refuses populated targets, imports in one transaction, restores identity sequences, and verifies row-count and audit-chain parity. PostgreSQL 16 integration coverage is included in CI. See [Gateway PostgreSQL Migration](docs/MISSION_015_GATEWAY_POSTGRESQL.md).

**Runtime status:** the staging Render service has `GATEWAY_DATABASE_URL` configured; its `/ready` endpoint has repeatedly returned HTTP 200, and readiness checks PostgreSQL connectivity and required audit tables. OTS proof submission, persistence, retrieval and upgrade have also been exercised on staging. The current hosted service is single-instance staging only. Multi-process authorization, approval, revocation and execution race tests pass in disposable PostgreSQL CI; production-like saturation/soak, database role/TLS checks, actual managed-provider backup/PITR and restore, external alerting, and multi-replica/HA validation remain mandatory. See [Staging Readiness Status](docs/STAGING_READINESS_STATUS.md) for the dated evidence and remaining release gates.


## MCP integration demonstration

A controlled MCP email sandbox is available in [examples/mcp-email-sandbox](examples/mcp-email-sandbox/README.md). It routes tool calls through agent identity and action authorization, binds canonical email arguments to the approval digest, verifies those arguments again at execution, supports human approval and execution-time revocation checks, and writes only to a local synthetic mailbox. No SMTP provider or real recipient is contacted. The gateway executor remains simulation-only; the MCP adapter writes to the fake mailbox only after the gateway execution endpoint succeeds. This is an integration demonstrator, not a production email delivery or production-readiness claim.


## Staging readiness and release gates

See [Staging Readiness Status](docs/STAGING_READINESS_STATUS.md) for the verified staging commit, deployment, health/readiness evidence, CI results, OTS status, and remaining production release gates.

## Customer pilot materials
- [60-second customer pitch and 5-minute demo](docs/ONE_MINUTE_PITCH.md)
- [Design-partner outreach email](docs/DESIGN_PARTNER_OUTREACH.md)
- [Design-partner brief](docs/DESIGN_PARTNER_BRIEF.md)
- [Zero-cost PostgreSQL staging provider decision](docs/STAGING_POSTGRES_PROVIDER.md)


## Staging release evidence and operations

The current staging verification record is maintained in [Staging Readiness Status](docs/STAGING_READINESS_STATUS.md). Deployment, backup/restore, incident response, and monitoring procedures are in the [Staging Operations Runbook](docs/OPERATIONS_RUNBOOK.md). These documents distinguish verified staging evidence from production release gates; staging is not production-ready.
