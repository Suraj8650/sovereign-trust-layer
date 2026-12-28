# Sovereign AI Trust Layer — Trust Gateway Prototype

Sovereign Trust Layer is being developed as an authorization and audit infrastructure layer for AI agents and autonomous systems. It is not a chatbot.

## Public product website

A responsive public-facing product website preview is available in [`web/index.html`](web/index.html). It is a static marketing and product overview page, not a customer portal. See [Public Website Deployment](docs/PUBLIC_WEBSITE_DEPLOYMENT.md) for local preview and static hosting instructions. Signup, login, billing, live customer dashboards, and API-key self-service are not yet implemented.

## Product delivery model

The product is designed for **both hosted SaaS and customer-operated self-hosted deployments**. Both editions will share the same versioned trust core, APIs, policy semantics, and security tests.

- **Hosted SaaS:** customers will subscribe to a managed control plane and provisioned trust data plane.
- **Self-hosted:** customers will deploy the same trust gateway in their own cloud, cluster, or data centre.

See [Product Deployment Architecture](docs/PRODUCT_DEPLOYMENT_ARCHITECTURE.md) for the architecture, phased delivery plan, security invariants, and release gates. See [SaaS and Self-Hosted Security Boundaries](docs/SAAS_SECURITY_BOUNDARIES.md) for tenant isolation, web account security, licensing, and telemetry requirements.

**Important status:** these documents define the target architecture. Commercial SaaS signup, billing, automated provisioning, production multi-tenant storage, and self-hosted licensing are not implemented yet. The existing browser console is an API operations prototype, not a public customer portal.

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

- `GET /health`
- `POST /v1/chat` with `X-API-Key`, `jurisdiction`, and `prompt`.
- `POST /v1/authorize` with `X-API-Key` and `X-Agent-Key`.
- `POST /v1/execute/{authorization_id}` with `X-API-Key`, `X-Agent-Key`, and `Idempotency-Key`.
- `POST /v1/approvals/{approval_id}/decision` with `X-Approver-Key`.
- Demo jurisdiction labels: `IN-DPDP`, `EU-GDPR`.

## Audit integrity and external trust anchoring

Security-relevant events are recorded in an append-only, hash-chained SQLite audit ledger. Verify the chain with `GET /v1/audit/verify` using the control-plane master key. See [Audit Integrity and Resilience](docs/AUDIT_INTEGRITY.md).

The gateway can submit verified audit-chain checkpoints to an independently operated HTTPS anchor service and verify Ed25519-signed receipts using a separately provisioned public key. The external provider is not included or configured by default. See [External Trust Anchoring](docs/EXTERNAL_TRUST_ANCHORING.md).

## Known limitations

- Keyword-based sensitive-data detection is deliberately basic, not a complete PII detector.
- Local Compose enables legacy demo keys for compatibility. Production deployments must leave `ALLOW_LEGACY_ENV_CREDENTIALS` unset or set it to `false`, configure a strong `MASTER_ADMIN_KEY` through a secret manager, and use database-managed credentials.
- Current SQLite storage, demo policy configuration, and simulated action executor are not production infrastructure.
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


## Gateway usage enforcement

Mission 013 connects gateway action execution to customer plan quota reservations and usage ingestion, with fail-closed enforcement for provisioned SaaS tenants. See [Mission 013 usage enforcement](docs/MISSION_013_GATEWAY_USAGE_ENFORCEMENT.md).


## Offline self-hosted licensing

Mission 014 adds Ed25519-signed offline licenses, deployment binding, feature gates and capacity limits for self-hosted deployments. See [Mission 014 licensing](docs/MISSION_014_OFFLINE_SELF_HOSTED_LICENSING.md).


## Customer-controlled support access

Mission 015 adds time-limited, customer-approved, read-only support grants with verified-email acceptance, scoped data access, revocation and audit events. See [Mission 015 support access](docs/MISSION_015_CUSTOMER_CONTROLLED_SUPPORT_ACCESS.md).


## Kubernetes deployment package

Mission 016 adds a Helm chart for the gateway, OPA and customer control plane, with persistent gateway state, non-root containers, TLS ingress and network policies. See [Mission 016 deployment package](docs/MISSION_016_KUBERNETES_DEPLOYMENT_PACKAGE.md).
