# Mission 005 — Dual-Deployment Product Architecture

## Decision

Sovereign Trust Layer will be delivered through two supported deployment models:

1. **Hosted SaaS** — customers subscribe to a managed service operated by Sovereign.
2. **Self-hosted** — customers deploy the same trust gateway in their own cloud, Kubernetes cluster, or data centre.

Both editions must share the same versioned trust core, API contracts, policy semantics, audit format, and security tests. Deployment-specific adapters may differ; authorization behavior must not.

This document records the architecture decision. It does not claim that SaaS provisioning, billing, tenant isolation, licensing, or a production hosting environment has already been implemented.

## Product layers

### 1. Trust data plane

The trust data plane makes and enforces security decisions:

- API gateway and authentication
- tenant and workload identity
- agent identity and credential lifecycle
- policy evaluation through OPA
- authorization, approval, and execution controls
- append-only audit ledger and verification
- external signed checkpoint client

The data plane must fail closed when identity, policy, audit persistence, or required trust dependencies are unavailable.

### 2. SaaS control plane

A separately deployed control plane will manage the hosted commercial service:

- organization registration and verified ownership
- user accounts, roles, MFA, and recovery
- subscription plan and billing-provider integration
- tenant provisioning, suspension, and deletion workflows
- usage metering, quotas, and invoice records
- region selection and deployment lifecycle
- support access with customer-visible, time-limited authorization
- platform operations, security events, and status reporting

The control plane must not be able to silently bypass data-plane authorization. Administrative actions must be authenticated, authorized, scoped, and audited.

### 3. Customer self-hosted plane

Self-hosted customers operate their own data plane and retain control of:

- infrastructure and network boundaries
- operational database and backups
- policy configuration
- secrets and workload credentials
- audit storage and external anchor provider
- data residency and retention settings

A future license service may issue signed entitlements. The gateway must verify signed license claims locally using a public verification key. No license private signing key may be shipped in the product. A network outage must not unexpectedly disable safety-critical authorization; offline grace and expiry behavior must be explicit and documented.

## Deployment models

| Concern | Hosted SaaS | Self-hosted |
|---|---|---|
| Runtime | Operated by Sovereign | Operated by customer |
| Trust core | Shared release artifact | Same release artifact |
| Tenant boundary | Dedicated isolation boundary per customer | Customer's infrastructure boundary |
| Data storage | Managed, region-aware, encrypted | Customer-selected storage |
| Secrets | Sovereign-managed with strict isolation, or customer-managed option | Customer-managed |
| Audit anchoring | Independently administered provider | Customer-selected independent provider |
| Updates | Managed rollout with rollback | Signed release and customer-controlled rollout |
| Billing | Subscription and metered usage | Subscription/license or enterprise contract |
| Support | Scoped, logged, time-limited access | Customer-approved support bundle/session |

## Recommended delivery sequence

### Phase A — Safe product foundation
- Keep the existing gateway as the trust-core prototype.
- Separate demo Compose configuration from production configuration.
- Define stable, versioned API and configuration contracts.
- Create a reproducible container release and software bill of materials.
- Add deployment documentation and security boundary tests.

### Phase B — Self-hosted pilot
- Replace SQLite with a supported production database before real multi-user deployments.
- Provide migrations, backup/restore, health/readiness checks, resource limits, and secret injection.
- Publish signed, versioned container images.
- Test installation, upgrade, rollback, restore, and offline operation.
- Provide a customer-owned external audit anchor integration.

### Phase C — Hosted SaaS pilot
- Build a separate web control plane for organization signup, authentication, tenant administration, subscription state, and usage.
- Provision an isolated data-plane deployment and storage boundary for each pilot customer.
- Add payment-provider integration only after pricing, tax, refunds, and support operations are defined.
- Add regional deployment and documented data processing terms.
- Run independent security testing before onboarding sensitive production workloads.

### Phase D — Scale
- Automate tenant provisioning and lifecycle management.
- Add enterprise SSO/SCIM, customer-managed keys, regional control planes, high availability, metering, and disaster recovery.
- Consider shared infrastructure only after tenant isolation is independently tested.

## Security invariants

1. A SaaS control-plane credential is not a tenant workload credential.
2. A tenant cannot read or mutate another tenant's identities, policies, approvals, authorizations, audit records, usage, or secrets.
3. Support personnel do not receive standing access to customer data.
4. Platform operators cannot mint customer workload credentials without a scoped, audited workflow.
5. Authorization and execution remain enforced by the trust data plane, not by browser UI logic.
6. Customer self-hosted data is not sent to Sovereign by default for licensing, telemetry, or support.
7. No secrets, signing private keys, demo credentials, or customer data are committed to source control or baked into images.
8. Every release is versioned, reproducible, scanned, and accompanied by test evidence.

## Current status and non-goals

**Implemented in the existing prototype:** FastAPI trust gateway, OPA policy decision integration, tenant/agent/approver credential flows, approval and execution controls, hash-chained local audit ledger, and an external signed-checkpoint client protocol.

**Not yet implemented or production-verified:** commercial SaaS signup, web identity management, billing, subscription enforcement, usage metering, automated tenant provisioning, production-grade multi-tenant storage, self-hosted license issuance/verification, production hosting, real external anchor provider, enterprise SSO, and independent penetration testing.

The existing browser console is an API operations prototype. It is not a customer account portal and must not be presented as one.

## Release gates

Do not describe either edition as production-ready until:
- tenant-isolation tests cover every data-bearing endpoint and background job;
- production database migrations and backup/restore drills pass;
- secrets, key custody, TLS, rate limits, abuse controls, and monitoring are validated;
- SaaS administrative access and support workflows are independently reviewed;
- self-hosted artifacts are signed and update/rollback procedures are tested;
- external audit anchoring is exercised against a real independently administered provider;
- independent security assessment findings are resolved or transparently documented.
