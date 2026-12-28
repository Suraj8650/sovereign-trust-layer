# SaaS and Self-Hosted Security Boundaries

## Trust domains

The product has three distinct trust domains:

1. **Customer workload domain:** agents, applications, and customer-owned credentials.
2. **Sovereign hosted control domain:** customer accounts, subscription state, provisioning metadata, and platform operations for SaaS.
3. **Customer-operated domain:** infrastructure and data plane for self-hosted installations.

A compromise in one domain must not automatically grant access to another.

## SaaS isolation strategy

For the first hosted pilot, prefer a dedicated data-plane deployment and database/storage boundary per customer rather than immediately sharing one SQLite database or one process across customers.

Before moving to shared infrastructure, implement and test:
- tenant-scoped database access enforced in the service layer and database;
- PostgreSQL row-level security or equivalent defense in depth;
- tenant-scoped object-storage paths and encryption-key boundaries;
- tenant-scoped cache keys, queues, scheduled jobs, and metrics;
- authorization checks on exports, backups, support tools, and administrative endpoints;
- cross-tenant negative tests for every API family.

A tenant ID supplied by a browser or request body is never sufficient proof of tenant ownership. Derive the authenticated tenant from a verified credential/session and enforce the scope server-side.

## Web account security requirements

The future web portal must use:
- a maintained identity provider or carefully reviewed OIDC implementation;
- secure, HttpOnly, SameSite cookies for browser sessions;
- CSRF protection for state-changing cookie-authenticated requests;
- MFA for administrators and privileged roles;
- email verification and secure account recovery;
- role-based access control with least privilege;
- rate limits, bot/abuse controls, and security event logging;
- no long-lived API secrets in localStorage;
- one-time display of newly created workload credentials, with hashed-at-rest storage.

Browser UI checks are convenience controls only. The backend must independently authorize every operation.

## Self-hosted licensing

If commercial licensing is introduced:
- issue signed entitlement documents from a separately protected signing service;
- embed only the public verification key in the product;
- bind entitlements to an organization/deployment identifier, edition, feature set, limits, issue time, and expiry;
- define offline grace, renewal, revocation, and clock-skew behavior;
- never make a failed licensing network call silently grant extra privileges;
- never make an unexpected network outage disable the core safety authorization path.

Licensing controls commercial entitlements; they must not weaken fail-closed authorization or prevent customers from inspecting their own audit records.

## Data and telemetry

Default to data minimization. Do not transmit prompts, action payloads, credentials, approval content, or audit event bodies to the SaaS control plane for licensing or product analytics.

Any optional telemetry must be documented, configurable, minimized, and separable from the customer's security decision path. Self-hosted installations should be able to operate without telemetry.

## Current implementation gap

These are design requirements, not proof that the current prototype meets them. The current gateway uses SQLite and a master-key bootstrap model; the existing console accepts tenant and approver API keys in a browser tab. Do not expose this configuration as a public multi-tenant SaaS portal. Replace it with a production identity/session architecture and storage design before hosting real customer workloads.
