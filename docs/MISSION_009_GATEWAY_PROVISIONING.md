# Mission 009 — Customer-to-Gateway Provisioning Integration

## Delivered

The customer control plane now has a service-authenticated integration with the
Trust Gateway.

- Gateway-only provisioning endpoint: `POST /v1/internal/provisioning/tenants`.
- Uses a dedicated `X-Provisioning-Key`; it does not accept or reuse
  `X-Master-Key`.
- Maps each customer organization UUID to a deterministic gateway tenant ID.
- Repeated internal provisioning for the same organization rotates old tenant
  and approver keys, invalidating previous credentials.
- Customer control plane stores tenant and approver credentials encrypted with
  a Fernet key; plaintext values are not returned to browser users.
- Owner/admin can provision an organization; only owner can rotate its gateway
  credentials.
- Customer APIs proxy agent registration, listing, credential rotation,
  revocation, and action-permission creation/listing/revocation.
- Organization security events are recorded for provisioning, agent lifecycle
  and permission lifecycle changes.
- PostgreSQL advisory locks serialize provisioning and credential rotation for
  each organization.
- Gateway CI exercises service-key rejection, provisioning, credential
  rotation, and invalidation of old tenant credentials.

## Required deployment configuration

Gateway:
- `GATEWAY_PROVISIONING_KEY`: dedicated random service secret.

Customer control plane:
- `GATEWAY_URL`: gateway HTTPS base URL.
- `GATEWAY_PROVISIONING_KEY`: same service secret.
- `GATEWAY_CREDENTIAL_ENCRYPTION_KEY`: Fernet key stored in a secret manager.
- Apply `control_plane/migrations/003_gateway_tenants.sql` to existing DBs.

The gateway provisioning key must be rotated independently from the master
admin key. Do not put either key in source control or browser code. HTTPS is
required for the customer-service-to-gateway connection; HTTP is disabled by
default.

## Recovery behavior

If the gateway completes provisioning but the customer service fails before
persisting the encrypted credentials, a retry calls the idempotent organization
mapping endpoint again. The gateway rotates credentials and returns a fresh
pair; the customer service then stores the fresh encrypted values. This avoids
leaving an unknown, still-valid credential pair active.

## Remaining release gates

This mission does not deliver the browser OIDC BFF/session experience, SMTP
invitation delivery, billing provider integration, usage aggregation/quotas,
automated cloud provisioning, support access, self-hosted licensing, production
deployment, external key manager integration, or independent security review.
The API integration is implemented but requires real OIDC, gateway URL, secret
manager and TLS configuration before end-to-end deployment.
