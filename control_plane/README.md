# Sovereign Trust Customer Control Plane

This is a separate customer-account service, not part of the trust gateway's
workload authorization path.

## Current scope

OIDC-authenticated API foundation, PostgreSQL persistence, organizations,
role-based memberships, verified email invitations, and server-side organization authorization. See
`docs/MISSION_007_CUSTOMER_CONTROL_PLANE.md` for security boundaries and
explicitly unfinished product capabilities.

## Local development

Install dependencies from `requirements.txt`, configure the four required
OIDC/PostgreSQL environment variables, apply all numbered SQL migrations in order, then run:

```sh
uvicorn app:app --app-dir control_plane --host 127.0.0.1 --port 8100
```

Do not bind this service publicly without TLS, rate limiting, a configured
production OIDC provider, database backups, monitoring, and a reviewed
deployment configuration.


## Gateway tenant integration

Mission 009 adds organization-to-gateway provisioning, agent lifecycle, and
action-permission APIs. Configure these additional environment variables:

- `GATEWAY_URL`: HTTPS base URL of the Trust Gateway.
- `GATEWAY_PROVISIONING_KEY`: shared service credential configured separately
  on the gateway; never reuse the gateway master key.
- `GATEWAY_CREDENTIAL_ENCRYPTION_KEY`: a Fernet key used to encrypt gateway
  tenant and approver credentials before storing them in PostgreSQL.

Generate a Fernet key with
`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
and store it in a secret manager. Never commit it to the repository. The
customer service must reach the gateway over HTTPS; HTTP is disabled by default.

The customer service stores only encrypted tenant/approver credentials and
never returns them to browser clients. Agent credentials are returned once by
the gateway when an owner/admin registers or rotates an agent; protect that
response and store the agent credential in the customer's secret manager.

Gateway provisioning is serialized per organization. If the customer service
loses the response after the gateway creates a tenant but before it commits the
encrypted credentials, retrying the provisioning operation rotates the
gateway credentials and stores the new values. This invalidates the uncommitted
credentials rather than leaving them active and unknown to the control plane.

Existing PostgreSQL installations must apply
`migrations/003_gateway_tenants.sql` through the controlled migration process;
the Docker entrypoint mount only initializes a new database volume.


## Browser login and customer console

Mission 010 adds a same-origin browser console at `/` and a confidential OIDC
authorization-code flow with PKCE. Configure all of the following:

- `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`
- `OIDC_AUTHORIZATION_ENDPOINT` and `OIDC_TOKEN_ENDPOINT`
- `OIDC_REDIRECT_URI` (register this exact callback URL with the provider)
- Existing `OIDC_ISSUER`, `OIDC_AUDIENCE`, and `OIDC_JWKS_URL`

The browser never receives the OIDC client secret, access token or refresh token.
The backend validates the ID token (issuer, audience, signature, nonce and
expiry), then issues a random eight-hour opaque session cookie marked
HttpOnly/Secure/SameSite=Lax. A separate SameSite CSRF cookie is checked against
a database hash and the `X-CSRF-Token` header on state-changing browser requests.
Sessions are revocable server-side. The browser stores no access token or
session ID in localStorage/sessionStorage.

Strict startup requires the complete OIDC browser client configuration. Use
HTTPS for all provider endpoints and the registered redirect URI. For local
development only, `SESSION_COOKIE_SECURE=false` permits HTTP localhost
redirects; never use that setting in production.

Migration `004_browser_sessions.sql` adds one-time OAuth state, session
records, CSRF hashes and verified-email persistence. Existing installations
must apply it through the controlled migration process.


## Invitation email delivery

Strict mode requires `INVITATION_DELIVERY_MODE=smtp` and a configured
authenticated SMTP account. Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`,
`SMTP_PASSWORD`, `SMTP_FROM`, and `INVITATION_ACCEPT_URL`. Port 465 uses
implicit TLS; other ports use STARTTLS with certificate verification. The
invitation link uses the URL fragment so the one-time token is not sent in the
initial HTTP request or ordinary referrer headers. Manual token display is
development-only and unavailable in strict mode.


## SaaS billing and usage

For hosted SaaS set `DEPLOYMENT_MODE=saas` and configure Stripe server-side:
`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_STARTER`,
`STRIPE_PRICE_GROWTH`, `STRIPE_PRICE_ENTERPRISE`, HTTPS
`STRIPE_SUCCESS_URL`, `STRIPE_CANCEL_URL`, `STRIPE_PORTAL_RETURN_URL`,
and a separate `USAGE_INGESTION_KEY`. Strict SaaS startup fails when these
values are incomplete. Use Stripe test mode and verify signed webhook delivery
before enabling live mode.

For customer-managed/self-hosted deployments set
`DEPLOYMENT_MODE=self_hosted`; Stripe billing is optional. The control plane
provides authenticated quota reservation and usage ingestion endpoints. The
gateway execution pipeline still needs to call these endpoints for each
billable action/API request before full metering enforcement can be claimed.
Apply migration `005_billing_and_usage.sql` to existing databases.


## Gateway usage enforcement network

The root gateway compose stack creates the external
`sovereign-trust-internal` network. Start it before the customer control-plane
compose stack. The control-plane service joins this private service network;
PostgreSQL remains on a separate `internal: true` network and is not reachable
from gateway containers.

For local Docker-only development, set `GATEWAY_URL=http://gateway:8000`,
`GATEWAY_ALLOW_HTTP=true`, `USAGE_API_URL=http://customer-control-plane:8100`,
and `USAGE_ALLOW_HTTP=true` in the appropriate service environments. These
HTTP allowances are disabled by default and must remain false in production.
Use HTTPS service endpoints in production.


## Self-hosted offline license

For a customer-managed deployment set `DEPLOYMENT_MODE=self_hosted`,
`LICENSE_REQUIRED=true`, `LICENSE_TOKEN`, `LICENSE_PUBLIC_KEY_PEM`,
`LICENSE_PUBLIC_KEY_ID`, and `LICENSE_DEPLOYMENT_ID` in both gateway and
control-plane services. The license token must be signed by the vendor-held
Ed25519 private key and bound to the configured deployment ID. Only the
public verification key is distributed. Strict startup rejects an invalid,
missing, wrongly bound or fully expired license. See
`docs/MISSION_014_OFFLINE_SELF_HOSTED_LICENSING.md` for issuance and renewal.


## Customer-controlled support access

Migration `006_support_access.sql` adds separate time-limited support grants.
Organization owners invite a verified email with one or more fixed read-only
scopes and an expiry of at most eight hours. Support identities do not become
organization members and cannot mutate policies, agents, billing or credentials.
Support access is audited and can be revoked by the owner. Apply migration 006
to existing databases before enabling this feature.
