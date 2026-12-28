# Mission 007 — Customer Control Plane Foundation

## What this mission adds

A separate FastAPI service under `control_plane/`, backed by PostgreSQL and
authenticated through an external OpenID Connect provider. It does not run
inside the existing trust gateway process and does not reuse the gateway's
master key, tenant API keys, or SQLite database.

Implemented in this slice:

- OIDC JWT verification against a configured HTTPS JWKS endpoint.
- Explicit RS256 algorithm allow-list, issuer and audience validation, required
  expiration/issued-at/subject claims, and short clock-skew tolerance.
- User identity keyed by the pair (issuer, subject), not email.
- Organization creation and listing for the authenticated principal.
- Organization membership with owner/admin/member/viewer roles.
- Server-side role checks for organization and member administration.
- Removal protections for owners and administrators.
- PostgreSQL schema for users, organizations, memberships, and security events.
- Health/readiness endpoints and automated contract checks.

## Security decisions

- Identity provider owns passwords, MFA, email verification, account recovery,
  and interactive login. The application does not implement password storage.
- The service accepts OIDC bearer access tokens only. It does not accept ID
  tokens as API credentials by design documentation; configure the provider's
  audience for this API.
- HTTPS is mandatory for the remote JWKS URL.
- Browser UI is not an authorization boundary; role checks are enforced here.
- Organization membership is scoped by both OIDC issuer and subject.
- Customer control-plane data is stored separately from trust gateway data.
- The service fails closed when OIDC or database configuration is absent.
- No gateway credential is minted in this mission. That integration must use a
  dedicated, narrowly scoped provisioning contract and one-time secret display.

## Deliberate non-claims / remaining implementation

This is a backend foundation, not a complete commercial SaaS portal. The
following are not yet implemented: browser OIDC authorization-code + PKCE
callback/BFF and secure HttpOnly session cookies, CSRF protection for cookie
sessions, email invitations, API-key issuance/rotation/revocation through a
gateway provisioning service, agent lifecycle synchronization, usage ingestion
and quotas, billing, subscription enforcement, automated tenant deployment,
regional provisioning, customer support access, self-hosted signed licensing,
and production operational controls.

Do not expose customer signup publicly or onboard real workloads until those
items, database migration operations, rate limits, security event persistence,
TLS termination, backup/restore, tenant isolation tests, and independent
security review are complete.

## Configuration contract

Required environment variables:

- `OIDC_ISSUER`: exact issuer URL from the identity provider.
- `OIDC_AUDIENCE`: API audience configured for this service.
- `OIDC_JWKS_URL`: HTTPS JWKS endpoint.
- `CONTROL_PLANE_DATABASE_URL`: PostgreSQL connection string.

Optional:

- `CONTROL_PLANE_STRICT_STARTUP=true` makes missing configuration stop startup.
- `CONTROL_PLANE_PORT` is reserved for deployment configuration; container
  default is 8100.

Never commit real provider credentials, signing keys, database passwords, or
customer tokens. Use the provider's development realm only for local testing.


## Mission 008 — verified organization invitations

The customer control plane now uses invitation-based membership instead of
allowing an administrator to insert an arbitrary OIDC subject directly.

- Owners and admins can create expiring (7-day) invitations for email addresses.
- Only the organization owner can invite an administrator.
- Invitation tokens are high-entropy, stored as SHA-256 digests, and accepted once.
- Acceptance requires a verified email claim from the configured OIDC provider
  and an exact case-insensitive email match.
- The invitation row is locked during acceptance to serialize concurrent use.
- Owners/admins can list and revoke pending invitations.
- Invitation creation, acceptance and revocation create organization security events.

The invitation token is returned once by the API. A production deployment must
deliver it through a verified email provider, avoid logging it, and rate-limit
invitation creation and acceptance. This repository does not yet configure an
email delivery provider. Existing PostgreSQL installations must apply
`control_plane/migrations/002_invitations.sql` through a controlled migration
job; the Docker entrypoint migration mounts only initialize a fresh database.
