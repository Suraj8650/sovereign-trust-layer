# Mission 010 — Browser Login and Customer Console

## Delivered

- Same-origin customer console served by the control-plane service.
- Confidential OIDC authorization-code login using PKCE S256.
- Random one-time OAuth state and nonce; state records expire after five minutes.
- ID-token signature, issuer, client audience, expiry, nonce and authorized-party
  checks using the configured HTTPS JWKS endpoint.
- Opaque random eight-hour server-side sessions; only a SHA-256 session-ID hash
  is stored in PostgreSQL.
- HttpOnly, Secure (configurable only for local development), SameSite=Lax
  session cookie.
- Separate SameSite CSRF cookie with database hash verification and required
  X-CSRF-Token header on state-changing browser requests.
- Server-side logout/revocation; no browser access token, refresh token, client
  secret or session ID in localStorage/sessionStorage.
- Strict Content Security Policy, clickjacking protection, MIME sniffing
  protection, referrer and permissions policies, no-store cache policy, and
  HSTS when secure cookies are enabled.
- Console UI for organizations, gateway provisioning, agent registration,
  agent credential rotation/revocation, permissions, invitations, members,
  and security-event visibility.

## Identity provider configuration

The service requires a confidential OIDC web client with authorization-code
and PKCE support. Configure:

- `OIDC_ISSUER` (exact issuer string; trailing slash is significant)
- `OIDC_AUDIENCE` (audience accepted for API bearer tokens)
- `OIDC_JWKS_URL`
- `OIDC_CLIENT_ID`
- `OIDC_CLIENT_SECRET` (server-side secret only)
- `OIDC_AUTHORIZATION_ENDPOINT`
- `OIDC_TOKEN_ENDPOINT`
- `OIDC_REDIRECT_URI` (exact registered callback URL)

All provider endpoints and redirect URI must use HTTPS. The only HTTP exception
is localhost development with `SESSION_COOKIE_SECURE=false`. Strict startup
fails if the browser OIDC client configuration is incomplete. The identity
provider is responsible for registration, password policy, MFA, recovery and
email verification; this repository does not store passwords.

## Database and deployment

Apply `control_plane/migrations/004_browser_sessions.sql` after migrations
001–003. The Docker image packages the static console. Publish the service only
behind TLS termination, rate limiting and monitoring; do not expose the
PostgreSQL port. Configure a real OIDC client and secret manager before use.

## Remaining release gates

SMTP invitation delivery, billing provider and webhook integration, usage
aggregation/quotas, automated hosted tenant deployment, customer support access,
self-hosted licensing, real-world OIDC provider end-to-end tests, independent
security review, backup/restore and incident-response drills remain separate
work. A passing contract test is not a production security certification.
