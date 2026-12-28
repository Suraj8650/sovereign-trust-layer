# Mission 015 — Customer-Controlled Support Access

## Delivered

- Organization owners can invite a support engineer by verified email.
- Support grants are separate from organization memberships and do not grant
  owner, admin, member or viewer roles.
- Grant scopes are restricted to:
  - `read_health`
  - `read_agent_metadata`
  - `read_security_events`
- Grant duration is customer-selected from 15 minutes through 8 hours.
- Invitation token is high-entropy, stored only as a SHA-256 digest, delivered
  by the existing TLS SMTP adapter, and accepted once.
- Acceptance requires an OIDC identity with a verified email matching the
  invitation.
- Owners can list and revoke pending or active grants at any time.
- Support reads require an active, unexpired grant and the exact scope.
- Each successful support read is written to the organization security-event
  ledger.
- Support console displays only the grant's permitted read operations.
- No support endpoint can change policies, agents, memberships, invitations,
  billing, gateway credentials or tenant configuration.
- Support agent responses are projected to metadata fields only; security
  events expose event type, outcome and timestamp only.

## Customer workflow

1. An organization owner opens **Temporary read-only access**.
2. The owner enters the support engineer's email, chooses exact scopes and
   selects an expiry.
3. The control plane sends a TLS email with a one-time link.
4. The support engineer signs in through the configured OIDC provider using
   that same verified email address.
5. The support engineer receives only the approved read-only support workspace.
6. The grant expires automatically or the owner revokes it earlier.

The support engineer receives no default or standing access. There is no
vendor-wide backdoor or permanent support credential.

## Security boundaries

- Support users are not inserted into `cp_memberships`.
- The support token is kept in the URL fragment until the same-tab OIDC login
  completes, then submitted once and removed from session storage.
- No access token or refresh token is stored in browser storage.
- Support scopes are a fixed allow-list; callers cannot invent scopes.
- Support access is not a substitute for customer approval of a production
  change. Any remediation must be performed by a customer administrator or
  through a separately approved workflow.

## Validation

Tests cover scope allow-listing, expiry bounds, verified-email acceptance,
token hashing, audit events, metadata-only response projections and SMTP link
delivery. They do not replace an end-to-end test with a real support identity
provider and mail provider. Existing databases must apply
`control_plane/migrations/006_support_access.sql` through the controlled
migration process.
