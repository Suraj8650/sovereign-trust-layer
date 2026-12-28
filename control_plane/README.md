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
OIDC/PostgreSQL environment variables, apply
`migrations/001_initial.sql`, then run:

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
