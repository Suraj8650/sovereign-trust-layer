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
