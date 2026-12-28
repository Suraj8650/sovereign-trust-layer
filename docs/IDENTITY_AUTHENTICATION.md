# Identity and Authentication

## Trust boundaries

The gateway distinguishes three identities:

1. **Tenant** — the organization boundary. The gateway derives `tenant_id` from an active tenant credential; callers cannot choose the tenant identity in the request body.
2. **Agent** — the workload acting for a tenant. Action authorization and execution require proof of possession of the credential registered for that exact `(tenant_id, agent_id)` pair.
3. **Approver** — a human or approval principal allowed to decide pending approvals for one tenant.

The shared entry points live in `identity_auth.py`. Database-backed tenant and approver authentication is authoritative. The agent registry remains in `agent_identity.py`.

## Request flow

### Chat

```text
Client
  -> X-API-Key
  -> identity_auth.authenticate_tenant()
  -> tenant_control_plane.authenticate_tenant()
  -> OPA policy evaluation
  -> mock AI only when policy allows
```

### Protected action

```text
Client
  -> X-API-Key + X-Agent-Key
  -> authenticate tenant and derive tenant_id
  -> verify agent credential for (tenant_id, agent_id)
  -> OPA action decision
  -> persist authorization / pending approval
  -> return authorization_id (no action at authorize time)
```

### Execution

The execution endpoint authenticates the tenant, loads the authorization within
that tenant, and re-verifies the agent credential against the stored
`agent_id`. This means a rotated or revoked agent credential cannot be used to
execute an older authorization. Existing expiry, approval matching, current
policy re-evaluation, and idempotency checks remain in place.

### Human approval

`X-Approver-Key` is verified against the database-managed approver credential
registry. The authenticated approver's tenant scopes the approval lookup and
decision update. A credential belonging to another tenant cannot decide the
approval.

## Credential storage and lifecycle

| Credential | Header | Storage | Lifecycle |
|---|---|---|---|
| Tenant API key | `X-API-Key` | SHA-256 digest in `tenant_api_keys` | Created by control plane; can be rotated; old key revoked |
| Agent credential | `X-Agent-Key` | SHA-256 digest in `agent_identities` | Returned once at registration/rotation; can be revoked |
| Approver API key | `X-Approver-Key` | SHA-256 digest in `tenant_approver_keys` | Created with tenant; rotated with tenant credentials |

Secrets are generated with Python's `secrets` module and are returned only at
creation or rotation. The database stores digests, not the original credential
values. Agent credential verification checks active status and tenant binding.

The credential digests use SHA-256 because these credentials are high-entropy
random secrets, not human passwords. Password-specific slow hashing is a
different requirement and should be used if human passwords are introduced.

## Relevant endpoints

| Endpoint | Authentication |
|---|---|
| `POST /v1/control/tenants` | `X-Master-Key` |
| `POST /v1/control/tenants/{tenant_id}/rotate-credentials` | `X-Master-Key` |
| `POST /v1/agents` | `X-API-Key` |
| `GET /v1/agents` | `X-API-Key` |
| `POST /v1/agents/{agent_id}/rotate` | `X-API-Key` |
| `POST /v1/agents/{agent_id}/revoke` | `X-API-Key` |
| `POST /v1/authorize` | `X-API-Key` + `X-Agent-Key` |
| `POST /v1/execute/{authorization_id}` | `X-API-Key` + `X-Agent-Key` + `Idempotency-Key` |
| `POST /v1/approvals/{approval_id}/decision` | `X-Approver-Key` |

## Legacy compatibility

`identity_auth.py` supports the old environment-based tenant and approver maps
only when `ALLOW_LEGACY_ENV_CREDENTIALS=true`. The default is `false`, so a
normal deployment uses database-managed credentials only. The repository's
local `docker-compose.yml` explicitly enables the compatibility flag to keep
existing demo scripts usable; it also contains demo-only keys and a demo master
key. **Do not use the Compose credentials or compatibility setting in a
production deployment.**

A future migration should remove the compatibility path after all clients and
deployments have moved to database-managed credentials.

## Security properties and remaining work

Implemented in this mission:

- Shared tenant and approver authentication functions across gateway endpoints.
- Database-managed tenant and approver credentials take precedence.
- Managed credential rotation invalidates the previous credential.
- Action authorization requires a registered, active agent credential.
- Execution re-checks the agent credential, so revocation blocks prior authorizations.
- Database errors do not trigger legacy fallback; they fail closed with service unavailable.
- CI checks are configured to run against the exact commit that triggered the identity workflow.

Not established by this change:

- Production-grade secret management, rate limiting, TLS termination, workload identity federation, cryptographically signed tokens, distributed identity storage, or tamper-evident audit logs.
- Legal compliance certification or production readiness.
- A real external action executor; the existing executor remains simulation-only.

## CI coverage

The identity workflow covers managed tenant and approver credential acceptance,
invalid credentials, credential rotation and invalidation, agent registration,
missing/wrong agent proof, agent rotation, agent revocation, and rejection of
execution using a revoked agent credential. Other action and approval workflows
exercise the existing tenant-isolation, approval, replay, and fail-closed paths
with a registered CI agent.
