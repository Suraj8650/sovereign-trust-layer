# Bounded agent-to-agent delegation

STL supports tenant-admin-created delegation from one agent's direct permission to another active agent.

## Create a delegation

POST /v1/control/delegations with a tenant API key and JSON fields source_permission_id, delegate_agent_id, and expires_at.

The source permission supplies the action, resource, purpose, and high-risk setting. A caller cannot widen those fields in the delegation request. Expiry must be timezone-aware, in the future, and no more than 24 hours away.

## Security behavior

- Delegations are created by the tenant control plane, not by an agent acting as itself.
- The source must be an active direct permission; a delegation cannot be used as another delegation's source.
- Both source and delegate agent identities must be active.
- The source permission, both identities, delegation status, and expiry are checked again when each action is authorized.
- Revoking the delegation, source permission, delegator identity, or delegate identity removes the derived authority at the next authorization check.
- Scope is inherited exactly: action, resource, purpose, and high-risk setting cannot be widened.
- The current implementation deliberately blocks transitive delegation and caps each grant at 24 hours.

## Revoke and inspect

- GET /v1/control/delegations
- DELETE /v1/control/delegations/{delegation_id}

Delegation creation and revocation are written to the append-only audit ledger. This feature grants authorization only; it does not issue or transfer the source agent's credentials.

## Migration

Apply migrations 001 through 005, then migrations/postgresql/006_delegated_authority.sql. PostgreSQL deployments fail closed at startup if the delegation table is missing. SQLite development/test databases initialize the additive table automatically.
