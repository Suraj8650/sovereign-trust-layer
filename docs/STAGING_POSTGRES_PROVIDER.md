# Zero-cost PostgreSQL staging provider decision

Date: 31 December 2026

## Recommendation: Neon Free for the first staging database

Use a dedicated Neon project for Sovereign—not the Awaaz database and not the Render database belonging to another project.

Why Neon is the preferred first choice:
- Free plan with 100 compute-hours per month and 1 GB storage (verify current quotas in the Neon console before relying on them).
- Managed PgBouncer pooler is available on every Neon database.
- Pooled endpoint accepts many client connections and reuses a smaller number of server connections.
- Compute scales to zero when idle, which is useful for low-traffic staging but means the first request after idle can incur a wake-up delay.
- Pooled connection strings use the `-pooler` hostname suffix.

Official references:
- Free plan: https://neon.com/pricing
- Connection pooling: https://neon.com/docs/connect/connection-pooling
- Direct vs pooled connection: https://neon.com/docs/connect/choose-connection

## Connection-string rule

Use two separate connection strings and credentials where possible:

1. **Migration/admin connection:** direct Neon endpoint (no `-pooler` suffix), restricted to migration operations. Apply the reviewed SQL migrations using this endpoint.
2. **Gateway runtime connection:** pooled Neon endpoint (hostname includes `-pooler`), supplied to Render as `GATEWAY_DATABASE_URL`. Use a least-privilege application role with only the permissions needed by the gateway.

Neon's PgBouncer operates in transaction mode. The current gateway adapter uses transaction-scoped advisory locks (`pg_advisory_xact_lock`), not session-level advisory locks. Keep all transaction-scoped locks and row locks inside explicit transactions. Do not add session-level `SET`, `LISTEN/NOTIFY`, temp-table dependencies, or session-level advisory locks to the pooled runtime path.

Do not run schema migrations through the transaction pooler. Use the direct connection for migrations and administrative maintenance.

## Alternative: Aiven Free PostgreSQL

Aiven is a valid fallback if Neon free compute-hour limits are too restrictive. Its free PostgreSQL service offers a small single-node database and a 20-connection limit; it does not provide a managed connection pooler on the free tier. Keep application-side concurrency low and test connection exhaustion before any pilot.

Official reference: https://aiven.io/free-postgresql-database

## Provisioning and cutover gates

The provider account must be created by the account owner. Never commit connection strings, passwords, or API keys. Once the project is created:

1. Create a dedicated Sovereign project/database and a migration role.
2. Create a separate least-privilege gateway runtime role.
3. Copy the direct connection string to a secure migration environment only.
4. Apply `migrations/postgresql/001_gateway_schema.sql` and `002_audit_append_only.sql` with the direct connection.
5. Run the full PostgreSQL adapter and gateway API integration workflows against a disposable/staging database.
6. Configure Render `GATEWAY_DATABASE_URL` with the pooled connection string through the secure Render environment settings. Never paste the value into GitHub, an issue, a PR, or chat.
7. Verify `/ready`, audit-chain verification, backup/restore, role grants, TLS, connection saturation, and recovery before any customer data is allowed.

## Current status

No dedicated persistent PostgreSQL project has been provisioned yet. The connected Render gateway currently has no `GATEWAY_DATABASE_URL` variable. The CI PostgreSQL service is ephemeral and is used only for automated integration tests; it is not a persistent staging database.

Do not perform the production cutover until the provider account, database credentials, roles and migration rehearsal exist.
