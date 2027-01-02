# PostgreSQL staging provider decision and status

## Runtime decision

The STL staging gateway uses a managed PostgreSQL database through the `GATEWAY_DATABASE_URL` environment variable. The exact connection string, username and password are secrets and must never be written into this document, GitHub, screenshots or chat.

The Render environment-variable audit confirms that `GATEWAY_DATABASE_URL` is present on the staging service. The merged staging smoke workflow verifies the hosted PostgreSQL runtime path, and the live PostgreSQL integration workflow exercises the full gateway API and concurrency cases against disposable PostgreSQL infrastructure.

The provider dashboard remains the source of truth for the exact project/branch, compute size, connection limits, retention and recovery configuration. Verify those details there before relying on any provider backup/PITR or RPO/RTO claim.

## Connection-string rules

Use separate roles and connection paths where the provider supports them:

1. **Migration/admin connection:** direct database endpoint, restricted to schema migration and administrative maintenance.
2. **Gateway runtime connection:** application role with least privilege, using the provider-supported pooled endpoint where appropriate.

Do not run schema migrations through a transaction pooler. Use TLS with certificate verification. Keep connection, statement and lock timeouts bounded. Do not introduce session-level state or session advisory locks into a transaction-pooled runtime path.

## Verified versus unverified

Verified:
- Staging Render has the `GATEWAY_DATABASE_URL` key configured (value not inspected or exposed).
- The hosted staging smoke workflow passed after the current staging release.
- The live PostgreSQL integration workflow passed full gateway API, two-process authorization/execution race, audit, MCP payload binding, restart recovery, and CI backup/isolated-restore rehearsal.

Not yet verified:
- Provider-specific PITR/backup retention and latest recoverable point for the actual staging database.
- A restore drill from an actual retained managed-provider backup into a separate isolated branch/database.
- Production-grade role separation, TLS settings and connection-pool limits from the provider configuration.
- Database failover and recovery under a real provider incident.

## Recovery gate

Before production or customer data:
1. Inspect the managed provider's backup/PITR settings for the staging database.
2. Record the actual retention window and latest recoverable point without copying connection strings.
3. Restore a retained point into a new isolated branch/database, never over production.
4. Point a disposable test service at the restored database.
5. Verify schema migrations, `/ready`, audit-chain verification and the PostgreSQL integration suite.
6. Record measured restore duration and the recoverable point before claiming RPO/RTO.

No production database cutover or paid infrastructure change is authorized by this document.
