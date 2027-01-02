# Mission 016 — PostgreSQL Runtime Conversion

## Current implementation status

The staged PostgreSQL runtime integration is implemented and exercised by the live PostgreSQL CI workflow. The gateway selects PostgreSQL when `GATEWAY_DATABASE_URL` is configured and retains SQLite for local development/legacy compatibility.

Implemented:
- Shared backend-neutral gateway database connection primitives.
- PostgreSQL connections with bounded connect timeouts and a stable application name.
- Row/cursor compatibility and safe qmark-placeholder translation for existing gateway call sites.
- Transaction-scoped PostgreSQL advisory locking for legacy `BEGIN IMMEDIATE` critical sections.
- PostgreSQL-aware readiness and storage checks.
- Reviewed PostgreSQL schema and migration tooling.
- Gateway API integration against a real PostgreSQL service in CI.
- Two independent PostgreSQL-backed gateway processes sharing one database in CI.
- Multi-instance authorization/execution race tests, canonical action digest and approval tamper-resistance tests, payload-bound MCP action tests, restart recovery, and backup/isolated-restore rehearsal.

The current staging Render service has `GATEWAY_DATABASE_URL` configured. The secret value is not stored in this document. See [Staging Readiness Status](STAGING_READINESS_STATUS.md) for the current deployment and run evidence.

## Concurrency design and limitations

The current adapter uses a transaction-scoped global advisory write lock as a correctness-first bridge for legacy critical sections. This serializes more writes than a final high-throughput design should. CI proves the tested authorization and execution invariants across independent gateway processes; it does not establish throughput, latency under production load, or multi-region behavior.

Before scaling or production use, continue to validate:
- consistent lock ordering across authorization, approval, execution, identity and permission changes;
- bounded connection pools and explicit statement/lock timeouts;
- least-privilege database roles and verified TLS settings;
- migration serialization and schema compatibility;
- backup/PITR, failover and recovery under realistic failure injection;
- load, soak and contention behavior with production-like traffic.

## Deployment preconditions

Operators must apply the reviewed PostgreSQL schema and use the migration tooling before connecting a gateway to a new database. Use a separate migration role and least-privilege runtime role. Keep the connection string in the deployment secret manager; never commit or disclose it. Use a verified TLS connection and the provider's supported pooling mode. Schema migrations must use the direct/admin connection, not a transaction pooler.

## Validation boundary

The current CI workflow uses a disposable PostgreSQL service and verifies the gateway runtime path end to end. The hosted staging smoke workflow also checks that the deployed service uses PostgreSQL and serves OpenAPI/readiness successfully.

These results do not prove:
- actual managed-provider PITR retention or restore from a real retained backup;
- production database role/TLS configuration unless separately inspected;
- high availability or multi-region failover;
- production throughput or a production SLA;
- independent security certification.

Keep Render staging at one instance until operational database, alerting, recovery and performance gates are met.
