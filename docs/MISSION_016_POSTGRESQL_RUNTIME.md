# Mission 016 — PostgreSQL Runtime Conversion

## Scope and current status

Mission 016 introduced the shared gateway database boundary. Mission 018 and Mission 019 extended it into the gateway domain modules and live PostgreSQL integration.

Implemented:
- gateway_database.py selects PostgreSQL when GATEWAY_DATABASE_URL is configured and otherwise retains SQLite for local development/regression.
- PostgreSQL connections use bounded connect timeouts and a stable application name.
- The row/cursor compatibility layer preserves named and positional row access and translates qmark placeholders.
- Legacy BEGIN IMMEDIATE compatibility calls map to normal PostgreSQL transactions. There is no deployment-wide PostgreSQL advisory lock.
- Domain modules use backend-neutral gateway database errors and the shared connection boundary; SQLite driver imports and direct SQLite connections remain confined to the adapter and offline SQLite operations.
- Targeted row locks protect agent revocation/rotation versus execution, tenant credential rotation, licensed agent registration and existing organization links.
- Approval decisions use conditional updates; execution idempotency uses unique constraints; audit append locks the audit-chain state row; anchor receipts are unique and idempotent per sequence.
- PostgreSQL readiness checks required tables, required columns and the seeded registration guard row. Missing schema state fails readiness closed.
- Migration 003 adds the agent registration guard row and is included in the verified SQLite-to-PostgreSQL migration utility.

## Required deployment preconditions

Before selecting PostgreSQL, operators must apply the reviewed migrations in order:
1. migrations/postgresql/001_gateway_schema.sql
2. migrations/postgresql/002_audit_append_only.sql
3. migrations/postgresql/003_agent_registration_guard.sql

Complete the verified SQLite importer where existing data must be preserved. The gateway must not silently create or mutate a production schema at startup. Set GATEWAY_DATABASE_URL only after the target schema and data are verified. Use TLS verification and a least-privilege database role in deployed environments; do not commit connection strings.

## Validation evidence

The PostgreSQL 16 CI path now runs:
- Live gateway API integration, including approval-decision races, execution idempotency races, agent revoke-versus-execute races, licensed registration-limit races and concurrent anchor receipt saves.
- Multi-process audit append and hash-chain verification.
- PostgreSQL required-column and fail-closed readiness contract tests.
- A separate SQLite adapter/audit regression job.
- An isolated SQLite-to-PostgreSQL migration test.

The agent-identity API security workflow also starts PostgreSQL 16, applies the three migrations and exercises tenant provisioning, managed credentials, agent registration, tenant isolation, rotation, revocation and rejection of execution using revoked credentials.

## Remaining phases

1. Complete the repository-wide API/security suite against PostgreSQL 16, including all approval/execution scenarios and tests not yet ported to the live PostgreSQL job.
2. Define and test transaction isolation, lock timeout, deadlock retry and connection-pool limits.
3. Run multi-replica tests against one PostgreSQL database and OPA service.
4. Add staging install/upgrade/backup/restore/rollback drills, production TLS and least-privilege roles, PITR, monitoring and secret rotation.
5. Complete independent security review, load/soak/fault-injection testing and customer acceptance before production claims.

## Validation boundary

Focused PostgreSQL 16 live integration, agent identity, approval, execution, migration, SQLite regression, licensing, customer control-plane and production-operations CI workflows passed on commit a9692fc. PostgreSQL runtime support is implemented, but production cutover, multi-replica/HA and production readiness are not certified.
