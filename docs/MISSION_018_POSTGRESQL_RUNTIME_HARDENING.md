# Mission 018 — PostgreSQL Runtime Cutover and Concurrency Hardening

## Current implementation

This follow-up builds on the Mission 019 PostgreSQL adapter foundation and moves the Trust Gateway away from the deployment-wide advisory lock.

- All gateway domain persistence modules use the shared connect_gateway_db boundary.
- SQLite driver imports and direct SQLite connection calls are confined to gateway_database.py and offline SQLite operations. Domain modules use backend-neutral gateway exceptions.
- PostgreSQL BEGIN IMMEDIATE compatibility calls start a normal transaction. The adapter no longer acquires a deployment-wide advisory lock.
- Agent revocation, rotation, execution and tenant credential rotation lock the specific identity or tenant row they mutate.
- The signed-license agent cap uses a dedicated singleton registration guard row, and only takes that lock when license enforcement is enabled.
- Approval decisions use a conditional pending-to-final update and row-count check.
- Execution replay safety is backed by unique constraints on authorization ID and tenant/idempotency key.
- Audit appends lock the singleton audit_chain_state row before allocating the next sequence and hash.
- Anchor receipt persistence is idempotent per audit sequence; the external idempotency key is derived from stable checkpoint identity rather than the timestamp.
- /ready checks PostgreSQL reachability, all required gateway tables and columns, and the registration-guard seed row. Missing schema state fails readiness closed.
- Migration 003_agent_registration_guard.sql is applied by CI and the SQLite-to-PostgreSQL migration utility.

## Race and regression coverage

The PostgreSQL 16 integration workflow includes concurrent tests for:
- Approval decisions: one winner for a pending approval.
- Execution idempotency: no duplicate execution record or execution-start event.
- Agent revocation versus execution: the identity row lock defines the order.
- Licensed registration limit: concurrent registration cannot exceed the available signed-license slot.
- Anchor receipt persistence: one receipt row per sequence.
- Audit appends: multiple worker processes preserve contiguous sequence allocation and a valid hash chain.

The agent-identity, approval-hardening and execution-safety API workflows now start PostgreSQL 16, apply migrations, and exercise tenant credentials, agent identity, approval, execution, revocation and audit persistence against that database. SQLite audit and adapter regressions remain a separate CI job. A dedicated migration test verifies SQLite import, row-count parity, audit-chain preservation and sequence restoration.

## Remaining acceptance gates

This work does not certify production readiness. Still required:

1. Complete the repository-wide API/security suite against PostgreSQL 16, including all approval and execution hardening scenarios and any tests not yet ported to the live PostgreSQL job.
2. Add explicit lock timeout, transaction isolation and deadlock-retry policy; validate lock ordering under higher contention.
3. Run multi-replica API tests and load/soak/fault-injection tests against PostgreSQL.
4. Validate clean staging install, upgrade, backup, restore and rollback with an operator-controlled staging database.
5. Configure production TLS, least-privilege roles, connection pooling, backups/PITR, monitoring, secret rotation and independently operated audit anchoring.
6. Complete independent security review and customer acceptance before production claims.

**Status:** PostgreSQL runtime and targeted concurrency hardening implemented in draft PR #32. PostgreSQL 16 live integration, agent identity, approval hardening, execution safety, migration, SQLite regression, licensing, customer control-plane and production-operations workflows all passed on commit a9692fc. No production database was migrated and no deployment was changed.
