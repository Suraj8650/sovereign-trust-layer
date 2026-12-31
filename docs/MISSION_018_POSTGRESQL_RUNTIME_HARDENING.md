# Mission 018 — PostgreSQL Runtime Cutover and Concurrency Hardening

## Current implementation

This follow-up builds on the Mission 019 PostgreSQL adapter foundation and moves the Trust Gateway away from the deployment-wide advisory lock.

- All gateway domain persistence modules use the shared `connect_gateway_db` boundary.
- SQLite driver imports and direct SQLite connection calls are confined to `gateway_database.py` and offline SQLite operations. Domain modules use backend-neutral gateway exceptions.
- PostgreSQL `BEGIN IMMEDIATE` compatibility calls start a normal transaction. The adapter no longer acquires a deployment-wide advisory lock.
- Agent revocation, rotation, execution and tenant credential rotation lock the specific identity or tenant row they mutate.
- The signed-license agent cap uses a dedicated singleton registration guard row, and only takes that lock when license enforcement is enabled.
- Approval decisions use a conditional pending-to-final update and row-count check.
- Execution replay safety is backed by unique constraints on authorization ID and tenant/idempotency key.
- Audit appends lock the singleton `audit_chain_state` row before allocating the next sequence and hash.
- Anchor receipt persistence is idempotent per audit sequence; the external idempotency key is derived from stable checkpoint identity rather than the timestamp.
- `/ready` checks PostgreSQL reachability, all required gateway tables and columns, and the registration-guard seed row. Missing schema state fails readiness closed.
- Authorization now loads active, tenant-scoped action permissions from PostgreSQL, while retaining only explicitly configured tenant-matched legacy environment permissions as a compatibility path. This closes the mismatch found during the two-replica test where newly created database permissions were not being supplied to OPA.
- PostgreSQL sessions now use validated, configurable lock, statement and idle-in-transaction timeouts: `GATEWAY_DB_LOCK_TIMEOUT_MS` (default 5000), `GATEWAY_DB_STATEMENT_TIMEOUT_MS` (default 30000), and `GATEWAY_DB_IDLE_TX_TIMEOUT_MS` (default 30000). Values are bounded to 0–3600000 ms; zero disables that timeout.
- Transaction isolation is explicitly initialized per connection using `GATEWAY_DB_TRANSACTION_ISOLATION` (default `READ COMMITTED`; allowed values: `READ COMMITTED`, `REPEATABLE READ`, `SERIALIZABLE`).
- Migration `003_agent_registration_guard.sql` is applied by CI and the SQLite-to-PostgreSQL migration utility.

## Race and regression coverage

The PostgreSQL 16 integration workflow includes concurrent tests for:
- Approval decisions: one winner for a pending approval.
- Execution idempotency: no duplicate execution record or execution-start event.
- Agent revocation versus execution: the identity row lock defines the order.
- Licensed registration limit: concurrent registration cannot exceed the available signed-license slot.
- Anchor receipt persistence: one receipt row per sequence.
- Audit appends: multiple worker processes preserve contiguous sequence allocation and a valid hash chain.

The separate PostgreSQL multi-replica workflow starts two independent gateway containers against one PostgreSQL 16 database. It provisions a managed tenant, registers an agent, creates a tenant permission, and verifies: (a) approve/reject requests racing through different replicas produce exactly one winner and one conflict; (b) duplicate execution requests racing through different replicas produce one execution and one conflict, with a later retry replaying the completed result; (c) execution racing with agent revocation obeys the identity-row lock, and execution after revocation is rejected; and (d) the shared audit chain verifies. This complete cross-replica workflow passed on commit `347e55262fceb04fb7722ac98eb3d6c35f27d8cb`.

The agent-identity, approval-hardening and execution-safety API workflows start PostgreSQL 16, apply migrations, and exercise tenant credentials, agent identity, approval, execution, revocation and audit persistence against that database. The live PostgreSQL workflow covers adapter behavior, schema readiness, audit integrity, runtime SQLite boundary and SQLite regression. A dedicated migration test verifies SQLite import, row-count parity, audit-chain preservation and sequence restoration.

## Verified CI on current code commit

Commit: `347e55262fceb04fb7722ac98eb3d6c35f27d8cb`

All of these latest workflow runs completed successfully:
- Live PostgreSQL Adapter Integration — run `52905683121` (11 live PostgreSQL adapter/API tests, audit integrity, schema readiness, migration and SQLite regression jobs).
- Agent Identity Security Tests — run `52905683056`.
- Approval Security Hardening Tests — run `52905683071`.
- Action Execution Safety Tests — run `52905683022`.
- PostgreSQL Multi-Replica Race Tests — run `52905683076`.

## Remaining acceptance gates

This work does not certify production readiness. Still required:

1. Add a narrowly scoped, bounded retry policy for verified idempotent database transactions on PostgreSQL deadlock/serialization SQLSTATEs. Do not blindly retry non-idempotent external side effects. Lock/statement/idle-transaction timeouts and explicit isolation selection are now implemented and tested.
2. Extend cross-replica race coverage to revocation-versus-execution and execution idempotency, then run load, soak and fault-injection tests.
3. Validate clean staging install, upgrade, backup, restore and rollback with an operator-controlled staging database.
4. Configure production TLS, least-privilege database roles, connection pooling, backups/PITR, monitoring, secret rotation and independently operated audit anchoring.
5. Complete the remaining full-repository test review, independent security review and customer acceptance before production claims.
6. Complete external OIDC, invitation/SMTP, billing/webhook, DNS/TLS, deployment and operator-approval integrations using customer-controlled staging credentials.

**Status:** PostgreSQL runtime cutover, targeted locking, PostgreSQL 16 API security workflows, SQLite regressions and the first two-replica approval race are verified in CI. Draft PR #32 remains unmerged. No production database was migrated and no production deployment was changed.
