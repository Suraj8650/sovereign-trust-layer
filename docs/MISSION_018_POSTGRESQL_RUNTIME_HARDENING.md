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

The separate PostgreSQL multi-replica workflow starts two independent gateway containers against one PostgreSQL 16 database. It provisions a managed tenant, registers an agent, creates a tenant permission, and verifies: (a) approve/reject requests racing through different replicas produce exactly one winner and one conflict; (b) duplicate execution requests racing through different replicas produce one execution and one conflict, with a later retry replaying the completed result; (c) execution racing with agent revocation obeys the identity-row lock, and execution after revocation is rejected; and (d) the shared audit chain verifies. This complete cross-replica workflow passed on commit `dc7ff9207aa52b2912feaf62fa522f7a5c1556ff`. The recorded run output showed approval `[200, 409]`, duplicate execution `[200, 409]` followed by `replayed=true`, revocation race execution `401`, post-revocation execution `401`, and `audit_verified=true`.

The agent-identity, approval-hardening and execution-safety API workflows start PostgreSQL 16, apply migrations, and exercise tenant credentials, agent identity, approval, execution, revocation and audit persistence against that database. The live PostgreSQL workflow covers adapter behavior, schema readiness, audit integrity, runtime SQLite boundary and SQLite regression. A dedicated migration test verifies SQLite import, row-count parity, audit-chain preservation and sequence restoration.

## Verified CI on current code commit

Commit: `ca747cdaf8448983e3b9c33d5006d8db0afa2e52`

All 14 workflow runs completed successfully on this exact commit:
- Live PostgreSQL Adapter Integration — `52908632231` (SQLite regression, PostgreSQL migration and live PostgreSQL jobs).
- Audit Integrity and Resilience Tests — `52908632111`.
- Customer Control Plane Checks — `52908632299`.
- Self-Hosted License Verification Tests — `52908632199`.
- Approval Security Hardening Tests — `52908632163`.
- PostgreSQL Multi-Replica Race Tests — `52908632102`.
- Gateway Database Adapter Tests — `52908632133`.
- Gateway PostgreSQL Migration Tests — `52908632132`.
- Sovereign Trust Layer Security Tests — `52908632101`.
- CodeQL Security Analysis — `52908632271` (36/36 Python files and 15/15 GitHub Actions files scanned; SARIF uploaded successfully).
- External Trust Anchoring Tests — `52908632157`.
- Agent Identity Security Tests — `52908632098`.
- Action Execution Safety Tests — `52908632220`.
- Production Operations Foundation — `52908632130`.

The multi-replica workflow was expanded on this revision to execute an eight-request cross-replica write burst and test recovery after stopping and restarting one gateway replica. It passed, alongside approval race `[200, 409]`, idempotency race `[200, 409]` plus replay, revocation race and post-revocation rejection, and shared audit verification. The recovery step confirmed the surviving replica remained ready and the restarted replica returned to ready.

CodeQL successfully scanned the repository's Python and workflow code and uploaded its analysis. A successful scan is not a substitute for reviewing any resulting alerts; no claim of zero findings is made here.

The SQLite-only full-suite jobs skip PostgreSQL-only test classes when no live PostgreSQL URL is configured. Tests importing the app use isolated temporary SQLite database paths. The live PostgreSQL workflow runs PostgreSQL classes against PostgreSQL 16.


## Remaining acceptance gates

This work does not certify production readiness. Still required:

1. Add a narrowly scoped, bounded retry policy only for verified idempotent database transactions on PostgreSQL deadlock/serialization SQLSTATEs. Do not blindly retry non-idempotent external side effects.
2. Run sustained load/soak testing, production-scale contention tests and fault injection under representative customer traffic. The CI burst and replica stop/restart check are bounded smoke tests, not a capacity or resilience certification.
3. Validate clean PostgreSQL staging install, upgrade, backup, restore and rollback with an operator-controlled staging database. CI migration and control-plane backup/restore tests do not replace a gateway PostgreSQL customer-environment drill.
4. Configure production TLS, least-privilege PostgreSQL roles, connection pooling or a managed pooler, encrypted backups/PITR, monitoring, secret rotation and independently operated audit anchoring.
5. Review CodeQL findings, complete the remaining full-repository test review, obtain independent security/penetration testing and customer acceptance before production claims.
6. Complete external OIDC, invitation/SMTP, billing/webhook, DNS/TLS, deployment and operator-approval integrations using customer-controlled staging credentials.

**Status:** PostgreSQL runtime cutover, targeted row locking, configurable PostgreSQL session timeouts/isolation, PostgreSQL 16 API security workflows, SQLite regressions, and cross-replica approval/execution/revocation races have passed CI on the commits listed above. A fresh 14-workflow matrix passed on commit `ca747cdaf8448983e3b9c33d5006d8db0afa2e52`, including CodeQL, multi-replica burst and replica restart/recovery. Draft PR #32 remains unmerged. No production database was migrated and no production deployment was changed.
