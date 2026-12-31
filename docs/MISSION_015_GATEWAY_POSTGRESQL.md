# Mission 015 — Gateway PostgreSQL Migration Foundation

## What this mission implements

- A PostgreSQL 16-compatible schema for the gateway's complete persistent state:
  tenant and credential records, action permissions, agent identities and lifecycle events, approvals, authorization records, execution/idempotency records, the hash-chained audit ledger, and external anchor receipts.
- A one-time SQLite-to-PostgreSQL migration utility.
- A consistent SQLite snapshot created with SQLite's online backup API; the original database is never modified.
- Source preflight: SQLite quick integrity check, required table/column validation, and full audit-chain verification.
- Target safety: requires a PostgreSQL URL, refuses non-empty application tables, and does not merge into existing application state.
- One PostgreSQL transaction for schema creation, data import, sequence restoration, row-count parity, and post-import audit-chain verification. Any error rolls back the target transaction.
- Preserves identity primary keys and resets PostgreSQL identity sequences after explicit ID import.
- A PostgreSQL 16 CI service that runs the migration integration test, verifies tenant and audit data, and checks that a second import is refused.

## Important: this is a migration foundation, not a live runtime cutover

The current gateway runtime still opens SQLite connections in `tenant_control_plane.py`, `agent_identity.py`, `action_authorization.py`, and `audit_integrity.py`. Mission 015 does **not** yet switch API traffic to PostgreSQL. The new schema and importer establish a verified data migration path; they do not by themselves provide PostgreSQL runtime support or high availability.

Do not set a production gateway's database URL expecting this branch to switch databases. No such runtime switch is implemented in this phase.

## One-time migration procedure

1. Provision a dedicated PostgreSQL database and a least-privilege migration role. Restrict network access to the migration host and gateway service network.
2. Schedule a maintenance window. Stop all gateway writes and disable background workers or other processes that mutate the gateway database.
3. Take an independent encrypted backup of the SQLite database and verify its recovery procedure.
4. Run the importer from the repository root with a protected PostgreSQL URL:

```sh
python -m pip install -r requirements.txt
GATEWAY_DATABASE_URL='postgresql://migration-role:REDACTED@db.internal:5432/trust_gateway' \
  python ops/migrate_gateway_sqlite_to_postgres.py \
  --source /var/lib/trust/approvals.db
```

5. Keep the output report. It contains table row counts and the verified audit head, not credentials or row contents.
6. Independently verify the imported counts, audit head, representative tenants, credential hashes, agent statuses, pending approvals, authorization expiry timestamps, execution idempotency records and anchor receipts.
7. Do not delete or repurpose the SQLite source. Preserve it read-only until the later runtime cutover and rollback window are formally complete.

The importer refuses a populated target. For a retry after a failed run, inspect the PostgreSQL transaction outcome and use a newly provisioned empty target database rather than manually deleting unknown state.

## Runtime conversion gates — required before cutover

The next implementation phase must replace SQLite-specific connection and transaction assumptions across every gateway persistence module:

- A single database abstraction and connection lifecycle for tenant auth, agent identity, approval, authorization, execution and audit code.
- PostgreSQL row mapping compatible with existing API response code.
- Replace SQLite `BEGIN IMMEDIATE` serialization with explicit PostgreSQL row locks and well-defined transaction boundaries.
- Agent registration must lock the license/agent-count serialization point so concurrent registrations cannot exceed the entitlement.
- Execution reservation must lock the authorization and agent identity rows in a consistent order. Recheck revocation and authorization expiry inside the same transaction that reserves the idempotency key.
- Approval decisions must use conditional updates and check row counts; only one approver decision may win.
- Audit event sequence allocation must be serialized transactionally (for example, lock the single audit-chain-state row with `SELECT ... FOR UPDATE` before calculating the next sequence and hash). A PostgreSQL sequence alone is not sufficient because hash-chain order and head state must commit atomically.
- External anchor receipt persistence must preserve unique sequence constraints and transactionality.
- Replace SQLite PRAGMA/schema migration logic with versioned PostgreSQL migrations. Do not use ad-hoc DDL at application import time.
- Replace SQLite exception handling with driver-neutral database error handling without swallowing programming or validation errors.
- Add concurrency tests against real PostgreSQL for simultaneous approval decisions, duplicate idempotency keys, agent revocation racing with execution, registration limits, audit appends and anchor receipt insertion.

## High availability gates

PostgreSQL makes multi-instance operation possible; it does not automatically make it safe. Before enabling more than one gateway replica:

1. Complete and test the PostgreSQL runtime adapter and all concurrency invariants above.
2. Run two or more gateway replicas against the same PostgreSQL database and OPA service in CI.
3. Verify readiness checks query PostgreSQL and fail closed when PostgreSQL is unavailable.
4. Add connection pooling limits, statement/lock timeouts, TLS database connections, and least-privilege database roles.
5. Add migration job serialization so only one schema migration runs during a deployment.
6. Define backup/PITR, WAL archiving, tested failover, recovery point/time objectives, and restore drills.
7. Confirm external audit checkpoints are independently anchored and recovery procedures can reconcile the local ledger after a database restore.
8. Run load, soak, fault-injection and independent security testing before production claims.

## Data and security notes

- The migration copies credential hashes, not raw tenant, approver, or agent credentials.
- Audit payloads are copied byte-for-byte as stored; the importer recalculates every event hash and verifies the stored chain head after import.
- The PostgreSQL schema retains the existing text timestamp representation to avoid silently changing timestamp formatting during this data migration.
- No customer data is uploaded by CI. CI uses synthetic fixtures and an ephemeral PostgreSQL 16 service.
- The migration tool does not configure TLS, cloud networking, backups, replicas, failover, monitoring or production credentials.

Status: PostgreSQL schema, verified migration tooling, runtime adapter, targeted concurrency controls and focused PostgreSQL 16 CI are now implemented in follow-on Missions 016/018/019. The gateway can select PostgreSQL at runtime with GATEWAY_DATABASE_URL after migrations 001, 002 and 003 are applied. Production cutover, repository-wide PostgreSQL suite completion, multi-replica validation and independent security review remain release gates.
