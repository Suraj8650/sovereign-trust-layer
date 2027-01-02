# STL Disaster Recovery and Restore Rehearsal

**Status:** Operational runbook draft. A written procedure is not proof that a restore has succeeded.

## Recovery objectives

- Preserve tenant isolation and authorization policy during recovery.
- Restore the PostgreSQL control plane, execution records, and audit ledger to a consistent point.
- Independently verify the hash chain and external checkpoint evidence before returning a restored environment to service.
- Never point staging or production traffic at an unverified restore.

RTO and RPO are not yet approved or measured. Do not publish numerical objectives until a timed rehearsal has produced evidence and management has accepted the targets.

## Backup and restore boundary

The managed PostgreSQL provider is the system of record for the hosted staging gateway. Use provider-native backup/PITR and isolated restore branches. Render's application container is replaceable; do not treat its local filesystem as durable database backup.

## Rehearsal procedure

1. Record the source environment, database/branch identifier, restore point, operator, UTC start time, and approved change ticket.
2. Confirm a recent provider-native backup/PITR point exists. Capture its provider reference without copying connection strings into the evidence record.
3. Create an isolated restore branch/database. Never overwrite the source database during a rehearsal.
4. Restrict network access to the restore environment. Use separate temporary credentials with least privilege.
5. Apply only the reviewed migrations required by the target commit. Record migration versions and checksums.
6. Run database integrity checks and verify required tables and indexes.
7. Run the authenticated audit-chain verification. Require a valid result; investigate any sequence, head, or hash mismatch.
8. Run scripts/audit_evidence_report.py with the anchor public key and remote anchor configuration available. Confirm local signature verification and remote verification where configured. Recheck OpenTimestamps proofs independently.
9. Run tenant-isolation, agent identity, approval, replay/idempotency, delegation, and execution-outbox tests against the isolated restore.
10. Confirm no execution in dispatching is automatically replayed. Expired dispatch leases must be quarantined as uncertain; only pre-dispatch leases may be safely returned to pending.
11. Capture test output, provider restore reference, migration checksums, audit head hash, anchor IDs, elapsed time, and any deviations.
12. Obtain independent reviewer sign-off. Keep the restore isolated until sign-off is recorded.
13. Delete the isolated restore only after evidence has been retained and the owner approves cleanup.

## Production recovery

A production restore or database cutover requires an explicit change approval, a verified backup, a named operator and reviewer, a customer-impact plan, and a rollback decision. Do not perform production cutover from this runbook without those approvals.

## Evidence record

For each rehearsal, record:
- Rehearsal ID and date/time (UTC)
- Source and isolated restore references
- Backup/PITR reference and restored timestamp
- Git commit and migration checksums
- Audit verification result, event count, and head hash
- External anchor IDs and signature/remote verification results
- OpenTimestamps verification state
- Tenant-isolation and authorization test results
- Measured RTO/RPO (only after measured)
- Deviations, corrective actions, operator, reviewer, and approvals

## Current limitations

- A successful provider backup or a green health endpoint is not a restore test.
- Independent anchor availability and public-key custody must be verified separately.
- No measured RTO/RPO is claimed.
- A restored database must not be promoted until the evidence above is complete.
