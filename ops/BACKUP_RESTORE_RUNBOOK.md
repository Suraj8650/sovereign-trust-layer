# Backup and Restore Runbook

## Scope

The current product has two persistence domains:
- Gateway SQLite databases for tenant/agent identities, approvals, execution
  idempotency and the local audit chain.
- Customer control-plane PostgreSQL for organizations, memberships, invitations,
  support grants, gateway mappings, subscriptions, usage and billing events.

For a SaaS organization, both domains must be backed up and restored as a
coordinated system. The external trust-anchor provider and signing key custody
are separate dependencies.

## Backup

### Gateway SQLite

Run inside the gateway container or an environment with the same database
files and Python dependencies:

```bash
python ops/backup_gateway.py --backup-dir /secure/backups/gateway
```

The script:
- Uses SQLite's online backup API (not a raw live file copy).
- Performs a WAL checkpoint and SQLite integrity check.
- Verifies the hash-chained audit ledger before accepting the audit backup.
- Writes files with restrictive permissions and prints SHA-256 digests.

Set `APPROVAL_DB_PATH` and `AUDIT_DB_PATH` to the actual runtime paths.

### Customer control-plane PostgreSQL

Run from a trusted operations host with `pg_dump` and `pg_restore` installed:

```bash
python ops/backup_control_plane.py --backup-dir /secure/backups/control-plane
```

The script requires a PostgreSQL TLS mode of `require`, `verify-ca` or
`verify-full`. It passes credentials through the child process environment,
not command-line arguments, creates a custom-format dump, validates its
archive listing and prints a SHA-256 digest.

### Operational controls

- Store backups in a separate encrypted account/project with restricted access.
- Encrypt storage using the cloud/KMS provider and rotate access credentials.
- Apply retention, immutability/object-lock and deletion controls independently.
- Back up secrets and TLS material through the secret manager; these scripts do
  not export Kubernetes Secrets or private signing keys.
- Record backup time, database point-in-time, image versions and audit anchor
  sequence/head hash.
- Run scheduled restore drills. A successful backup command is not proof of
  recoverability.

For SaaS, quiesce customer writes or coordinate a maintenance window while
capturing the gateway and PostgreSQL snapshots. The scripts are individually
consistent but do not create a distributed atomic snapshot.

## Restore

### Gateway

1. Stop or isolate gateway traffic and prevent new action executions.
2. Preserve the current SQLite files before replacing anything.
3. Restore the matching approval and audit database files to the configured
   paths; preserve ownership for UID/GID 10001.
4. Start one gateway replica only.
5. Check `/health` and `/ready`.
6. Call the master-authenticated `/v1/audit/verify` endpoint and require
   `valid=true`.
7. Verify external trust-anchor receipts against the independent anchor
   provider. A valid local chain does not prove that the restored database is
   the latest state.

### Customer control plane

1. Restore PostgreSQL into an isolated target database first.
2. Validate schema/migration version and row counts.
3. For a controlled production cutover, restore with:

```bash
pg_restore --clean --if-exists --no-owner --no-acl \
  --dbname "$CONTROL_PLANE_DATABASE_URL" /secure/backups/control-plane.dump
```

4. Ensure the restored database has the matching organization, gateway tenant
   mapping, usage reservation/event and billing webhook state.
5. Restart the control-plane service and require `/ready`.
6. Verify OIDC login, organization access, gateway connectivity, usage reserve
   and release behavior, billing status and support-grant expiry/revocation.

### Coordinated SaaS recovery

Do not restore only one persistence domain without reconciliation:
- Restoring PostgreSQL without the matching gateway database may leave tenant
  mappings and gateway credentials inconsistent.
- Restoring gateway state without PostgreSQL may leave SaaS organizations,
  subscriptions and usage records inconsistent.
- Compare audit sequence/head hash with externally anchored checkpoints.
- Reconcile usage and billing events with the authoritative payment provider.
- Rotate credentials if the recovery point or secret integrity is uncertain.

Never restore a database directly over a running production instance.
