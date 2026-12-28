# Mission 014 — Production Deployment and Operations Foundation

## Delivered

- Gateway `/ready` endpoint checks SQLite quick integrity, the hash-chained audit ledger, and OPA reachability. When license enforcement is enabled, an invalid, missing, not-yet-valid, or expired license also makes readiness fail.
- Control-plane `/ready` already checks OIDC configuration and PostgreSQL connectivity.
- Gateway and customer control-plane images run as distinct non-root users.
- Runtime containers use read-only root filesystems, bounded writable temporary filesystems, dropped Linux capabilities, no-new-privileges, process limits, and readiness healthchecks where configured.
- Docker build contexts exclude local environment files, private keys, database files, backups, tests and local artifacts.
- Gateway SQLite backup uses SQLite's online backup API, verifies SQLite integrity and the complete audit chain, and emits a SHA-256 manifest.
- Gateway restore verifies the manifest and audit chain before replacement, requires explicit `--force` for an existing target, and creates a pre-restore safety backup.
- PostgreSQL control-plane backup uses custom-format `pg_dump`, validates the archive listing and writes a SHA-256 sidecar.
- PostgreSQL restore verifies the checksum and archive before requiring an explicit destructive-restore environment confirmation.
- A dedicated self-hosted Compose deployment uses managed database-backed tenant credentials, disables legacy environment credentials, requires separate master/provisioning secrets, and mounts the signed license and public key as read-only Compose secrets.
- CI covers backup/restore behavior, compile checks, Compose configuration, and container image builds.

## Database reality — do not misrepresent this

The customer control plane uses PostgreSQL. The Trust Gateway still uses SQLite for tenant, agent, approval, authorization, and audit state. Mission 014 does **not** convert the gateway to PostgreSQL.

Consequences:
- Treat the current gateway as a single-instance deployment.
- Do not run multiple gateway replicas against the same SQLite file or shared network filesystem.
- Use a persistent local block volume with tested snapshots and the backup procedure below.
- A PostgreSQL gateway migration, transactional/concurrency review, migration tooling, and multi-replica tests remain separate release gates.
- SQLite backup/restore is a recovery foundation, not a substitute for high availability or a customer-specific database architecture.

## Self-hosted gateway deployment

The production Compose file is `deploy/gateway.production.compose.yml`. It intentionally has no demo API keys, mock AI service, or legacy credential fallback.

Required environment values:

- `AI_URL`: approved private AI inference endpoint reachable from the gateway container.
- `MASTER_ADMIN_KEY`: high-entropy administrative key from a secret manager.
- `GATEWAY_PROVISIONING_KEY`: separate high-entropy provisioning-service key; never reuse the master key.
- `LICENSE_FILE_SOURCE`: path to the signed license envelope on the host.
- `LICENSE_PUBLIC_KEY_FILE_SOURCE`: path to the Ed25519 public key PEM on the host.

Example (after provisioning these values securely in the host environment):

```sh
docker compose -f deploy/gateway.production.compose.yml config --quiet
docker compose -f deploy/gateway.production.compose.yml up --build -d
docker compose -f deploy/gateway.production.compose.yml ps
```

The gateway binds only to loopback port 8000. Put it behind a separately managed TLS reverse proxy or private ingress. Do not expose the raw gateway port to the public internet. Restrict access to the provisioning endpoint to the control-plane service network and use TLS for that connection. The compose file does not provision a certificate, firewall, identity provider, AI provider, or secrets manager.

The license and public-key files are mounted as Compose secrets. The administrative and provisioning keys are injected from the host environment; use a production secret manager or orchestrator secret integration, not a committed `.env` file. Protect the Docker daemon and host: container hardening does not protect against a privileged host or Docker administrator.

## Control-plane deployment

Use `control_plane/docker-compose.yml` for the separate customer account service and PostgreSQL database. It requires a production OIDC provider, browser OIDC client, verified SMTP delivery, and—when `DEPLOYMENT_MODE=saas`—Stripe configuration. The control-plane HTTP listener binds to loopback; terminate TLS at a managed ingress. Keep the PostgreSQL port private and do not publish it to the internet.

Use a long random database password. The current Compose connection string embeds the password in a PostgreSQL URL; use URL-safe generated credentials or a deployment secret integration that safely constructs the DSN. Do not put secrets in source control, images, logs, screenshots, or support tickets.

## Gateway SQLite backup and restore

Stop writes before restore. The backup command itself uses SQLite's online backup API and can run while the gateway is serving traffic:

```sh
python ops/gateway_sqlite_backup.py backup \
  --source /var/lib/trust/approvals.db \
  --destination /secure-backups/gateway-2027-01-01.sqlite3

python ops/gateway_sqlite_backup.py verify \
  --backup /secure-backups/gateway-2027-01-01.sqlite3

# Stop the gateway first. Existing targets require --force.
python ops/gateway_sqlite_backup.py restore \
  --backup /secure-backups/gateway-2027-01-01.sqlite3 \
  --target /var/lib/trust/approvals.db \
  --force
```

The restore operation writes a timestamped pre-restore safety copy when the target exists. Ensure the gateway is stopped and no SQLite WAL/journal sidecars are being used before replacing the database. Verify the restored database and audit chain, then start the service and check `/ready`, `/v1/audit/verify`, and a controlled authorization test.

Backups contain customer credentials (hashed), approvals, audit metadata, and organization mappings. Encrypt backups before off-host transfer and at rest, restrict access, define retention, and test restoration in an isolated environment. SHA-256 detects accidental or unauthorized backup-file changes only when the manifest is protected separately; it does not encrypt the data or provide independent tamper-proof storage.

## PostgreSQL control-plane backup and restore

Set `CONTROL_PLANE_DATABASE_URL` from a secret manager. Back up to a protected path:

```sh
CONTROL_PLANE_DATABASE_URL='postgresql://...' \
  sh ops/backup_control_plane.sh /secure-backups/control-plane-2027-01-01.dump
```

Restore only into a deliberately selected restore target. First stop application writes and verify the target identity. The restore script refuses to run unless the explicit confirmation is present:

```sh
CONTROL_PLANE_DATABASE_URL='postgresql://restore-target/sovereign_control' \
ALLOW_DESTRUCTIVE_RESTORE=YES \
  sh ops/restore_control_plane.sh /secure-backups/control-plane-2027-01-01.dump
```

The PostgreSQL restore uses `pg_restore --clean --if-exists` and can replace objects in the configured target database. Never point it at a production database unless that destructive operation is explicitly approved. Prefer restoring into a new empty database, validating migrations and application behavior, then performing a separately planned cutover. Keep the checksum manifest protected separately from the archive.

## Readiness and monitoring

- `GET /health` is a liveness endpoint; it does not prove dependencies are ready.
- `GET /ready` is the gateway readiness endpoint. A non-200 response means do not route new traffic to that instance.
- `GET /ready` on the customer control plane checks required OIDC configuration and PostgreSQL connectivity.
- Monitor container restarts, readiness failures, disk capacity, SQLite busy/locked errors, PostgreSQL availability, OPA availability, backup age, backup verification failures, audit-chain verification, license expiry, and external anchor failures.
- Alert on missing backups and failed restore drills. A successful backup command alone does not prove recoverability.

## Required release gates still outstanding

This mission does not certify production readiness. Before sensitive customer or autonomous workloads:

1. Move gateway state from SQLite to a supported production PostgreSQL design; review transaction isolation, uniqueness constraints, audit ordering, migrations and concurrent authorization/execute/revocation races.
2. Perform a real deployment with the customer's chosen cloud/on-premises infrastructure, TLS ingress, firewall rules, DNS, secret manager, persistent storage and access controls.
3. Complete encrypted off-host backups, retention, recovery-point/recovery-time objectives, and witnessed restore drills.
4. Configure real OIDC, SMTP, AI inference, external immutable audit anchoring and (for SaaS) Stripe providers; validate provider key custody and rotation.
5. Add operational metrics/tracing, alert routing, log retention/redaction, vulnerability scanning, SBOM signing/provenance and tested rollback.
6. Run independent penetration testing, threat-model review, privacy/legal review and customer acceptance testing.
7. Verify deployment-specific controls and disaster recovery before making compliance, certification, or production-safety claims.

Status: engineering foundation and automated checks only. No cloud account, production secrets, provider credentials, public deployment, backup destination, or real restore drill is configured by this repository change.
