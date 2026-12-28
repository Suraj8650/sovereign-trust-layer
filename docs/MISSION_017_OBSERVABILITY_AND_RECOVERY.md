# Mission 017 — Observability and Recovery

## Delivered

- Gateway `/ready` checks local SQLite access and OPA health; `/health`
  remains a lightweight liveness endpoint.
- Customer control plane retains a readiness endpoint that checks OIDC
  configuration and PostgreSQL connectivity.
- Both services expose low-cardinality Prometheus metrics at `/metrics`.
- Metrics endpoints require a constant-time-checked Bearer token and return
  404 when no token is configured or a token is invalid.
- Request count and duration metrics use route templates, not customer IDs,
  agent IDs, email addresses or prompts.
- Operational counters cover action execution outcomes, usage metering
  failures, audit verification outcomes, usage reservations, billing webhook
  outcomes and support reads.
- Helm chart readiness probes use `/ready`; liveness probes use `/health`.
- Optional Prometheus Operator ServiceMonitors and alert rules are included.
- Alerts cover usage metering failures, audit-chain verification failures,
  invalid Stripe webhook signatures and elevated HTTP 5xx rates.
- Gateway SQLite backup script uses the online backup API, integrity checks
  and audit-chain verification.
- PostgreSQL backup script requires TLS, creates a custom-format dump, checks
  the archive and avoids putting database credentials in process arguments.
- Coordinated backup/restore runbook documents the two persistence domains and
  external trust-anchor reconciliation.

## Metrics configuration

Set the same high-entropy `METRICS_BEARER_TOKEN` in the gateway and control
plane Secrets. If using Prometheus Operator, create a Secret in the monitoring
namespace named by `monitoring.serviceMonitor.tokenSecretName`, with key
`token` containing the same value. Enable ServiceMonitor and PrometheusRule
only when the Prometheus Operator CRDs are installed.

Metrics contain no prompt content, credentials, organization IDs, agent IDs or
email addresses. Restrict scrape network access to the monitoring namespace.

## Recovery boundary

The gateway SQLite and customer PostgreSQL backups are individually consistent,
not an atomic distributed snapshot. SaaS recovery must coordinate both stores
and reconcile against the independent billing provider and external audit
anchor. Backup files must be encrypted and copied to a separate security
boundary; the scripts only create local backup artifacts.

No live Prometheus server, alert manager, backup storage, managed database or
restore drill was provisioned or performed in this mission.
