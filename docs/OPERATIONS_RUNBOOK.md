# STL Staging Operations Runbook

This runbook applies only to the staging gateway:

- Render service: `sovereign-staging-gateway-xv6n`
- Staging URL: `https://sovereign-staging-gateway-xv6n.onrender.com`
- Render platform health-check path: `/health`
- Dependency-readiness endpoint: `/ready`
- Branch: `mission-021-render-staging-infrastructure`
- Database: Neon staging branch `sovereign-staging`

Never point these procedures at the Neon `production` branch or a production Render service.

## 1. Routine health checks

Check both endpoints:

- `GET /health` — process liveness; this is the health-check path configured in `render.yaml` for Render.
- `GET /ready` — bounded dependency readiness, including the configured database/audit schema and OPA.

A healthy staging release should show HTTP 200 from both. Render's platform health check uses `/health`; operator and CI checks use `/ready` to confirm dependencies.

In Render logs, confirm:
- bundled OPA starts and its health endpoint becomes ready;
- the gateway starts on the configured Render port;
- `GET /ready` returns HTTP 200;
- no repeated database connection, migration, or OPA errors appear.

A 200 from `/health` alone is not sufficient evidence that PostgreSQL and OPA are ready.

## 2. Deployment and rollback

1. Confirm the target commit is on `mission-021-render-staging-infrastructure`.
2. Confirm the required GitHub workflows pass before merging.
3. Merge only reviewed changes; Render auto-deploys this staging branch.
4. Follow the Render deploy until its status is `live`.
5. Verify `/health` and `/ready` return HTTP 200 and inspect startup logs.
6. Run the staging smoke suite and verify the audit chain.

If a staging deploy fails:
- inspect build and runtime logs before retrying;
- do not change production or the production database;
- use Render's previous known-good staging deploy for rollback only after checking database compatibility;
- do not assume an application rollback reverses database migrations.

## 3. Database backup and restore

The CI pipeline currently rehearses PostgreSQL backup and isolated restore using disposable test infrastructure. It does not establish that the actual Neon staging branch has a configured backup/PITR retention policy.

Before any staging schema migration or release that changes stored data:

1. Open the Neon project and select the `sovereign-staging` branch.
2. Verify the currently available backup/PITR retention window and the latest recoverable point. Record the timestamp in the release evidence without recording connection strings.
3. If the provider plan supports it, create or identify a recoverable point before the change.
4. Perform any restore rehearsal into a separate isolated branch/database, never over `production`.
5. Point only a disposable test service at the restored branch and verify schema migrations, `/ready`, audit-chain verification, and the PostgreSQL integration suite.
6. Record measured restore duration and the actual recoverable point before declaring an RPO/RTO.

Do not claim scheduled backups, PITR coverage, or a successful real staging restore until these steps have been completed against the actual Neon staging branch.

## 4. Incident response

If `/ready` fails or the service returns repeated 5xx responses:

1. Check Render deploy status and the most recent application logs.
2. Determine whether the failure is in the gateway, OPA, or PostgreSQL readiness path.
3. Preserve the existing staging database and audit records; do not reset or recreate the database as a troubleshooting shortcut.
4. If OPA or PostgreSQL is unavailable, keep the gateway fail-closed. Do not bypass policy checks to restore availability.
5. Roll back the staging application only if the prior release is compatible with the current schema.
6. After recovery, verify `/ready`, `/health`, the audit chain, and the full staging smoke tests.

## 5. Audit and trust anchoring

- Verify the audit chain through the authenticated `GET /v1/audit/verify` endpoint.
- Do not treat successful OpenTimestamps calendar submission as Bitcoin confirmation.
- Only report an anchor as Bitcoin-verified after the local verifier returns its explicit success attestation and the stored proof matches the checkpoint hash.
- Permission grants and revocations are audit events. Permission audit payloads store a hash of the resource identifier, not the raw resource.

## 6. Secrets and credentials

- Never put tenant API keys, approver keys, master keys, database URLs, or model-provider API keys in source control, issues, logs, or chat.
- Use the Render secret/environment-variable interface or an approved secret manager for staging credentials.
- Rotate credentials through the supported tenant credential lifecycle and verify that old credentials stop working.
- Emergency revocation must be followed by an execution-denial test.
- Keep legacy environment credentials disabled for production deployments.

## 7. Monitoring limits

Render application logs and CPU/memory metrics have been inspected for staging. Dedicated alert thresholds, external alert routing, and on-call escalation are not yet verified. Configure and test these before any customer-facing production service.

## 8. AI agent and external tools

A constrained OpenAI-compatible adapter is available at `examples/model-agent/agent.py`. It accepts only synthetic `.test` recipients, routes every proposal through STL authorization, stops for human approval, and rejects non-HTTPS external model-provider endpoints. Its contract tests run in the MCP sandbox workflow.

A hosted model-provider staging smoke has passed using a temporary synthetic agent and a real HTTPS model-provider request through STL authorization. The test was simulation-only, restricted to a synthetic `.test` identity, and created no external side effect. This is staging evidence, not proof of production readiness.

The staging gateway itself still starts the bundled mock AI service. The action executor remains simulation-only. The MCP email demo uses a synthetic sandbox mailbox and sends no real email. Do not connect real email, payment, file-write, or other irreversible tools until a live model-powered agent has been tested through the gateway and the external-action outbox, approval, idempotency, revocation, and recovery semantics have passed independent review.
