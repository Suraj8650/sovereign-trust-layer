# Staging Readiness Status — 1 January 2027

This document records evidence for the staging gateway after the PostgreSQL concurrency and authorization hardening release. It is not a production-readiness certificate.

## Verified staging deployment

- Render service: `sovereign-staging-gateway-xv6n`
- Branch: `mission-021-render-staging-infrastructure`
- Live commit: `a48f4cab03d0c45beb91f7cf88923c67f48b2d04`
- Render deploy: `dep-dcrkd8uk1f9s73b9un80` — status `live`
- Region/plan/instances: Singapore / Free / one instance
- Render health-check path: `/ready`
- Runtime evidence after deployment: `GET /health` returned HTTP 200; `GET /ready` returned HTTP 200; OPA health endpoint became ready and its watchdog continued to report healthy.
- The staging service has `GATEWAY_DATABASE_URL` configured. The value is intentionally not recorded. The readiness implementation selects PostgreSQL when configured and checks PostgreSQL connectivity and required audit schema.
- Render auto-deploy is enabled for this staging branch. No production service or database was changed.

## Verified release test evidence

All listed workflows passed on the PR head commit `0569741c3a57a86ba0f0cd0880ec7dd98b152dbc`, which was merged unchanged into staging as `a48f4cab03d0c45beb91f7cf88923c67f48b2d04`.

- Live PostgreSQL Adapter Integration — run `53100048387`: passed. Includes PostgreSQL schema/transaction checks, full gateway API tests, canonical action digest and approval tamper resistance, MCP action flow against PostgreSQL, gateway restart recovery, and PostgreSQL backup plus isolated restore rehearsal.
- Dynamic Permission Enforcement Tests — run `53100048401`: passed.
- Customer Control Plane Checks — run `53100048386`: passed.
- MCP Email Sandbox Tests — run `53100048402`: passed. Uses a synthetic tenant and sandbox mailbox; no external email is sent.
- Agent Identity Security Tests — run `53100043660`: passed.

### Concurrency and authorization evidence

- Sixteen simultaneous PostgreSQL audit appends produced unique, contiguous sequence numbers and the chain verified afterward.
- Eight simultaneous approval decisions produced exactly one successful decision; the other requests received conflict responses.
- Concurrent tenant API requests verified owner visibility, cross-tenant non-disclosure, and cross-tenant revoke denial.
- Agent revocation racing with execution produced only valid serialized outcomes; all later execution attempts were denied.
- Permission revocation racing with execution produced only valid serialized outcomes; all later execution attempts were denied.
- Permission grants and revocations now use the shared transaction-scoped write lock and append metadata-only audit events. Resource identifiers are hashed in these permission audit records.
- Execution rechecks agent identity, current policy, and authorization expiry while holding the transaction lock. This is a correctness-first serialization design, not a throughput claim.

## Deployment, monitoring, backup and recovery boundaries

- Render is still a Free, single-instance staging service. It is not highly available and must not be scaled to multiple instances until multi-process/multi-instance database tests and operations validation are complete.
- The CI backup/restore rehearsal uses disposable PostgreSQL infrastructure. It proves the test workflow can back up and restore an isolated database; it does not prove that a scheduled backup or PITR retention is configured for the real Neon staging branch.
- A gateway process-restart recovery test passed against PostgreSQL. This is not a full Render-region outage or database disaster-recovery exercise.
- Render logs and CPU/memory metrics were inspected. No dedicated alert thresholds or external on-call alert route have been verified.
- The staging AI dependency is the bundled mock AI service. No model-powered external AI agent has completed a live end-to-end run against staging.
- The action executor remains simulation-only. Tests prove the gateway authorization boundary; they do not authorize real email, payments, file writes, or other external side effects.
- The current OpenTimestamps checkpoint has been submitted and persisted, but its status remains `pending_confirmation`. Bitcoin confirmation has not been established.
- No independent penetration test, external security certification, or legal compliance determination has been completed.

## Remaining gates before production or real customer data

1. Add and pass multi-process and multi-instance concurrency tests against the same PostgreSQL database; retain one Render instance until then.
2. Verify Neon staging backup/PITR retention and complete a restore drill from an actual recoverable staging backup into an isolated branch.
3. Configure and test alerting for readiness failures, repeated 5xx responses, database connection failures, CPU/memory saturation, and audit verification failures.
4. Complete rate limiting, abuse controls, request-size limits, connection/statement/lock timeouts, database least-privilege roles, and secret rotation procedures.
5. Connect a real model-powered agent using a securely configured provider credential and test a controlled, non-destructive tool. The gateway must remain the authorization boundary; the agent must never self-approve.
6. Keep external action adapters disabled until an outbox/idempotency design, human approval, revocation semantics, and failure recovery are independently reviewed.
7. Obtain an independent security assessment and resolve or document findings.
8. Complete customer identity, tenant administration, support-access controls, data-processing terms, incident response, and customer operations.
9. Validate signed release artifacts, upgrade, migration, and rollback procedures.

## Explicitly not complete

- Production-ready hosted SaaS or customer onboarding.
- Multi-region or high-availability deployment.
- Multi-process/multi-instance concurrency certification.
- Actual staging Neon backup/PITR verification and restore from a real retained backup.
- Live model-powered agent integration.
- Real-world external action execution.
- Independent external audit anchoring provider and Bitcoin confirmation for the current OTS checkpoint.
- Independent security certification or legal compliance certification.

## Release rule

Keep staging isolated from production. Do not onboard sensitive customer data or describe STL as production-ready until the applicable gates above have evidence attached to the release.
