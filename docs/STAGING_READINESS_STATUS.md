# Staging Readiness Status — 1 January 2027

This document records verified staging evidence after the PostgreSQL concurrency and model-agent adapter work. It is not a production-readiness certificate.

## Verified staging deployment

- Render service: `sovereign-staging-gateway-xv6n`
- Branch: `mission-021-render-staging-infrastructure`
- Live commit: `f01b0be9654b82838f23255c253d140c307d85f4`
- Render deploy: `dep-dcrkhsqfngtc73eb5fs0` — status `live`
- Region/plan/instances: Singapore / Free / one instance
- Render health-check path: `/ready`
- Runtime evidence after deployment: `GET /health` returned HTTP 200; `GET /ready` returned HTTP 200 on the new instance; OPA reported ready and its watchdog continued to report healthy.
- The staging service has `GATEWAY_DATABASE_URL` configured. The value is intentionally not recorded. Readiness selects PostgreSQL when configured and checks PostgreSQL connectivity and required audit schema.
- Render auto-deploy is enabled for this staging branch. No production service or database was changed.

## Verified release test evidence

- Live PostgreSQL Adapter Integration — run `53101162934`: passed. Includes PostgreSQL schema/transaction checks, audit append/verification/tamper detection, OTS helper checks, fail-closed runtime guard, full gateway API, canonical action digest and approval tamper resistance, MCP action flow against PostgreSQL, gateway restart recovery, and PostgreSQL backup plus isolated restore rehearsal.
- MCP Email Sandbox Tests — run `53101162994`: passed. Includes constrained model-agent contract tests and a disposable gateway/OPA end-to-end allow, deny, approval, replay, and revocation flow. The mailbox is synthetic; no external email is sent.
- Multi-process audit serialization test — run `53100896274`: passed as part of the live PostgreSQL integration workflow on PR #49.
- The PostgreSQL concurrency/authorization tests from PR #46 also passed: tenant isolation, agent revocation versus execution, permission revocation versus execution, and audit-chain verification after permission changes.

### Concurrency and authorization evidence

- Sixteen simultaneous PostgreSQL audit appends produced unique, contiguous sequence numbers and the chain verified afterward.
- Twelve additional audit appends from four independent spawned worker processes produced unique, contiguous sequence numbers and the final chain verified.
- Eight simultaneous approval decisions produced exactly one successful decision; the other requests received conflict responses.
- Concurrent tenant API requests verified owner visibility, cross-tenant non-disclosure, and cross-tenant revoke denial.
- Agent revocation racing with execution produced only valid serialized outcomes; all later execution attempts were denied.
- Permission revocation racing with execution produced only valid serialized outcomes; all later execution attempts were denied.
- Permission grants and revocations use the shared transaction-scoped write lock and append metadata-only audit events. Resource identifiers are hashed in these permission audit records.
- Execution rechecks agent identity, current policy, and authorization expiry while holding the transaction lock. This is a correctness-first serialization design, not a throughput claim.

## Model-agent integration status

- A constrained OpenAI-compatible model-agent adapter is available at `examples/model-agent/agent.py`.
- Contract tests verify strict proposal validation, synthetic `.test` recipient restriction, HTTPS for external model-provider endpoints, gateway authorization, no self-approval, and simulation-only execution.
- The adapter has not completed a live model-provider run. The staging service still starts the bundled mock AI service, and a provider API key must be configured securely before a live LLM-to-STL run can be performed.
- The action executor remains simulation-only. No real email, payment, file write, or other external side effect is enabled.

## Deployment, monitoring, backup and recovery boundaries

- Render is still a Free, single-instance staging service. It is not highly available and must not be scaled to multiple instances until multi-instance gateway tests and operations validation are complete.
- Multi-process audit append serialization is tested. Multi-process approval, permission revocation, and action-execution races have not yet been exercised across independent gateway processes.
- The CI backup/restore rehearsal uses disposable PostgreSQL infrastructure. It does not prove that a scheduled backup or PITR retention is configured for the real Neon staging branch.
- A gateway process-restart recovery test passed against PostgreSQL. This is not a full Render-region outage or database disaster-recovery exercise.
- Render logs and CPU/memory metrics were inspected. No dedicated alert thresholds or external on-call alert route have been verified.
- The current OpenTimestamps checkpoint has been submitted and persisted, but its status remains `pending_confirmation`. Bitcoin confirmation has not been established.
- No independent penetration test, external security certification, or legal compliance determination has been completed.

## Remaining gates before production or real customer data

1. Add multi-process approval, permission-revocation, and execution-race tests; add multi-instance gateway tests before scaling beyond one Render instance.
2. Verify Neon staging backup/PITR retention and complete a restore drill from an actual recoverable staging backup into an isolated branch.
3. Configure and test alerting for readiness failures, repeated 5xx responses, database connection failures, CPU/memory saturation, and audit verification failures.
4. Complete rate limiting, abuse controls, request-size limits, connection/statement/lock timeouts, database least-privilege roles, and secret rotation procedures.
5. Configure a real model-provider credential securely and run the model-agent adapter end to end against staging. Keep the gateway as the authorization boundary; the agent must never self-approve.
6. Keep external action adapters disabled until an outbox/idempotency design, human approval, revocation semantics, and failure recovery are independently reviewed.
7. Obtain an independent security assessment and resolve or document findings.
8. Complete customer identity, tenant administration, support-access controls, data-processing terms, incident response, and customer operations.
9. Validate signed release artifacts, upgrade, migration, and rollback procedures.

## Explicitly not complete

- Production-ready hosted SaaS or customer onboarding.
- Multi-region or high-availability deployment.
- Multi-process authorization/approval/action-execution certification.
- Multi-instance gateway certification.
- Actual staging Neon backup/PITR verification and restore from a real retained backup.
- Live model-provider integration run.
- Real-world external action execution.
- Independent external audit anchoring provider and Bitcoin confirmation for the current OTS checkpoint.
- Independent security certification or legal compliance certification.

## Release rule

Keep staging isolated from production. Do not onboard sensitive customer data or describe STL as production-ready until the applicable gates above have evidence attached to the release.
