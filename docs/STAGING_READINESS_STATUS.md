# Staging Readiness Status — 1 January 2027

This document records the verified state of the staging gateway. It is not a production-readiness certificate.

## Verified staging state

- Render service: `sovereign-staging-gateway-xv6n`
- Branch: `mission-021-render-staging-infrastructure`
- Live commit: `bf902f36826b224096d8f51001256b1d2c499628`
- Render deploy: `dep-dcrjqqmc6qcc73a9vv0g` — status `live`
- Render health-check path: `/ready`
- Runtime log evidence: repeated `GET /health` responses with HTTP 200 and repeated `GET /ready` responses with HTTP 200.
- Render environment contains the key `GATEWAY_DATABASE_URL`; values are intentionally not recorded here.
- The readiness implementation selects PostgreSQL when that key is configured and checks the required PostgreSQL audit tables. The successful staging readiness responses therefore establish that the configured PostgreSQL backend and required audit schema were reachable at the time of the checks.
- The OTS checkpoint API has been exercised against staging: checkpoint submission, proof persistence, retrieval and upgrade all returned HTTP 200. The checkpoint remains `pending_confirmation`; Bitcoin confirmation has not been established.
- Post-merge workflows for agent identity security, MCP email sandbox, gateway PostgreSQL migrations, and live PostgreSQL adapter integration all passed for the release commit.

## Important boundaries

- This is a single-instance staging deployment, not a production high-availability service.
- The PostgreSQL compatibility adapter currently uses a transaction-scoped global advisory write lock to preserve legacy write serialization. This is a correctness-first bridge, not the final row-level concurrency design or a throughput claim.
- CI PostgreSQL services are ephemeral test infrastructure; they are not production customer databases.
- OTS calendar submission is not Bitcoin confirmation. Do not mark a checkpoint `bitcoin_verified` until the local OTS verifier returns its explicit success attestation and the stored proof hash matches the checkpoint.
- The MCP email integration is a synthetic sandbox. It does not send real email or prove that arbitrary real-world agent tools are safe.
- No independent penetration test, external certification, or legal compliance determination has been completed.

## Remaining release gates

### Required before any real customer data or production claim

1. Complete a transaction/concurrency review of every PostgreSQL-backed write path: approval races, duplicate idempotency keys, agent revocation racing with execution, agent/license limits, audit-chain appends and OTS receipt persistence.
2. Add and pass multi-process and multi-instance tests against the same PostgreSQL database; keep Render at one instance until these pass.
3. Verify database role grants, TLS enforcement, connection limits, statement/lock timeouts, backup/PITR configuration and a documented restore drill using a recoverable staging backup.
4. Add rate limiting, abuse controls, request-size limits and operational alerting; review secret rotation and emergency revocation procedures.
5. Complete end-to-end tests with a real agent and a controlled, non-destructive tool target. Preserve the rule that authorization, approval, revocation checks and audit persistence happen before any external side effect.
6. Obtain an independent security assessment and resolve or document findings.
7. Complete customer-facing identity, tenant administration, support-access controls, data-processing terms and operational incident procedures before offering hosted SaaS.
8. Validate the self-hosted release artifact signing, upgrade and rollback process before distributing binaries or containers commercially.

### Explicitly not complete

- Production-ready multi-tenant SaaS signup/customer portal and operational control plane.
- Production-grade multi-region/high-availability deployment.
- Independent external audit anchoring provider operated outside the gateway trust domain.
- Bitcoin confirmation for the current OTS checkpoint.
- Independent security certification or legal compliance certification.

## Release rule

Keep staging isolated from production. Do not onboard sensitive customer data or describe STL as production-ready until the applicable release gates above have evidence attached to the release.
