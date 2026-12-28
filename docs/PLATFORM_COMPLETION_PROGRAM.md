# Sovereign AI Trust Platform — Unified Completion Programme

Status: execution roadmap; not a production-readiness declaration.

## Objective
Deliver the 12 requested capability areas through one coordinated programme with parallel workstreams, explicit interfaces, staged integration, and security release gates. Build in parallel where dependencies permit; never merge or deploy unverified security-critical changes merely to make the programme appear complete.

## Non-negotiable engineering rules
- Preserve the current main branch and all working behavior; use isolated feature branches and reviewed pull requests.
- No destructive database reset. Use forward-only, versioned migrations with backup and rollback/restore procedures.
- Fail closed for authorization, identity, approval, audit, jurisdiction, and policy-service failures.
- Never log prompts, secrets, credentials, tokens, or unnecessary personal data. Audit metadata must be minimized.
- Treat jurisdiction labels supplied by clients as untrusted; derive enforcement context from authenticated tenant configuration and verified deployment/data-location metadata.
- No production claims, real customer data, autonomous real-world actions, or public launch until the release gates pass and an independent assessor reviews the system.
- CI green is necessary but not sufficient. Require integration tests, threat-model review, operational evidence, and human approval.

## Workstreams
### WS0 — Repository and branch reconciliation
Inventory all branches, open/closed PRs, commit ancestry, checks, stale branches, and overlapping changes. Identify the authoritative base for each PR. Rebase/retarget only after diff and conflict review. Do not force-push or merge stacked security PRs without verifying their complete diff, checks, and dependency assumptions.

### WS1 — PostgreSQL runtime completion
Inventory every SQLite-specific import, connection, query, transaction, migration, and test across the application. Define one storage interface and PostgreSQL implementation. Add versioned migrations, connection pooling, transaction boundaries, startup validation, backup/restore, and safe cutover. Remove SQLite fallback in PostgreSQL mode. Keep business traffic fail-closed until parity is proven.

### WS2 — Atomic authorization/execution/audit
Make each security-relevant operation transactionally consistent: authenticate principal/agent, resolve tenant and policy, evaluate authorization, enforce human approval if required, execute or reject, and append the audit outcome. Define idempotency and concurrency behavior. Do not claim distributed atomicity across external systems; use an outbox/saga pattern and explicit pending/confirmed/failed states.

### WS3 — Tamper-evident audit
Use canonical event serialization, cryptographic hash chaining, serialized append/head updates, integrity verification, key versioning, signed checkpoints, retention/export controls, and tamper/rollback/concurrency tests. Hash chaining is tamper-evident, not magically tamper-proof against privileged compromise. Protect signing keys separately and test restore/reconciliation.

### WS4 — Authentication and tenant isolation
Implement secure user/service/agent identities, short-lived scoped credentials, rotation/revocation, tenant-scoped authorization on every object/query, least privilege, secure password/session handling where applicable, and negative cross-tenant tests. Establish threat model and security boundaries.

### WS5 — Human approval and identity hardening
Define action risk tiers and approval policies; bind approvals to tenant, actor, agent, exact action/payload hash, policy version, expiry, and one-time nonce. Prevent replay, substitution, privilege escalation, self-approval where prohibited, and approval bypass. Record decisions in audit.

### WS6 — Abuse resistance and cryptography
Add configurable per-tenant/principal rate limits, quotas, request-size/time limits, abuse controls, TLS requirements, encryption at rest/in transit, secret-manager integration, key rotation, redaction, and dependency/security scanning. Never hard-code production secrets.

### WS7 — Jurisdiction and data residency
Model tenant jurisdiction and permitted processing regions as trusted server-side configuration. Enforce data residency at storage, backup, logs, model/provider routing, and subprocessors. Add policy versioning, evidence, and fail-closed tests. Obtain legal review; software controls do not themselves certify DPDP/GDPR compliance.

### WS8 — Real agent integration
Build a sandbox adapter for at least one real agent and a mock external tool. Test allow, deny, approval-required, timeout, retry, replay, malformed identity, policy outage, audit outage, and attempted direct/bypass access. Keep all external actions simulated until explicitly approved and independently tested.

### WS9 — Independent security assessment
Prepare architecture, data-flow diagrams, threat model, abuse cases, SBOM, dependency scan, secrets scan, test evidence, deployment config, and assessor access. Track findings by severity and verify remediation. No self-issued certification claims.

### WS10 — SaaS and control plane
Build tenant onboarding, admin roles, secure API-key lifecycle, usage metering, plan entitlements, billing-provider integration in test mode, audit export, support workflows, and tenant lifecycle controls. Billing must not grant authorization; entitlement checks must be server-side and auditable.

### WS11 — Production operations
Create reproducible container builds, infrastructure-as-code, environment separation, managed secrets, TLS, health/readiness probes, metrics/logging/tracing with redaction, alerting, SLOs, incident response, backup/restore drills, disaster recovery objectives, deployment/rollback procedures, and capacity/load tests.

## Integration order and parallelism
- Phase A: WS0 inventory; WS1 database inventory/design; WS4 threat model/identity review; WS7 jurisdiction/data-flow model; WS11 deployment/operations requirements.
- Phase B: WS1 runtime migration; WS3 audit implementation; WS4 identity/isolation; WS5 approval; WS6 abuse/crypto.
- Phase C: WS2 atomic orchestration integrates the completed security interfaces; WS7 enforcement integrates with tenant/storage/provider routing.
- Phase D: WS8 real-agent sandbox tests; WS10 SaaS/control plane; WS11 production deployment preparation.
- Phase E: WS9 independent assessment, remediation, restore drills, release review.

## Mandatory release gates
1. Branch/PR inventory and dependency map approved.
2. PostgreSQL migration parity and backup/restore proven on disposable test data.
3. No SQLite access or fallback in PostgreSQL mode.
4. Authorization, execution, approval, and audit consistency verified under failures and concurrency.
5. Cross-tenant access tests pass for every tenant-owned resource.
6. Audit tamper, rollback, replay, key-rotation, and checkpoint verification tests pass.
7. Identity, rate-limit, encryption, secret rotation, and jurisdiction negative tests pass.
8. Real-agent sandbox proves denied actions never reach tools and approvals cannot be replayed.
9. Independent security review has no unresolved critical/high findings accepted for release.
10. Production observability, incident response, backup/restore, rollback, and disaster recovery drills pass.
11. Billing and SaaS lifecycle tests pass without bypassing authorization.
12. Explicit human go/no-go approval; deploy progressively with rollback.

## Current engineering findings (2026-12-28)
- PR #17 (PostgreSQL schema/migration foundation) is stacked on the production-operations foundation; its migration and operations workflows passed on the inspected head.
- PR #19 (PostgreSQL runtime adapter foundation) is stacked on PR #17. Its adapter and operations checks passed, but its own mission document explicitly states that existing modules still contain SQLite-specific schema initialization, metadata queries and readiness logic. It is a compatibility foundation, not a PostgreSQL runtime cutover.
- PR #21 (PostgreSQL audit ledger) is stacked on PR #19. Its live PostgreSQL connection/schema checks and audit append/verification/tamper/concurrency tests passed. The runtime guard workflow initially failed because it invoked pytest without installing it; the test runner was changed to stdlib unittest. A subsequent run exposed a second issue: module import initialized the control-plane SQLite database at the production default /var/lib/trust/approvals.db, which is not writable in the CI runner. The workflow now supplies an isolated test-only APPROVAL_DB_PATH. On commit 8d481ebe766e64d48a033c7bdbe7aba5c646f0a1, the complete live PostgreSQL integration workflow passed, including the fail-closed runtime guard test.
- PR #21 intentionally blocks all business API traffic when PostgreSQL is selected. This is a safety guard, not evidence that the PostgreSQL application runtime is complete. Tenant credentials, control-plane, identity and other paths remain SQLite-backed until individually migrated and verified.
- The actual dependency stack is PR #17 -> PR #19 -> PR #21 (their bases are respectively the operations branch, PR #17's branch, and PR #19's branch). Keep them as a stack and validate each layer; do not retarget all of them directly to main.
- PR #22 was merged into main as commit 5808a061218647803d01a6f02ad0dc5c62a7d780. It delivered same-origin Trust Console serving, Docker image packaging, console-origin detection, end-to-end console delivery checks, and updated product/demo documentation. All four main-branch workflows on that merge commit passed: full security demo, agent identity, approval hardening, and action execution safety.

## Definition of done
A capability is complete only when code, migrations, tests, threat-model updates, operational documentation, and evidence exist in a reviewed PR and the relevant release gates pass. A roadmap, passing unit test, or demo is not production readiness.