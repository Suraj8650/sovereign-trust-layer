# Staging Readiness Status — 2 January 2027

This is an evidence record for the isolated STL staging environment. It is not a production-readiness certificate.

## Latest verified staging release — 2 January 2027, 13:56 UTC

- Render service: `sovereign-staging-gateway-xv6n`
- URL: https://sovereign-staging-gateway-xv6n.onrender.com
- Branch: `mission-021-render-staging-infrastructure`
- Live gateway commit: `21bb3b009d5282821423b4a2d5a1f7d741b39fb4` (reject empty OpenTimestamps checkpoints and align operational health-check documentation)
- Render deploy: `dep-dcsg47jncjis73cpf9e0` — status `live`; build and deploy events both succeeded.
- Render runtime logs after deployment showed OPA watchdog healthy, application startup complete, `GET /health` HTTP 200, and `GET /ready` HTTP 200.
- CI on this commit passed live PostgreSQL integration, staging container smoke, PostgreSQL migrations, execution safety, approval security, identity security, MCP sandbox, license verification, control-plane checks, and SDK tests. Hosted model-agent and hosted adversarial checks were skipped because their optional secrets/conditions were not available in that run; a duplicate identity workflow rerun was still in progress at the time of this record.
- OpenTimestamps checkpoint creation now refuses a verified audit chain with zero events. Existing sequence-zero proof records remain historical records and must not be represented as evidence of activity.
- The staging service environment-variable name audit did not find `AUDIT_ANCHOR_URL`, `AUDIT_ANCHOR_TOKEN`, or `AUDIT_ANCHOR_PUBLIC_KEY_FILE`; the independently operated Ed25519 HTTPS anchor is therefore not configured on this service.
- The Render service remains Singapore / Free / one instance. This is not a high-availability or production SLA claim.
- No production service or production database was changed. Real email, payment, CRM, file-write and other external side effects remain disabled.

## Previous staging release (superseded) — 2 January 2027


- Render service: `sovereign-staging-gateway-xv6n`
- URL: https://sovereign-staging-gateway-xv6n.onrender.com
- Branch: `mission-021-render-staging-infrastructure`
- Latest gateway code commit: `42676feb0c8b5a2f3c7ff2817b037a325c38d7f0` (strict first-party console CORS allowlist)
- Render deploy: `dep-dcses7qklsis73b5u2j0` — status `live`
- Render region / plan / instances: Singapore / Free / one instance
- The combined purpose-bound authorization and bounded delegated-authority release is deployed.
- The staging startup runner applied and logged successful completion of migrations `005_purpose_bound_authorization.sql` and `006_delegated_authority.sql` before starting the updated gateway.
- Render logs then showed OPA health ready, Uvicorn application startup complete, `GET /health` HTTP 200, and `GET /ready` HTTP 200 on the new instance.
- The static Trust Console is deployed from `main`; latest live frontend commit: `e83462ba0c557d9e2af962b1d8cc51f7a0a929eb`.
- The gateway CORS policy permits only the first-party static console origin (`https://sovereign-trust-layer-1.onrender.com`), with the required API-key and idempotency headers; browser credentials/cookies are not enabled. Staging Container Smoke push run `53297749962` passed the allowlisted preflight, rejected an untrusted origin, verified hosted PostgreSQL readiness, and sampled hosted readiness stability.
- No production service or production database was changed. Real email, payment, CRM, file-write and other external side effects remain disabled.

## Release checks on the combined PR

The final PR head `e5d64fd0fcfc1191179b7b3496b033e54c09661b` reported successful results for:
- PostgreSQL migration tests;
- purpose/permission enforcement;
- control-plane contract;
- staging container smoke;
- identity security;
- self-hosted license verification;
- operations and recovery;
- live PostgreSQL integration.

The hosted live-model-agent and hosted adversarial checks were skipped on this run. A prior controlled live model-provider smoke is recorded below; it was not repeated as part of this release.


## Prior staging baseline (1 January 2027; superseded by latest release above)

- Render service: `sovereign-staging-gateway-xv6n`
- URL: https://sovereign-staging-gateway-xv6n.onrender.com
- Branch: `mission-021-render-staging-infrastructure`
- Live commit: `08f39d81557bff5184c1c06842abcdd265d13777`
- Render deploy: `dep-dcrm7rafngtc73ecl3g0` — status `live`
- Region / plan / instances: Singapore / Free / one instance
- Render platform health-check path: `/health`; bounded dependency-readiness endpoint used by CI/operator monitoring: `/ready`.
- Render environment-variable audit confirms `GATEWAY_DATABASE_URL` is configured; its value is intentionally not recorded.
- After the deploy, Render logs show repeated `GET /ready` HTTP 200 responses, repeated `GET /health` HTTP 200 responses, OPA startup readiness, and repeated healthy OPA watchdog probes.
- The deploy is staging-only. No production service or production database was changed.

## Prior CI evidence on the 1 January baseline

All five workflows below completed successfully on commit `08f39d81557bff5184c1c06842abcdd265d13777`:

| Workflow | Run ID | Result | Evidence |
|---|---:|---|---|
| Staging Container Smoke | `53113279931` | Passed | Container build/start, OPA readiness, hosted PostgreSQL configuration, OpenAPI, and repeated hosted readiness sampling |
| Live PostgreSQL Adapter Integration | `53113279978` | Passed | Full gateway API against PostgreSQL, audit integrity/tamper detection, OTS helpers, two independent gateway instances, authorization/execution races, MCP payload binding, restart recovery, backup and isolated restore rehearsal |
| Gateway PostgreSQL Migration Tests | `53113279994` | Passed | Reviewed PostgreSQL schema and migration compatibility tests |
| Agent Identity Security Tests | `53113279980` | Passed | Credential provisioning/rotation/revocation, missing/wrong credentials, tenant isolation, and identity audit events |
| MCP Email Sandbox Tests | `53113280198` | Passed | MCP tool boundary with synthetic mailbox; allow, deny, human approval, replay and revocation behavior |

The Live PostgreSQL Adapter Integration workflow specifically passed:
- real PostgreSQL connection, transaction-lock and schema checks;
- audit append, verification and tamper detection;
- external audit checkpoint anchoring and OpenTimestamps helper checks;
- fail-closed PostgreSQL runtime guard;
- full gateway API on PostgreSQL;
- two independent PostgreSQL-backed gateway instances;
- multi-instance authorization and execution race tests;
- canonical action digest and approval tamper resistance;
- payload-bound MCP actions against PostgreSQL;
- gateway restart recovery;
- PostgreSQL backup and isolated restore rehearsal.

The backup/restore item above is a CI rehearsal against disposable PostgreSQL infrastructure. It is not evidence that the managed staging database's actual PITR retention or a restore from a retained provider backup has been verified.

## PostgreSQL runtime and concurrency

- The staging gateway has `GATEWAY_DATABASE_URL` configured, and the hosted smoke workflow verifies the hosted PostgreSQL runtime path.
- PostgreSQL integration tests exercise the complete gateway API and two independent gateway processes sharing PostgreSQL.
- Authorization and execution race tests pass in CI. The adapter retains a transaction-scoped global advisory write lock as a conservative correctness-first serialization bridge; this is not a high-throughput performance claim.
- Render remains one instance. CI multi-instance tests do not mean the Free Render staging service is deployed as a multi-instance or highly available service.

## Model-agent integration status

- A constrained OpenAI-compatible model-agent adapter is available at `examples/model-agent/agent.py`.
- The adapter validates the model proposal, fixes the action/resource/risk in trusted code, restricts the recipient to a synthetic `.test` address, requires STL authorization, never self-approves, and treats gateway execution as simulation-only.
- Its contract tests and the MCP sandbox integration tests pass.
- One live model-provider session was verified on 2 January 2027 by [Phone Pilot — Hosted Model Agent Smoke, run 53263841278](https://github.com/Suraj8650/sovereign-trust-layer/actions/runs/53263841278). The run used the Groq-compatible HTTPS endpoint and model `openai/gpt-oss-120b`, registered a temporary synthetic agent, completed a real provider request through STL authorization, restricted the proposed action to `alice@example.test`, confirmed simulation-only execution with no external side effect, and passed the cleanup step that revokes the temporary agent. This is one controlled staging smoke, not production readiness or permission to process customer data.
- No real email, payment, CRM update, file write, or other external side effect is enabled.

## Commercial control-plane status

- A separate customer control-plane code foundation exists, including OIDC session authentication, organization and membership APIs, invitations, gateway provisioning, and billing/usage modules.
- It is not a deployed, configured public SaaS service. Production OIDC, verified SMTP delivery, control-plane database, secret custody, and (for SaaS billing) Stripe credentials/configuration are not verified as operational.
- The public website is a static product overview, not a live signup, onboarding, billing, or customer dashboard.
- Do not accept customer credentials or personal/regulated data through the current demo console.

## Remaining production/customer-data release gates

1. Verify the managed staging database's actual backup/PITR retention and complete a restore drill from a real retained backup into an isolated database/branch. Record measured recovery evidence.
2. Configure and test external alert routing and operational thresholds for readiness failures, repeated 5xx responses, database failures, resource saturation, and audit verification failures.
3. Complete database least-privilege role/TLS validation, rate limiting, abuse controls, request-size limits, connection/statement/lock timeouts, and documented secret rotation.
4. Repeat the live model-provider smoke after relevant gateway/model changes, keep provider credentials in GitHub Actions secrets, and continue to restrict the agent to synthetic `.test` destinations and simulation-only execution. Never paste the key into chat or source control.
5. Keep real external-action adapters disabled until outbox/idempotency, human approval, revocation, destination receipts and failure recovery have been independently reviewed and tested.
6. Complete customer identity/control-plane deployment, support-access controls, customer data terms, incident response and customer operations before hosted onboarding.
7. Obtain an independent security assessment and resolve or document all findings.
8. Validate signed release artifacts, SBOM/provenance, upgrade, migration and rollback procedures.
9. Establish customer-specific privacy/legal review before processing personal, regulated or confidential data.

## Explicitly not complete

- Production-ready hosted SaaS or public customer onboarding.
- High availability, multi-region operation or production SLA.
- Actual managed database PITR/retention verification and restore from a real retained backup.
- Repeated model-provider integration across customer-specific configurations and any real external-action execution.
- Real-world external action execution.
- Independent security assessment/certification or legal compliance certification.
- Bitcoin confirmation for the current OpenTimestamps checkpoint (submission is not confirmation).

## Release rule

Keep staging isolated from production. Do not onboard sensitive customer data or describe STL as production-ready until the applicable gates above have evidence attached to the release.
