# STL Release Candidate 1 — Evidence and release gates

**Assessment date:** 1 January 2027  
**Scope:** isolated staging gateway and repository evidence  
**Decision:** **Not approved for production or sensitive customer data**

This report separates verified test evidence from work that still needs a real provider, secret, customer, or production operations environment.

## 1. Verified security and reliability evidence

The code-bearing MISSION 027 security deployment `027c83635db20caca44c686babc29ac8534037ff` is live on Render service `sovereign-staging-gateway-xv6n` (Singapore, Free plan, one instance). Deployment `dep-dcrmmqjncjis73bsftsg` completed successfully. Later staging-branch commits add documentation and manual test-workflow wiring; they do not change gateway authorization logic.

The following GitHub Actions runs completed successfully on that commit:

| Workflow | Run ID | Result |
|---|---:|---|
| Staging Container Smoke | 53113279931 | Passed |
| Live PostgreSQL Adapter Integration | 53113279978 | Passed |
| Gateway PostgreSQL Migration Tests | 53113279994 | Passed |
| Agent Identity Security Tests | 53113279980 | Passed |
| MCP Email Sandbox Tests | 53113280198 | Passed |
| Agent Identity Security Tests (repeat) | 53113472666 | Passed |

### Adversarial evidence

- Tenant A's agent identity cannot be used with Tenant B's credential.
- Tenant B cannot see Tenant A's agent in its list and cannot revoke it.
- Cross-tenant approval reads are rejected in the approval security workflow.
- Agent revocation blocks future authorization and execution of an earlier authorization.
- Permission revocation and execution races are serialized across two PostgreSQL-backed gateway processes; later attempts are denied.
- Concurrent approval decisions have exactly one winner.
- Repeated execution with the same idempotency key replays the same result; a different key cannot execute the same authorization again.
- High-risk actions pause for human approval; pending approval cannot execute.
- PostgreSQL integration checks authorization expiry again after a delayed policy evaluation and returns HTTP 410 for expired authorization.
- Audit append, verification and tamper detection pass; multi-process audit sequences remain unique and contiguous.
- Gateway restart recovery and a backup/isolated-restore rehearsal pass against disposable PostgreSQL infrastructure.

### Hosted staging runtime evidence

Render deployment events show the latest staging build and deploy succeeded. Recent application logs show repeated `GET /health` and `GET /ready` responses with HTTP 200 and OPA watchdog messages confirming the policy process and health endpoint are reachable.

The OPA service is deployed separately. Its logs show it started on port 8181. A HEAD request to `/` returned 405, while a subsequent GET returned 200; the gateway's OPA watchdog reports healthy.

Historical staging Docker builds on 31 December failed on an invalid Docker HEALTHCHECK syntax. Those builds were superseded by successful deployments; the current staging deploy is live.

## 2. Approval expiry hardening

The current authorization lifetime is 15 minutes. Execution rejects an expired authorization. A code review found that the approval-decision endpoint did not independently check the linked authorization expiry, so an approver could record an approval on a stale request even though execution would later fail.

The fix was merged into the staging branch as MISSION 027 and deployed in commit `027c83635db20caca44c686babc29ac8534037ff`:
- Reject approval decisions with HTTP 410 once the linked authorization expires.
- Perform the expiry check inside the same database write transaction as the decision.
- Preserve 404 for unknown approvals and 409 for already-decided approvals.
- Verify the approval remains pending and execution remains blocked after expiry.

**CI evidence passed** for the PostgreSQL expiry regression and full adapter integration (run 53116107363), agent identity boundaries (run 53116102425), dynamic permission enforcement (run 53116372042), and hosted harness compilation (run 53116372122). The earlier identity run caught a 404/409 regression for unknown approval IDs; that behavior was corrected and the rerun passed.

The live staging adversarial checks and optional real 15-minute expiry drill are now jobs in the existing `Agent Identity Security Tests` workflow. Run it from GitHub Actions and select branch `mission-021-render-staging-infrastructure`. Add `STL_STAGING_PROVISIONING_KEY` as a GitHub Actions secret; the workflow provisions and rotates dedicated staging-only test tenants automatically. Set repository variable `STL_INCLUDE_EXPIRY_TEST=true` to enable the real 15-minute expiry wait.

**The code fix is deployed, but hosted adversarial/expiry verification remains pending** until the master-key secret is configured and the manual workflow is run.

## 3. Real model-provider integration

A constrained OpenAI-compatible model-agent adapter exists at `examples/model-agent/agent.py`. It fixes the action, resource, risk and synthetic `.test` recipient in trusted code; requires STL authorization; never self-approves; and only uses the simulation executor.

Verified: adapter contract tests, HTTPS checks, payload binding, approval stop behavior, and the disposable MCP sandbox E2E flow.

Not verified:
- One controlled live model-provider request passed on 2 January 2027 in [Phone Pilot — Hosted Model Agent Smoke, run 53263841278](https://github.com/Suraj8650/sovereign-trust-layer/actions/runs/53263841278). The workflow log confirms the configured provider key and Groq-compatible endpoint were used, the request completed through staging authorization, the action was restricted to `alice@example.test`, execution remained simulation-only, and the workflow cleanup revoked the temporary agent.
- The staging gateway's Render environment-variable inventory does not include an `LLM_API_KEY`; no separate hosted model-agent runtime is configured.
- No real external action is enabled.

The `Agent Identity Security Tests` workflow also contains an optional live-model job. When manually run on the staging branch with `run_live_model_agent=true`, it creates a temporary agent with one narrow synthetic permission, makes one real OpenAI-compatible provider request, routes the fixed `.test` action through STL, verifies simulation-only execution, and revokes the temporary agent.

**Required:** add `STL_STAGING_PROVISIONING_KEY` and `STL_STAGING_MODEL_PROVIDER_API_KEY` as GitHub Actions secrets, and set repository variable `STL_ENABLE_LIVE_MODEL_AGENT=true`. The limited provisioning key provisions/rotates dedicated staging-only test tenants; the provider key is never committed or printed. Optional variables `STL_LLM_BASE_URL` and `STL_LLM_MODEL` select another HTTPS OpenAI-compatible provider. Keep the action executor simulation-only.

## 4. Production deployment and data recovery

The current staging service is Free, single-instance, and not an HA deployment. It must not be described as production-ready.

The staging service has `GATEWAY_DATABASE_URL` configured, but the actual database provider and its backup/PITR settings are not proven by the Render account inventory. The Render Postgres inventory currently exposes only the unrelated Awaaz database. CI backup/restore is a disposable-database rehearsal, not a restore from a retained backup of the actual staging database.

Required before production:
1. Identify the provider and database/branch behind `GATEWAY_DATABASE_URL` without exposing the connection string.
2. Record provider backup/PITR retention and latest recoverable point.
3. Restore a real retained backup to a new isolated database/branch, never over the source.
4. Point a disposable staging service at the restored copy; verify migrations, readiness and audit integrity.
5. Record measured restore duration and achievable RPO/RTO.
6. Verify database least-privilege roles, TLS certificate validation, connection/statement/lock timeouts, rate limits and secret rotation.
7. Test incident response, alert routing and recovery from a provider/database outage.

GitHub scheduled staging health checks exist. An external on-call alert destination and operational alert thresholds have not been verified.

## 5. Deployment inventory caution

The Render workspace contains older STL services in addition to the isolated staging gateway. One service named `sovereign-trust-GATEWAY` is on `main` and still advertises legacy environment-based credential configuration names (`TENANT_API_KEYS`, `APPROVAL_DB_PATH`, `AUDIT_FILE`). Another older service is on a separate experimental branch. Neither should be labelled production or used for customer data without a separate security and configuration review.

No production service, production database, paid plan or external action adapter was changed as part of this verification.

## 6. Design-partner pilot and commercial validation

The product hypothesis is that B2B teams building AI agents need a model-neutral authorization boundary that checks agent identity, tenant scope, current permission, approval, expiry and exact action payload immediately before execution, with tamper-evident evidence.

This is a hypothesis, not validated demand. Public product pages show adjacent needs around agent tool permissions, human approvals, monitoring and auditability, but they do not prove willingness to buy STL.

The pilot plan is in `docs/DESIGN_PARTNER_PILOT_PLAN.md`. Do not claim market validation until interviews, a working pilot and a paid/contractual signal are recorded.

## 7. Release decision

| Workstream | Status | Release gate |
|---|---|---|
| Cross-tenant isolation | **CI evidence passed; hosted job ready** | Add master-key secret and run Agent Identity Security Tests on staging branch |
| Approval expiry | **Merged, deployed, CI passed** | Run the optional hosted 15-minute expiry drill |
| Revocation and replay | **CI E2E evidence passed** | Repeat on hosted staging with isolated test identities |
| Real AI-provider integration | **One controlled staging smoke passed** | Repeat after relevant changes; keep the separate adversarial identity workflow's provisioning secret/configuration as its own gate |
| Production backups and recovery | **Partially verified** | Actual provider PITR and isolated retained-backup restore |
| Production deployment and monitoring | **Not ready** | Production architecture, alerting, operational runbooks and security review |
| Commercial demand | **Not yet validated** | Customer interviews, pilot outcomes and willingness-to-pay evidence |

**Release rule:** keep staging isolated, keep external side effects disabled, and do not process sensitive customer data or make production-readiness/compliance-certification claims until the applicable gates above have evidence attached.
