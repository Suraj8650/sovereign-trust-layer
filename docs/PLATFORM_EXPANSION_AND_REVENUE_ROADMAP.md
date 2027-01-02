# Sovereign Trust Layer — Platform Expansion & Revenue Roadmap

**Status:** Product strategy and engineering acceptance criteria; not a claim that every capability is implemented or production-ready.
**Primary positioning:** The independent authorization, approval, and evidence control plane for AI agents and automated actions.

## Executive decision

STL should deliberately own two adjacent infrastructure layers first:

1. **Data & agent middleware — security/governance slice.** Agent identity, tenant isolation, policy decisions, scoped permissions, human approval, revocation, replay protection, audit evidence, and integrations that make enforcement unavoidable.
2. **Sovereign & vertical infrastructure — control-plane slice.** Deployment and data-residency controls, customer-owned policy configuration, jurisdiction-aware policy packs, private/on-prem deployment path, and exportable compliance evidence.

STL should not attempt to build a general vector database, universal memory platform, general multi-agent orchestrator, GPU cloud, model-training stack, custom silicon, or photonics company. Those are separate businesses with very different capital and operating requirements. Integrate best-in-class systems where needed; own the trust boundary.

Inference cost optimization is a later adjacent opportunity only where it intersects with trust: policy-aware model routing, budget/usage limits, provider allowlists, and auditable routing decisions. Do not build a generic inference-serving platform in the first product.

## Opportunity-layer fit

| Market layer | STL fit today | Strategic decision |
|---|---|---|
| Data & agent middleware | Strongest fit: authorization gateway, agent identity, approval and audit controls; integrations and operational proof remain incomplete | Core category; build and sell |
| Inference & cost optimization | Not a full inference stack; policy-aware routing and spend controls are natural extensions | Later extension; integrate providers |
| Sovereign & vertical infrastructure | Jurisdiction-aware policy and gateway architecture are foundations; on-prem/air-gapped operations and certifications are not yet proven | Second core category; build deployment/control features incrementally |
| Neoclouds & raw compute | Not present | Explicitly out of scope; use customer/cloud infrastructure |
| Custom silicon & photonics | Not present | Explicitly out of scope; no hardware investment |

## Product boundary

STL is not another chatbot and does not need to own the model. It sits between an agent (or workflow) and consequential tools/systems. Every protected action should pass through a verifiable decision path:

**Agent identity → tenant and jurisdiction context → policy evaluation → risk classification → human approval where required → execution authorization → revocation/idempotency checks → privacy-preserving audit evidence.**

The enforcement point must be difficult to bypass. Integrations must fail closed. A model's natural-language statement that an action is allowed is never an authorization decision.

## Capability roadmap and exit gates

### Phase 0 — Prove the security kernel (current priority)

- Stable PostgreSQL-backed tenant and agent identity.
- Cross-tenant isolation under concurrent requests.
- Default-deny policy evaluation and bounded dependency timeouts.
- Approval binding to exact action arguments, approver identity, expiry, and revocation.
- Idempotency/replay protection and safe execution semantics.
- Tamper-evident audit chain with privacy-preserving identifiers.
- Reproducible CI evidence and a hosted staging adversarial suite.
- Health/readiness checks that are bounded and do not mask dependency failure.

**Exit gate:** all required CI passes; hosted staging proves tenant isolation, approval enforcement, revocation, replay rejection, and expiry; no unresolved critical/high security finding; evidence artifacts are retained. Local CI is not a substitute for hosted evidence.

### Phase 1 — Make it a usable product

- Stable versioned API and machine-readable policy decision responses.
- Python and TypeScript SDKs plus a minimal agent integration example.
- MCP/tool-call integration and adapters for common agent frameworks.
- Admin console for tenants, agents, permissions, approval queues, policy versions, and audit search.
- Customer-configurable policies with safe templates; no customer secrets in logs.
- Usage metering by protected actions/agents, rate limits, and tenant quotas.
- Tenant onboarding/offboarding, key rotation, export, and deletion workflows.
- Quick-start sandbox with synthetic data and deterministic demo scenarios.

**Exit gate:** an external engineer can integrate a sample agent without founder assistance, demonstrate a blocked action and an approved action, and export verifiable evidence.

### Phase 2 — First paid design partners

- Offer a narrow pilot for AI-agent vendors and enterprises deploying agents that can send messages, change records, approve transactions, or invoke business tools.
- Start with one repeatable workflow and one measurable risk: unauthorized action prevention, approval evidence, or cross-tenant isolation.
- Provide a time-boxed pilot, documented security boundaries, onboarding checklist, support channel, and success metrics.
- Charge for a paid pilot where the customer receives integration and operational support; convert to annual platform licensing after acceptance.
- Validate willingness to pay before expanding feature breadth.

**Commercial proof required:** qualified buyer, production-relevant use case, security review, paid pilot or signed commercial commitment, measurable deployment outcome, and renewal/expansion signal. A demo, GitHub star, or positive call is not revenue validation.

### Phase 3 — Enterprise and sovereign deployment

- Private VPC and customer-managed deployment package.
- On-premises deployment and air-gapped mode only after support, upgrade, observability, and recovery processes are tested.
- Customer-controlled key management and documented cryptographic boundaries.
- Jurisdiction policy packs with legal review and versioned provenance; do not market a policy pack as legal compliance certification.
- SIEM/webhook integrations, SSO/RBAC, SCIM, audit export, retention controls, backup/restore and disaster-recovery runbooks.
- Independent penetration test and remediation evidence before high-assurance claims.

**Exit gate:** repeatable installation/upgrade/rollback, tested backup and recovery, documented support model, independent security assessment, and at least one customer-approved deployment reference.

### Phase 4 — Trust-aware routing and ecosystem

- Provider/model allowlists and policy-constrained routing.
- Per-tenant/provider budgets, token/action limits, cost attribution, and spend alerts.
- Routing decisions included in audit evidence.
- Integrations with observability, secrets managers, identity providers, agent frameworks, and cloud marketplaces.
- Consider a broader policy exchange only after a stable ecosystem and customer demand exist.

## Revenue model hypotheses to validate

1. **Developer/sandbox:** free evaluation with synthetic workloads and bounded usage.
2. **Team/production SaaS:** recurring subscription based on protected agents/actions, environments, and support tier.
3. **Enterprise private deployment:** annual platform license plus deployment/support fee.
4. **Sovereign/on-prem:** annual enterprise license and separately scoped implementation/support.

Do not lock public prices until pilot interviews reveal buyer, budget owner, deployment size, procurement requirements, and willingness to pay. Metering must be transparent and customers must be able to forecast cost.

## Initial customer profile and sales motion

Prioritize AI-agent software companies and enterprises with agents that can take consequential actions. Buyers are likely to include CTOs, CISOs, heads of platform/security, and AI product leaders. Banking, government, and highly regulated deployments are attractive later markets but typically require longer procurement, assurance, and certification cycles.

The first sales motion is founder-led:
1. Find a real agent workflow with meaningful action risk.
2. Map the current authorization gap.
3. Integrate STL around one consequential tool.
4. Demonstrate deny, approve, revoke, replay prevention, and evidence export.
5. Agree success criteria and a paid pilot.
6. Convert only after measured value and security review.

## Non-negotiable trust and business rules

- Never claim production readiness, compliance certification, zero bypass, or tamper-proof evidence without the relevant independent tests and evidence.
- Never silently fall back to allow when policy, database, identity, or approval dependencies fail.
- Keep model prompts and customer payloads out of audit logs by default.
- Use synthetic data in demos and staging.
- Do not expose secrets in code, issues, logs, screenshots, or support artifacts.
- Do not merge staging into production or promote production deployments without explicit approval.
- Do not incur paid cloud, API, audit, or legal costs without an explicit budget decision.
- Avoid collecting sensitive customer data unless necessary and contractually authorized.

## Next engineering sequence

1. Finish and verify the bounded-readiness/health-check changes in staging.
2. Rerun the hosted adversarial suite after Render reports the exact staging deploy as live.
3. Fix any deterministic failure; do not paper over it with retries.
4. Run the expiry drill through an explicit workflow dispatch with expiry enabled.
5. Verify audit-chain integrity, backup/restore, and recovery on disposable and hosted staging environments; distinguish the two evidence classes.
6. Integrate one real external agent using a provider-neutral adapter. Keep a mock provider for deterministic CI; a live model call is optional and requires an available customer/provider key.
7. Package SDK, API docs, quick-start demo, threat model, architecture, security configuration, pilot plan, and evidence bundle.
8. Start design-partner discovery and ask for a paid pilot only when the demo and security evidence are credible.

## Current reality check

This roadmap is a target state. Existing gateway, OPA policy enforcement, agent identity, approval/revocation controls, privacy-conscious audit changes, and CI suites are foundations. Hosted adversarial verification has had intermittent failures and must be rerun; expiry, a live external model agent, independent audit, customer deployment proof, and paid revenue are not yet established. Keep the release status honest until each exit gate is evidenced.
