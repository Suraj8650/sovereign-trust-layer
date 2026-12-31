# Sovereign — Category and Competitive Positioning (31 December 2026)

## Category

**AI Agent Authorization and Execution Security**

Positioning line: **The independent control plane that decides whether an AI agent may perform a specific action, and verifies the resulting execution.**

Do not position Sovereign as a generic AI firewall, prompt filter, model guardrail, chatbot, or MCP traffic router. Those categories are broader and obscure the business problem we intend to own: autonomous software can use valid credentials to make actions its owner did not intend or approve.

## The customer problem

An agent can be authenticated and still be over-authorized. A prompt-level safety check does not prove that the caller has authority to change a customer record, send a message, issue a refund, alter infrastructure, or delegate work to another agent.

The customer needs an independent decision and evidence path around consequential actions:

1. Identify the tenant, agent, human principal (when delegated), and upstream delegator.
2. Canonicalize the requested tool, target resource, and material arguments.
3. Evaluate the exact request against policy, risk, context, and time-bounded authority.
4. Hold high-impact actions for an independent human decision.
5. Bind approval to the immutable request digest and policy version.
6. Re-check identity, revocation, expiry, and approval immediately before execution.
7. Reserve an idempotency key and record the destination's execution receipt.
8. Produce verifiable evidence linking identity, delegation, request, policy, approval, and outcome.

This sequence is the product thesis. Several items—especially request-digest binding, destination execution receipts, cross-agent delegation and fully wired PostgreSQL runtime—remain engineering milestones, not current capabilities.

## Competitive reality

The market is already active. Do not claim that agent identity, per-tool authorization, MCP enforcement, human approval, kill switches, or audit logs are unique to Sovereign.

| Vendor / category | Publicly described strengths | Implication for Sovereign |
|---|---|---|
| Okta for AI Agents | Agent identity lifecycle, runtime Agent Gateway, per-tool-call policy, credential brokering, revocation and audit | We cannot win by saying "we identify agents and authorize tool calls." |
| Ory Agent Security | Agent and sub-agent identity, fine-grained authorization, MCP/OAuth integration, runtime enforcement and audit | A vendor-neutral authorization layer is not enough by itself. |
| Ping Identity for AI | Agent IAM, delegated authority, runtime policy, MCP gateway and monitoring | Delegation and identity are competitive table stakes. |
| Tetrate + Ory | Envoy-based routing plus granular policy on live MCP tool calls and request parameters | We must prove action-transaction integrity, not merely inspect tool-call traffic. |
| Auth0 Agent Gateway | Customer-facing agent identity, delegated access and SaaS multi-tenant governance | Customer-facing SaaS agents are a competitive segment, not an empty market. |

Public vendor references (vendor claims; validate in customer evaluations):
- Okta: https://www.okta.com/products/govern-ai-agent-identity/
- Ory: https://www.ory.com/agent-security
- Ping Identity: https://press.pingidentity.com/2026-03-24-Ping-Identity-Defines-the-Runtime-Identity-Standard-for-Autonomous-AI
- Tetrate + Ory: https://tetrate.io/press/tetrate-and-ory-bring-dynamic-granular-control-to-enterprise-ai-agents
- Auth0: https://auth0.com/blog/auth0-agent-gateway-beta/

## The wedge we should own

**Execution-bound authority, not another agent directory.**

Sovereign should treat each consequential agent action as a controlled transaction. The approval must be for the exact canonical action—not merely a tool name or recipient. The grant must expire, be revocable, and be single-use/idempotent. The execution record must distinguish "authorized", "submitted", "accepted by destination", and "completed". An independently verifiable receipt must connect the action to its authority chain.

The proposed differentiation is the complete, portable combination:
- Vendor-neutral policy and agent identity across model providers and agent frameworks.
- Human approval bound to an immutable action digest and policy version.
- Revocation re-check at the execution boundary.
- Idempotent reservation and reconciliation for retries and uncertain outcomes.
- A tamper-evident evidence chain with independently verifiable checkpoints.
- Deployable as SaaS, customer VPC/private cloud, or self-hosted control plane without changing the policy model.

This is a differentiation hypothesis, not a proven moat. The team must validate whether buyers value the execution-integrity layer enough to adopt it alongside or instead of existing IAM and MCP gateway products.

## Initial ideal customer profile

Start with B2B AI SaaS and automation vendors that already ship agents which can mutate customer or business state through APIs/MCP. Target:
- Founder / CTO / VP Engineering who owns the agent runtime.
- Platform or security lead responsible for customer trust and incident response.
- A specific workflow with a consequential action: CRM changes, outbound email, ticket closure, refund approval, cloud configuration, or data export.

Avoid broad government procurement and generic "AI safety" conversations in the first sales cycle. The first buyer should have an agent, a real integration, a clear risk, and a sandbox where we can measure the control.

## Offer

A two-week design-partner pilot around one agent, one integration and one sandbox workflow:
- Day 1–2: map identity, delegated authority, current permissions and action path.
- Day 3–5: integrate the MCP/SDK adapter in observe/simulate mode.
- Day 6–8: validate allow, deny, approval, expiry, revocation, retries and evidence.
- Day 9–10: review false blocks, latency, integration effort and deployment requirements.

The pilot is not a production deployment. Do not accept customer secrets or production data until the PostgreSQL runtime, backup/restore, TLS, isolation, monitoring and independent review gates are met.

## Commercial model to test, not assume

Offer a no-cost design-partner pilot in exchange for engineering access, feedback and a reference discussion if successful. After the pilot, test willingness to pay for:
1. Hosted control plane priced by active agents / protected actions.
2. Customer-hosted or private-cloud deployment priced by environment and support tier.
3. Embedded platform licensing for AI SaaS vendors who need tenant-aware authorization inside their product.

Do not build billing or set final prices before a design partner confirms the buying unit, deployment boundary, and measurable value.

## What we must prove before claiming a moat

- Approval digest covers tenant, agent, action, target resource, jurisdiction, risk, policy version and canonical action arguments. The current MISSION 020 implementation covers these fields; tool-server identity, human principal and delegation-chain binding remain follow-on work.
- Approval cannot be replayed against a modified payload.
- Revocation racing with execution has a deterministic safe outcome.
- Duplicate and uncertain destination calls reconcile without duplicate side effects where the destination supports idempotency.
- Audit events are tamper-evident and externally verifiable.
- MCP and at least one non-MCP integration use the same policy semantics.
- PostgreSQL runtime passes multi-process concurrency, failure and recovery tests.
- At least two design partners confirm the problem and one agrees to a scoped pilot.

## Current truth

The MISSION 020 branch adds canonical action-digest binding across tenant, agent, action, resource, jurisdiction, risk, policy version and canonical arguments. Authorization and approval records store the digest and immutable argument JSON; execution re-computes and verifies the supplied arguments before it can proceed. The payload-bound MCP demo passes the same email arguments at authorization and execution, and writes only to a synthetic local inbox after the gateway simulation executor succeeds.

The primary hosted Render gateway remains SQLite-backed until the staged PostgreSQL PR chain is reviewed and deployed to a separate staging service. No persistent Neon staging database has been provisioned yet. The MCP demo does not send real email. Tool-server identity, principal/delegation binding, destination receipts, multi-process race proofs, independent security review, SLA, production certification and paying customers are not yet claimed.

**Our goal is to earn a distinct position through verified execution integrity—not to pretend the market has no competitors.**
